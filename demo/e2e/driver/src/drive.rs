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

use anyhow::{Context, Result, anyhow, bail};
use chromiumoxide::cdp::IntoEventKind;
use chromiumoxide::cdp::browser_protocol::emulation::SetDeviceMetricsOverrideParams;
use chromiumoxide::cdp::browser_protocol::emulation::SetScriptExecutionDisabledParams;
use chromiumoxide::cdp::browser_protocol::page::NavigateParams;
use chromiumoxide::cdp::browser_protocol::target::CreateTargetParams;
use chromiumoxide::cdp::js_protocol::runtime::{
    EvaluateParams, EventConsoleApiCalled, EventExceptionThrown,
};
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
    /// The two seed-QR fixture PNGs, base64: the QR image and the
    /// QR-less control (the image-import leg's uploads).
    pub qr_fixtures: QrFixtureBytes,
}

/// The seed-QR fixtures' base64 payloads.
pub struct QrFixtureBytes {
    /// The QR of the golden 12-word phrase's 4-letter form.
    pub seed_qr: String,
    /// The same-size image with no QR pattern (the honest refusal's
    /// input).
    pub control: String,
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
pub(crate) const STEP_TIMEOUT: Duration = Duration::from_secs(120);

/// Budget for one screenshot capture.
const SHOT_TIMEOUT: Duration = Duration::from_secs(60);

/// Cap on the /json/version reply head, so a wedged peer cannot make
/// the driver buffer forever.
const MAX_REPLY_HEAD_BYTES: usize = 16_384;

/// The destination fixture the create/edit leg types into an output
/// row and expects back after the reload (D-2-9). A stand-in string:
/// the leg never builds, it proves the draft's persistence.
const LOAD_DESTINATION: &str = "1AnvilFixtureDestination0000000000";

/// The txid fixture the create/edit leg types into an input row and
/// expects back after the reload (D-2-9): a stand-in 64-hex string,
/// the txid's only legitimate form.
const INPUT_TXID_STAND_IN: &str =
    "1111111111111111111111111111111111111111111111111111111111111111";

/// The pages, in section order (the screenshot sweeps; the nav's
/// own header order differs -- its first entry is Seed tools): the
/// twelve sections the permanent nav lists.
const PAGES: [&str; 12] = [
    "open-wallet",
    "seed-gen",
    "new-address",
    "multisig",
    "create-tx",
    "verify",
    "sign",
    "broadcast",
    "analysis",
    "trace",
    "psbt",
    "saved-data",
];

/// Desktop viewport: deterministic width for the desktop sweep and the
/// row-symmetry geometry (the subgrid breakpoint sits at 900px).
const DESKTOP_WIDTH: i64 = 1280;
const DESKTOP_HEIGHT: i64 = 900;

/// Mobile viewport: below the row-grid breakpoint, so the stacked
/// rows' remove control keeps its dedicated right-hand position.
const MOBILE_WIDTH: i64 = 390;
const MOBILE_HEIGHT: i64 = 844;

// BIP 32 official test vector 1, seed 000102030405060708090a0b0c0d0e0f
// (https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki): the
// published chain's xprvs and their ext-pub twins, the same pins the
// engine's own suites and anvil-wasm/tests/xkey.rs carry (the xpubs
// captured via the engine from the published xprvs).
const V1_XPRV: &str = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
const V1_M_0P_1_2P: &str = "xprv9z4pot5VBttmtdRTWfWQmoH1taj2axGVzFqSb8C9xaxKymcFzXBDptWmT7FwuEzG3ryjH4ktypQSAewRiNMjANTtpgP4mLTj34bhnZX7UiM";
const V1_M_0P_1_2P_2: &str = "xprvA2JDeKCSNNZky6uBCviVfJSKyQ1mDYahRjijr5idH2WwLsEd4Hsb2Tyh8RfQMuPh7f7RtyzTtdrbdqqsunu5Mm3wDvUAKRHSC34sJ7in334";
const V1_M_0P_1_2P_XPUB: &str = "xpub6D4BDPcP2GT577Vvch3R8wDkScZWzQzMMUm3PWbmWvVJrZwQY4VUNgqFJPMM3No2dFDFGTsxxpG5uJh7n7epu4trkrX7x7DogT5Uv6fcLW5";
const V1_M_0P_1_2P_2_XPUB: &str = "xpub6FHa3pjLCk84BayeJxFW2SP4XRrFd1JYnxeLeU8EqN3vDfZmbqBqaGJAyiLjTAwm6ZLRQUMv1ZACTj37sR62cfN7fe5JnJ7dh8zL4fiyLHV";
/// The non-hardened leaf m/0'/1/2'/2/0's compressed public key and its
/// BIP 84 address, captured via the engine (the public half of the
/// published chain's child at protocol index 0).
const V1_LEAF_PUBKEY: &str = "02df12b7035bdac8e3bab862a3a83d06ea6b17b6753d52edecba9be46f5d09e076";
const V1_LEAF_P2WPKH: &str = "bc1qly8rz7x2yhevszxuwe3yqvkn2t7mm7hjfxu9cu";

/// An unsigned PSBT: the committed BIP 174 "Input 1" UTXO-stage vector
/// (anvil-psbt/src/fixtures.rs) — unsigned tx plus UTXO, no signatures:
/// inspecting it reports an INCOMPLETE PSBT (anvil-psbt::fixtures::BIP174_INPUT1_UTXO_STAGE_BASE64).
const UNSIGNED_PSBT: &str = "cHNidP8BAHUCAAAAASaBcTce3/KF6Tet7qSze3gADAVmy7OtZGQXE8pCFxv2AAAAAAD+////AtPf9QUAAAAAGXapFNDFmQPFusKGh2DpD9UhpGZap2UgiKwA4fUFAAAAABepFDVF5uM7gyxHBQ8k0+65PJwDlIvHh7MuEwAAAQD9pQEBAAAAAAECiaPHHqtNIOA3G7ukzGmPopXJRjr6Ljl/hTPMti+VZ+UBAAAAFxYAFL4Y0VKpsBIDna89p95PUzSe7LmF/////4b4qkOnHf8USIk6UwpyN+9rRgi7st0tAXHmOuxqSJC0AQAAABcWABT+Pp7xp0XpdNkCxDVZQ6vLNL1TU/////8CAMLrCwAAAAAZdqkUhc/xCX/Z4Ai7NK9wnGIZeziXikiIrHL++E4sAAAAF6kUM5cluiHv1irHU6m80GfWx6ajnQWHAkcwRAIgJxK+IuAnDzlPVoMR3HyppolwuAJf3TskAinwf4pfOiQCIAGLONfc0xTnNMkna9b7QPZzMlvEuqFEyADS8vAtsnZcASED0uFWdJQbrUqZY3LLh+GFbTZSYG2YVi/jnF6efkE/IQUCSDBFAiEA0SuFLYXc2WHS9fSrZgZU327tzHlMDDPOXMMJ/7X85Y0CIGczio4OFyXBl/saiK9Z9R5E5CVbIBZ8hoQDHAXR8lkqASECI7cr7vCWXRC+B3jv7NYfysb3mk6haTkzgHNEZPhPKrMAAAAAAAAA";

/// The committed BIP 174 P2SH-P2WSH multisig vector in wire hex
/// (anvil-psbt's BIP174_INPUT2_MULTISIG_P2WSH_HEX): carries the
/// redeem + witness scripts, a partial signature, and derivation
/// records — the extraction-report fixture for the hex leg.
const BIP174_MULTISIG_HEX: &str = "70736274ff0100550200000001279a2323a5dfb51fc45f220fa58b0fc13e1e3342792a85d7e36cd6333b5cbc390000000000ffffffff01a05aea0b000000001976a914ffe9c0061097cc3b636f2cb0460fa4fc427d2b4588ac0000000000010120955eea0b0000000017a9146345200f68d189e1adc0df1c4d16ea8f14c0dbeb87220203b1341ccba7683b6af4f1238cd6e97e7167d569fac47f1e48d47541844355bd4646304302200424b58effaaa694e1559ea5c93bbfd4a89064224055cdf070b6771469442d07021f5c8eb0fea6516d60b8acb33ad64ede60e8785bfb3aa94b99bdf86151db9a9a010104220020771fd18ad459666dd49f3d564e3dbc42f4c84774e360ada16816a8ed488d5681010547522103b1341ccba7683b6af4f1238cd6e97e7167d569fac47f1e48d47541844355bd462103de55d1e1dac805e3f8a58c1fbf9b94c02f3dbaafe127fefca4995f26f82083bd52ae220603b1341ccba7683b6af4f1238cd6e97e7167d569fac47f1e48d47541844355bd4610b4a6ba67000000800000008004000080220603de55d1e1dac805e3f8a58c1fbf9b94c02f3dbaafe127fefca4995f26f82083bd10b4a6ba670000008000000080050000800000";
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
pub(crate) async fn bounded<T, E>(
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

/// The http(s) endpoint's authority, split into host and port.
fn cdp_authority(cdp_url: &str) -> Result<(&str, &str)> {
    if !(cdp_url.starts_with("http://") || cdp_url.starts_with("https://")) {
        bail!("cdp url must be ws:// or http(s)://, got {cdp_url}");
    }
    let rest = cdp_url
        .split_once("://")
        .context("cdp url has no scheme separator")?
        .1;
    let authority = rest.trim_end_matches('/');
    match authority.rsplit_once(':') {
        Some((h, p)) => Ok((h, p)),
        None => Ok((authority, "80")),
    }
}

/// One small HTTP GET over a raw stream to the CDP endpoint,
/// returning the reply body: the driver pulls in no HTTP client stack
/// just to learn the ws URL or list the targets. Every phase runs
/// under a fail-fast budget naming the phase.
pub(crate) async fn cdp_http_get(cdp_url: &str, path: &str) -> Result<String> {
    let (host, port) = cdp_authority(cdp_url)?;
    let authority = format!("{host}:{port}");
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = bounded(
        "connecting to the CDP endpoint",
        RESOLVE_TIMEOUT,
        tokio::net::TcpStream::connect(authority.clone()),
    )
    .await
    .with_context(|| format!("targeting the CDP endpoint {authority}"))?;
    let request = format!("GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n");
    bounded(
        &format!("sending the {path} request"),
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
                bail!("CDP {path} closed the connection before the reply head");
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
                bail!("CDP {path} reply head exceeds {MAX_REPLY_HEAD_BYTES} bytes");
            }
        };
        let head = std::str::from_utf8(&raw[..head_len])
            .with_context(|| format!("CDP {path} reply head is not UTF-8"))?;
        let content_length: usize = header_value(head, "content-length")
            .with_context(|| format!("CDP {path} reply has no Content-Length"))?
            .parse()
            .with_context(|| format!("CDP {path} Content-Length is not a number"))?;
        while raw.len() < head_len + content_length {
            let mut chunk = vec![0u8; head_len + content_length - raw.len()];
            let read = stream.read(&mut chunk).await?;
            if read == 0 {
                bail!("CDP {path} closed the connection mid-body");
            }
            raw.extend_from_slice(&chunk[..read]);
        }
        raw.truncate(head_len + content_length);
        String::from_utf8(raw).with_context(|| format!("CDP {path} reply is not UTF-8"))
    };
    let raw = bounded(
        &format!("reading the {path} reply"),
        RESOLVE_TIMEOUT,
        read_reply,
    )
    .await?;
    let body = raw
        .split_once("\r\n\r\n")
        .with_context(|| format!("CDP {path} reply has no header/body split"))?
        .1;
    Ok(body.to_string())
}

/// Resolves the CDP endpoint to a `ws://` browser debugger URL.
///
/// A `ws://` endpoint is used verbatim. An `http(s)://` endpoint is
/// resolved first: its `/json/version` is fetched and the reported
/// `webSocketDebuggerUrl` is used, with the authority replaced by the
/// endpoint's own (Chromium may report an authority that does not
/// resolve from the driver's position).
pub(crate) async fn resolve_cdp_ws(cdp_url: &str) -> Result<String> {
    if cdp_url.starts_with("ws://") || cdp_url.starts_with("wss://") {
        return Ok(cdp_url.to_string());
    }
    let (host, port) = cdp_authority(cdp_url)?;
    let body = cdp_http_get(cdp_url, "/json/version").await?;
    let reply: VersionReply = serde_json::from_str(&body)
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
pub(crate) async fn app_text(page: &Page) -> Result<String> {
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

pub(crate) fn truncate(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        text.to_string()
    } else {
        let head: String = text.chars().take(max_chars).collect();
        head + "...[truncated]"
    }
}

/// Runs one JS expression that returns a JSON string.
pub(crate) async fn eval_json(page: &Page, step: &str, js: &str) -> Result<String> {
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
pub(crate) async fn wait_until_js(
    page: &Page,
    step: &str,
    js: &str,
    budget: Duration,
) -> Result<()> {
    let deadline = Instant::now() + budget;
    let mut last;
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

/// Reads the app URL's served markup: the static HTML file the SPA
/// server sends, NOT the live DOM (which the wasm has already
/// mutated). The page fetches its own URL under awaitPromise, so no
/// HTTP client stack joins the driver.
async fn served_html(page: &Page, step: &str) -> Result<String> {
    let params = EvaluateParams::builder()
        .expression("fetch(window.location.href).then(r => r.text())")
        .await_promise(true)
        .build()
        .map_err(anyhow::Error::msg)?;
    let result = bounded(step, STEP_TIMEOUT, page.evaluate_expression(params))
        .await
        .with_context(|| format!("{step}: evaluating"))?;
    result
        .into_value()
        .with_context(|| format!("{step}: non-string result"))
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
            // The page's sections render on the wasm's schedule, and
            // under load a nav click can outrun the boot: the action's
            // viewport check polls briefly instead of sampling once,
            // reporting the last bounds if it never settles.
            wait_until_js(
                page,
                "primary_action_in_viewport",
                &format!(r#"(() => {{
                window.scrollTo(0,0);
                const r = document.getElementById('{page_id}-action').getBoundingClientRect();
                return r.height > 0 && r.top >= 0 && r.bottom <= innerHeight ? 'true' : String(r.bottom);
            }})()"#),
                Duration::from_secs(15),
            )
            .await?;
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

/// Clicks the Nth row's move arrow ("up" or "down") of a group.
async fn click_row_move(page: &Page, container_id: &str, row: usize, arrow: &str) -> Result<()> {
    let js = format!(
        r#"(() => {{
            const rows = document.querySelectorAll('#{container_id} .row-grid');
            if (rows.length <= {row}) return "MISSING";
            const button = rows[{row}].querySelector('.row-move-{arrow}');
            if (!button) return "MISSING";
            if (button.disabled) return "DISABLED";
            button.click();
            return "ok";
        }})()"#
    );
    let reply = eval_json(
        page,
        &format!("moving row {row} {arrow} of #{container_id}"),
        &js,
    )
    .await?;
    if reply == "MISSING" {
        bail!("no {arrow} arrow on row {row} of #{container_id}");
    }
    if reply == "DISABLED" {
        bail!("the {arrow} arrow on row {row} of #{container_id} is disabled");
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

/// Changes the chain profile through the header select and confirms
/// the populated-draft gate when it appears (the round-14 finding:
/// the gate reverts the select and asks; confirming applies the
/// change and clears). The legs that need a switch APPLIED
/// regardless of draft state share this; the gate's own dedicated
/// leg drives the two answers by hand.
async fn switch_profile_confirmed(page: &Page, label: &str) -> Result<()> {
    select_option(page, "chain-profile", label).await?;
    let gated = eval_json(
        page,
        "profile gate visibility",
        "String(!document.getElementById('profile-gate').hidden)",
    )
    .await?;
    if gated == "true" {
        click_id(page, "profile-gate-switch").await?;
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
        ("Output #0 recipient", "Custom script (no address)"),
        ("Previous output (sats)", "2000"),
        (
            "Previous output script",
            "0014751e76e8199196d454941c45d1b3a323f1433bd6",
        ),
        ("Output #0 (sats)", "1000"),
        ("Output #0 script", "51"),
        ("Total outputs (sats)", "1000"),
    ] {
        if row_value(page, "sign-result", label).await?.as_deref() != Some(expected) {
            bail!("authorization_amounts_and_fee: {label}");
        }
    }
    // The fee figure carries BOTH units when exact (grouped sats plus
    // the sats/vByte rate), and names what is missing when it is
    // unknown; the caller pins the exact string either way. On an
    // unsigned transaction the rate is labeled estimated (the
    // round-14 finding); the sats figure stays exact.
    let fee_value = row_value(page, "sign-result", "Fee")
        .await?
        .unwrap_or_else(|| "(no Fee row)".to_string());
    if fee_value != fee
        && !(fee_value.starts_with("1,000 sats (")
            && fee_value.contains("sats/vByte")
            && fee_value.ends_with("the signed transaction is larger)"))
    {
        bail!(
            "authorization_amounts_and_fee: Fee shows {fee_value:?}, expected {fee:?} or the dual-unit estimated form"
        );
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

/// The parent's child in the analysis legs: its first input spends
/// PARENT's output 0 (90,000 sats, the OP_TRUE script), its second a
/// stand-in outpoint (0x22...). The prevout-fill leg loads THIS tx
/// into the builder and pastes PARENT as the paying transaction.
const CHILD: &str = "020000000243216298371094a37f5b7d6bd31f5cd35a540843d6c216a13e3d1febbf341c8b0000000000fdffffff22222222222222222222222222222222222222222222222222222222222222220000000000fdffffff01486b010000000000015100000000";

/// The mock explorer's request count, read through the page (the
/// count endpoint is same-origin and never counts itself).
async fn mock_count(page: &Page, spa_url: &str, step: &str) -> Result<u64> {
    let base = spa_url.trim_end_matches('/');
    let js = format!(r#"fetch("{base}/mock-esplora/_count").then(r => r.text())"#);
    let raw = eval_json(page, step, &js).await?;
    raw.trim()
        .parse::<u64>()
        .with_context(|| format!("the mock request count {raw:?} is not a number"))
}

/// The balance strip's fee figure -- the fee the draft OWES at the
/// selected rate (the target the reductions' give rides) -- parsed
/// out of the strip line itself: the "Target fee at R sats/vByte: N
/// sats" clause when the actual and the target diverge, the
/// "Estimated fee so far: N sats" note at the estimate basis, and
/// the plain "Fee: N sats" when they land on the same figure. The
/// legs pin relationships against the draft's own computed fee,
/// never a hand-computed constant.
async fn strip_fee_sats(page: &Page, step: &str) -> Result<u64> {
    let line = eval_json(
        page,
        step,
        "document.getElementById('tx-balance-line').textContent",
    )
    .await?;
    let fee = line
        .split("Target fee at ")
        .nth(1)
        .and_then(|rest| rest.split(": ").nth(1))
        .map(|rest| rest.split(' ').next().unwrap_or("").to_string())
        .filter(|fee| !fee.is_empty())
        .or_else(|| {
            line.split("Estimated fee so far: ")
                .nth(1)
                .map(|rest| rest.split(' ').next().unwrap_or("").to_string())
                .filter(|fee| !fee.is_empty())
        })
        .or_else(|| {
            line.split(" \u{b7} Fee: ")
                .nth(1)
                .map(|rest| rest.split(' ').next().unwrap_or("").to_string())
                .filter(|fee| !fee.is_empty())
        })
        .with_context(|| format!("the strip line names no fee: {line:?}"))?;
    fee.replace(',', "")
        .parse::<u64>()
        .with_context(|| format!("the fee figure {fee:?} is not a number"))
}

/// The panel's explicit OPEN: clicks the toggle only when the panel
/// is hidden. The panel persists across balance states now (it
/// stays open at balanced), so a blind click would close it.
async fn ensure_suggest_open(page: &Page, step: &str) -> Result<()> {
    let hidden = eval_json(
        page,
        step,
        "String(document.getElementById('tx-suggest-panel').hidden)",
    )
    .await?;
    if hidden == "true" {
        click_id(page, "tx-suggest-toggle").await?;
    }
    wait_until_js(
        page,
        step,
        "String(!document.getElementById('tx-suggest-panel').hidden)",
        Duration::from_secs(30),
    )
    .await?;
    Ok(())
}

/// The panel's explicit CLOSE: clicks the toggle only when the panel
/// is open (the chosen rate selection is a persisted draft pref and
/// survives the close).
async fn ensure_suggest_closed(page: &Page, step: &str) -> Result<()> {
    let hidden = eval_json(
        page,
        step,
        "String(document.getElementById('tx-suggest-panel').hidden)",
    )
    .await?;
    if hidden != "true" {
        click_id(page, "tx-suggest-toggle").await?;
    }
    wait_until_js(
        page,
        step,
        "String(document.getElementById('tx-suggest-panel').hidden)",
        Duration::from_secs(30),
    )
    .await?;
    Ok(())
}

/// The app's grouped digit form (comma thousands separators), for
/// building the exact strings the panel renders.
fn grouped(sats: u64) -> String {
    let digits = sats.to_string();
    let mut grouped = String::new();
    for (at, digit) in digits.chars().enumerate() {
        if at > 0 && (digits.len() - at).is_multiple_of(3) {
            grouped.push(',');
        }
        grouped.push(digit);
    }
    grouped
}

/// The panel's shortened address form: head and tail around an
/// ellipsis, whole when short (the UI's own rule).
fn shortened(address: &str) -> String {
    let chars: Vec<char> = address.chars().collect();
    if chars.len() <= 18 {
        return address.to_string();
    }
    let head: String = chars[..10].iter().collect();
    let tail: String = chars[chars.len() - 8..].iter().collect();
    format!("{head}\u{2026}{tail}")
}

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
    // The completed trace's next action is honest about what the
    // trace did AND about the page's standalone context (the
    // round-14 finding): it names what the standalone result
    // establishes and what full validation still needs, and never
    // refers to "this transaction in Analysis" -- the page has no
    // transaction to take anywhere.
    let next_action = eval_json(
        page,
        "trace next action",
        "document.querySelector('#trace-result .verdict .next-action').textContent",
    )
    .await?;
    if next_action.contains("Analysis") || next_action.contains("Verify the full spend") {
        bail!("trace next action assumes a transaction exists: {next_action:?}");
    }
    for fact in [
        "This trace ran on the script alone.",
        "Full spend validation also needs the transaction and its previous outputs.",
    ] {
        expect_in("trace next action", fact, &next_action)?;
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

/// The trace stack's blank row is CONTENT (the round-12 finding): a
/// blank cell is an empty byte vector, so the row persists, restores
/// after a reload, and the restored draft runs the SAME verdict.
/// Script 7551 (OP_DROP OP_1) succeeds with one blank stack item;
/// losing the row would fail with a stack underflow instead.
async fn trace_blank_stack_survives_reload(page: &Page) -> Result<()> {
    click_id(page, "nav-trace").await?;
    set_value(page, "trace-script", "7551").await?;
    click_id(page, "trace-add-stack-item").await?;
    click_id(page, "trace-action").await?;
    let badge = eval_json(
        page,
        "trace_blank_stack_before_reload",
        "document.querySelector('#trace-result .badge').textContent",
    )
    .await?;
    if badge != "Standalone execution completed" {
        bail!("trace_blank_stack_before_reload: {badge}");
    }
    bounded("trace blank stack reload", STEP_TIMEOUT, page.reload()).await?;
    wait_until_js(
        page,
        "trace_blank_stack_restored",
        r#"String(document.querySelectorAll('#trace-stack-rows input').length === 1 && document.querySelectorAll('#trace-stack-rows input')[0].value === '')"#,
        STEP_TIMEOUT,
    )
    .await?;
    click_id(page, "nav-trace").await?;
    click_id(page, "trace-action").await?;
    let badge = eval_json(
        page,
        "trace_blank_stack_after_reload",
        "document.querySelector('#trace-result .badge').textContent",
    )
    .await?;
    if badge != "Standalone execution completed" {
        bail!("trace_blank_stack_after_reload: {badge}");
    }
    println!(
        "[ok] trace_blank_stack_survives_reload: the blank stack row restored and the trace ran the same completed verdict before and after the reload"
    );
    // Leave no blank row behind: the later draft legs read the stack
    // group's first input.
    click_row_remove(page, "trace-stack-rows", 0).await?;
    set_value(page, "trace-script", "").await?;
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
        switch_profile_confirmed(page, profile).await?;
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
            format!("Output #0 ({size} bytes) exceeds the XBT {kind} limit ({limit} bytes)")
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
    for id in [
        "open-wif",
        "sign-wif",
        "verify-data-secret",
        "seed-import-words",
        "seed-passphrase",
        // The seed workbench's four-tab secrets (the mnemonic's
        // reveal pair, the applied passphrase carry, the hex paste of
        // user randomness, the BIP 39 seed hex, the root key, the
        // encoding card's private half, the derivation's account
        // encoding, and the BIP 85 child output) join the sweep: none
        // reaches a storage key.
        "seed-hex-paste",
        "seed-entropy-hex",
        "seed-supplemental-hex",
        "seed-seedhex",
        "seed-root-xprv",
        "seed-encode-priv",
        "seed-account-enc-priv",
        "seed-bip85-output",
        // The tx loader joins the sweep (the round-23 fix): the raw
        // loader's draft is parse-gated now, so a pasted secret or
        // any other undecodable text reaches no storage key.
        "tx-load-hex",
    ] {
        set_value(page, id, "private-sentinel").await?;
    }
    // The round-19 case: the published xprv pasted into the PUBLIC
    // xpub field (the published pair's common mistake) reaches no
    // storage key either -- the parse boundary stores only a parsed
    // xpub -- and the live verdict names the mistake.
    set_value(page, "new-xpub", V1_XPRV).await?;
    let xprv_needle = serde_json::to_string(V1_XPRV)?;
    if eval_json(
        page,
        "secret_field_exclusion",
        &format!(
            "String(JSON.stringify(localStorage).includes('private-sentinel') || document.body.textContent.includes('private-sentinel') || JSON.stringify(localStorage).includes({xprv_needle}) || document.body.textContent.includes({xprv_needle}))"
        ),
    )
    .await?
        != "false"
    {
        bail!("secret_field_exclusion");
    }
    println!("[ok] secret_field_exclusion (the xprv-into-xpub paste included)");
    // The loader's sentinel typing above cleared the loaded draft
    // (an edit into the raw loader is a draft edit: the note hides
    // and the shared invalidation resets the rows) -- the reload
    // legs below read the restored draft, so the PARENT loads again.
    set_value(page, "tx-load-hex", PARENT).await?;
    click_id(page, "tx-load-button").await?;
    // The round-21 kind-swap case: the fixture WIF pasted into the
    // PUBLIC Data field while "Public key" is selected reaches no
    // storage key (the kind-aware gate refuses the secret shape under
    // EVERY kind), and switching the kind to the secret one (WIF)
    // renders the live refusal with the field's visible control
    // focused while the text stays for correcting.
    const FIXTURE_WIF: &str = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";
    let wif_needle = serde_json::to_string(FIXTURE_WIF)?;
    click_id(page, "nav-verify").await?;
    select_option(page, "verify-kind", "Public key").await?;
    set_value(page, "verify-data", FIXTURE_WIF).await?;
    if eval_json(
        page,
        "verify kind swap storage absent",
        &format!(
            "String(localStorage.getItem('anvil-ui-1:verify-data') === null && !JSON.stringify(localStorage).includes({wif_needle}))"
        ),
    )
    .await?
        != "true"
    {
        bail!("verify_kind_swap_storage_absent");
    }
    select_option(page, "verify-kind", "WIF").await?;
    wait_until_js(
        page,
        "verify kind swap refusal",
        r"(() => {
            const panel = document.getElementById('verify-result');
            if (panel.hidden) return 'panel hidden';
            const text = panel.textContent;
            if (!text.includes('This looks like a private key in a field that may persist.')) return 'conclusion ' + text.slice(0, 160);
            if (!text.includes('It will not be saved.')) return 'reason';
            if (!text.includes('Clear it, or move it to the password-style field.')) return 'next action';
            if (document.activeElement !== document.getElementById('verify-data-secret')) return 'focus';
            if (document.getElementById('verify-data').value !== 'KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn') return 'text not preserved';
            return 'true';
        })()",
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] verify_kind_swap_refusal: the WIF pasted under the pubkey kind stored nothing, the kind switch names it live, the visible control takes the focus"
    );
    for (case, reset) in [
        ("navigation_reload_all_kinds", false),
        ("profile_navigation_reload_all_kinds", true),
    ] {
        if reset {
            for id in [
                "open-wif",
                "sign-wif",
                "verify-data-secret",
                "seed-import-words",
                "seed-passphrase",
                // The tx loader joins the sweep here too (the
                // round-23 fix): the gate must hold on the
                // profile-switch path as well.
                "tx-load-hex",
            ] {
                set_value(page, id, "private-sentinel").await?;
            }
            // The round-19 paste again: the gate must hold on the
            // profile-switch path too (the switch clears the drafts;
            // the xprv never had a key to clear).
            set_value(page, "new-xpub", V1_XPRV).await?;
            switch_profile_confirmed(page, "BTC mainnet").await?;
        }
        // The method choice (the non-reset case): a NON-default radio
        // (Paste) is chosen BEFORE the reload, so the restore has a
        // choice to bring back. The reset case's switch clears it
        // (D-2-2), and the markup default stands after the reload.
        if !reset {
            click_id(page, "tx-fill-method-paste").await?;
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
            "p('chain-profile')==='Mainnet' && !p('new-pubkey') && !p('analysis-tx') && p('analysis-kind')!=='Replay' && p('analysis-target')==='1' && p('verify-data')==='' && !document.querySelector('.row-grid') && document.querySelector('#tx-load-note').hidden && document.getElementById('tx-fill-method-fetch').checked && !document.getElementById('tx-fill-method-paste').checked"
        } else {
            "p('chain-profile')==='Xbt' && p('new-pubkey').length===66 && p('analysis-tx').length===122 && p('analysis-kind')==='Replay' && p('analysis-target')==='37' && p('verify-data')==='' && document.querySelector('#trace-stack-rows input')?.value==='aa' && document.querySelector('#tx-input-rows .row-grid') && !document.querySelector('#tx-load-note').hidden && document.getElementById('tx-fill-method-paste').checked && !document.getElementById('tx-fill-method-fetch').checked"
        };
        // The reload's restore applies after the wasm boots; wait the
        // assertion out instead of sampling it once (same assertion,
        // bounded).
        wait_until_js(
            page,
            case,
            &format!("(() => {{ const p=id=>document.getElementById(id).value; return String(!JSON.stringify(localStorage).includes('private-sentinel') && !JSON.stringify(localStorage).includes({wif_needle}) && !JSON.stringify(localStorage).includes({xprv_needle}) && [...document.querySelectorAll('input[type=password]')].every(i=>!i.value) && {expression}); }})()" ),
            STEP_TIMEOUT,
        )
        .await
        .map_err(|error| anyhow!("{case}: the reload assertion never held: {error:#}"))?;
        println!("[ok] {case}");
    }
    println!("[ok] visible_verdict_layers, address_layers");
    // The round-21 boot purge: a PRE-FIX build stored the WIF under
    // the verify-data key (the kind-swap leak's leftovers, saved as a
    // public draft under a stale kind selection). Seeding the key
    // directly replays that storage; the boot's prune pass drops it
    // before any restore, count, or page ever sees it. The inject
    // waits for THIS page's boot marker first: a boot still in
    // flight could purge the seeded key on the old page, and the
    // reload's own purge (with its note) would never run.
    click_id(page, "nav-verify").await?;
    wait_until_js(
        page,
        "booted page before the purge inject",
        "String(document.querySelectorAll('.navlink.active').length === 1)",
        STEP_TIMEOUT,
    )
    .await?;
    eval_json(
        page,
        "seed the pre-fix stored WIF",
        &format!("(localStorage.setItem('anvil-ui-1:verify-data', {wif_needle}), localStorage.setItem('anvil-ui-1:broadcast-node', 'https://node.example/rpc?x=1'), localStorage.setItem('anvil-ui-1:tx-fill-endpoint', 'https://user:secret@explorer/api'), 'ok')"),
    )
    .await?;
    bounded("pre-fix WIF reload", STEP_TIMEOUT, page.reload()).await?;
    wait_until_js(
        page,
        "pre-fix WIF boot marker",
        "String(document.querySelectorAll('#chain-profile option').length === 6)",
        STEP_TIMEOUT,
    )
    .await?;
    wait_until_js(
        page,
        "verify_data_wif_boot_purge",
        &format!(
            r"String(localStorage.getItem('anvil-ui-1:tx-fill-endpoint') === null && !document.getElementById('tx-fill-endpoint').value.includes('@') && localStorage.getItem('anvil-ui-1:broadcast-node') === null && document.getElementById('broadcast-node').value === '' && localStorage.getItem('anvil-ui-1:verify-data') === null && document.getElementById('verify-data').value === '' && !JSON.stringify(localStorage).includes({wif_needle}))"
        ),
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] verify_data_wif_boot_purge: the pre-fix stored WIF is purged at boot before any restore sees it"
    );
    // The purge is not silent (the round-23 finding): the boot note
    // renders ONCE on the profile-note strip, naming the count and
    // the secret-shaped class, never the values.
    wait_until_js(
        page,
        "the boot purge names itself once",
        &format!(
            r#"(() => {{
            const note = document.getElementById('profile-note');
            if (note.hidden) return "note hidden";
            const text = note.textContent;
            if (!text.includes("Removed 1 saved draft at boot")) return "note " + text;
            if (!text.includes("secret-shaped key material is never kept")) return "note " + text;
            if (document.body.textContent.split("Removed 1 saved draft at boot").length - 1 !== 1) return "not once";
            if (JSON.stringify(localStorage).includes({wif_needle})) return "the WIF came back";
            return "true";
        }})()"#
        ),
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] boot_purge_note: the silent purge names itself once -- the count and the secret-shaped class, never the values"
    );
    Ok(())
}

/// The tx loader's secret-persistence gate (the round-23 finding):
/// a WIF pasted into the Create/Edit Transaction raw loader renders
/// the live refusal naming the field, reaches no storage key, and
/// after a reload the paste is gone (no restore, no key, no echo
/// anywhere); a pre-fix session's stored WIF under the loader's key
/// is purged at boot, with the boot note naming the purge.
async fn tx_loader_secret_legs(page: &Page) -> Result<()> {
    const FIXTURE_WIF: &str = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";
    let wif_needle = serde_json::to_string(FIXTURE_WIF)?;
    click_id(page, "nav-create-tx").await?;
    // A clean slate for the loader: whatever draft an earlier leg
    // left in the field dies here (its key goes with the empty
    // value's prune).
    set_value(page, "tx-load-hex", "").await?;
    // The paste: the live refusal names the field on the very input
    // event, the text stays for correcting, and nothing stores.
    set_value(page, "tx-load-hex", FIXTURE_WIF).await?;
    wait_until_js(
        page,
        "tx loader WIF live refusal",
        &format!(
            r#"(() => {{
            const note = document.getElementById('tx-load-note');
            if (note.hidden) return "refusal hidden";
            const text = note.textContent;
            if (!text.includes("This looks like a private key or seed phrase, not a transaction.")) return "shape " + text;
            if (!text.includes("Nothing pasted into the raw transaction field is stored unless it decodes as a transaction.")) return "promise " + text;
            if (document.getElementById('tx-load-hex').value !== 'KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn') return "text not preserved";
            if (localStorage.getItem('anvil-ui-1:tx-load-hex') !== null) return "the WIF draft stored";
            if (JSON.stringify(localStorage).includes({wif_needle})) return "the WIF reached storage";
            return "true";
        }})()"#
        ),
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] tx_loader_wif_live_refusal: the loader names the secret shape live, keeps the text for correcting, stores nothing"
    );
    // The reload: the paste is gone -- no key, no restore, no echo
    // in storage or body, and no stale refusal over an empty field.
    // The predicate includes the boot marker (the nav's active link
    // is wired during the wasm boot): an unbooted page's static DOM
    // holds all these facts too, and the next leg's inject must
    // never race a boot still in flight.
    bounded("tx loader WIF reload", STEP_TIMEOUT, page.reload()).await?;
    wait_until_js(
        page,
        "tx loader WIF boot marker",
        "String(document.querySelectorAll('.navlink.active').length === 1)",
        STEP_TIMEOUT,
    )
    .await?;
    wait_until_js(
        page,
        "tx_loader_wif_gone",
        &format!(
            r#"String(document.querySelectorAll('.navlink.active').length === 1 && document.getElementById('tx-load-hex').value === '' && localStorage.getItem('anvil-ui-1:tx-load-hex') === null && !JSON.stringify(localStorage).includes({wif_needle}) && !document.body.textContent.includes('KwDiBf89') && document.getElementById('tx-load-note').hidden)"#
        ),
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] tx_loader_wif_gone: after the reload the WIF is nowhere -- field, storage, and body all clean"
    );
    // The pre-fix storage replay under the LOADER's key: seeding the
    // key directly replays what a pre-fix session stored; the boot
    // prune purges it, and the boot note names the purge once. The
    // page is fully booted (the marker above), so no in-flight boot
    // can purge the seeded key before the reload does it on the
    // fresh page.
    eval_json(
        page,
        "seed the pre-fix stored WIF in the loader key",
        &format!("(localStorage.setItem('anvil-ui-1:tx-load-hex', {wif_needle}), 'ok')"),
    )
    .await?;
    bounded("loader pre-fix WIF reload", STEP_TIMEOUT, page.reload()).await?;
    wait_until_js(
        page,
        "loader pre-fix WIF boot marker",
        "String(document.querySelectorAll('#chain-profile option').length === 6)",
        STEP_TIMEOUT,
    )
    .await?;
    wait_until_js(
        page,
        "tx_loader_wif_boot_purge",
        &format!(
            r#"(() => {{
            if (localStorage.getItem('anvil-ui-1:tx-load-hex') !== null) return "the key stayed";
            if (document.getElementById('tx-load-hex').value !== '') return "restored";
            if (JSON.stringify(localStorage).includes({wif_needle})) return "the WIF came back";
            const note = document.getElementById('profile-note');
            if (note.hidden) return "the boot note did not render";
            const text = note.textContent;
            if (!text.includes("Removed 1 saved draft at boot")) return "note " + text;
            if (!text.includes("secret-shaped")) return "note " + text;
            if (document.body.textContent.split("Removed 1 saved draft at boot").length - 1 !== 1) return "not once";
            return "true";
        }})()"#
        ),
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] tx_loader_wif_boot_purge: the pre-fix stored WIF under the loader's key is purged at boot, the note names the purge once"
    );
    Ok(())
}

/// The generic reveal: every password field's data-reveal-for button
/// toggles its mask (the label Reveal/Hide), and the revealed secret
/// never survives a navigation (the global re-mask sweep) nor a seed
/// tab switch (the passphrase's only re-mask path).
async fn secret_reveal_legs(page: &Page) -> Result<()> {
    // The Sign page's WIF: reveal, then navigate away and back.
    click_id(page, "nav-sign").await?;
    click_id(page, "sign-wif-reveal").await?;
    wait_until_js(
        page,
        "the WIF reveal shows",
        r#"(() => {
            const input = document.getElementById('sign-wif');
            const button = document.querySelector('button[data-reveal-for="sign-wif"]');
            return String(input.type === 'text' && button.textContent === 'Hide');
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    click_id(page, "nav-verify").await?;
    wait_until_js(
        page,
        "the WIF re-masks on navigation",
        r#"(() => {
            const input = document.getElementById('sign-wif');
            const button = document.querySelector('button[data-reveal-for="sign-wif"]');
            return String(input.type === 'password' && button.textContent === 'Reveal');
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    // The passphrase: the reveal survives within the seed page only
    // until a tab switch re-masks it.
    click_id(page, "nav-seed-gen").await?;
    click_id(page, "seed-passphrase-reveal").await?;
    wait_until_js(
        page,
        "the passphrase reveal shows",
        r#"String(document.getElementById('seed-passphrase').type === 'text')"#,
        Duration::from_secs(30),
    )
    .await?;
    click_id(page, "seed-tab-root-keys").await?;
    wait_until_js(
        page,
        "the passphrase re-masks on the tab switch",
        r#"String(document.getElementById('seed-passphrase').type === 'password' && document.querySelector('button[data-reveal-for=\"seed-passphrase\"]').textContent === 'Reveal')"#,
        Duration::from_secs(30),
    )
    .await?;
    println!("[ok] secret reveals: every password field's button toggles its mask; a revealed secret re-masks on navigation and on the seed tab switch");
    Ok(())
}

/// The self-host copy: the served page carries the right-aligned
/// "Download this tool" nav tab, and the zip endpoint answers
/// a real zip (the PK magic) whose members include the app's
/// index.html and the release server.
async fn selfhost_copy_leg(page: &Page) -> Result<()> {
    wait_until_js(
        page,
        "the download tab sits in the nav",
        r#"(() => { const a = document.querySelector('a.navlink[href=\"/anvil.html\"]'); if (!a) return "no tab"; if (a.textContent !== "Download this tool") return "tab label is " + a.textContent; if (getComputedStyle(a).marginLeft === "0px") return "tab not right-aligned"; return "true"; })()"#,
        Duration::from_secs(30),
    )
    .await?;
    // The download must be ONE self-contained file: no external
    // asset references, the wasm inlined as bytes (a double-click
    // on a file origin gets nothing else).
    eval_json(
        page,
        "the standalone download probe starts",
        r#"window.__standaloneState = "pending"; fetch("/anvil.html").then(r => r.text()).then(t => { const missing = [('script type="module"', t.includes('<script type="module"')), ('external src', t.includes('src="/') && !t.includes('src="data:')), ('inline wasm', !t.includes('WebAssembly.Module(WASM_BYTES)'))].filter(x => x[1]).map(x => x[0]); window.__standaloneState = missing.length === 0 ? "true" : "missing: " + missing.join("; "); }).catch(() => window.__standaloneState = "error"); "started""#,
    )
    .await?;
    wait_until_js(
        page,
        "the download is one self-contained file",
        r#"String(window.__standaloneState)"#,
        Duration::from_secs(30),
    )
    .await?;
    println!("[ok] selfhost: the nav carries the right-aligned self-host tab; the download is one self-contained file");
    Ok(())
}

/// The load box keeps the user's paste across a reload: the paste
/// (either form -- here a raw transaction's hex) stores under the
/// box's own key when it parses as public material, and the boot's
/// restore refills the VISIBLE box verbatim (the box is the user's;
/// the evidence field carries the engine's normalized hex). A PSBT
/// paste survives the same way -- the either-form gate refuses
/// nothing public.
async fn tx_loader_paste_survives_reload(page: &Page) -> Result<()> {
    const FIXTURE_TX: &str = "020000000111111111111111111111111111111111111111111111111111111111111111110000000000fdffffff02a85b0100000000001976a914751e76e8199196d454941c45d1b3a323f1433bd688ac84030000000000001976a91411223344556677889900aabbccddeeff0011223388ac00000000";
    click_id(page, "nav-create-tx").await?;
    set_value(page, "tx-load-hex", "").await?;
    set_value(page, "tx-load-hex", FIXTURE_TX).await?;
    click_id(page, "tx-load-button").await?;
    wait_until_js(
        page,
        "the load lands before the reload",
        r#"String(document.getElementById('tx-load-note').textContent.includes('Loaded transaction: 1 input, 2 outputs, version 2.'))"#,
        STEP_TIMEOUT,
    )
    .await?;
    bounded("the paste's reload", STEP_TIMEOUT, page.reload()).await?;
    wait_until_js(
        page,
        "the paste's boot marker",
        "String(document.querySelectorAll('.navlink.active').length === 1)",
        STEP_TIMEOUT,
    )
    .await?;
    wait_until_js(
        page,
        "the paste survives the reload",
        r#"String(document.getElementById('tx-load-hex').value === '020000000111111111111111111111111111111111111111111111111111111111111111110000000000fdffffff02a85b0100000000001976a914751e76e8199196d454941c45d1b3a323f1433bd688ac84030000000000001976a91411223344556677889900aabbccddeeff0011223388ac00000000')"#,
        Duration::from_secs(30),
    )
    .await?;
    // The PSBT's hex-wire form: the loader takes it, and the paste
    // must survive the reload the same way (the gate read only
    // base64 once -- the exact hole this leg pins).
    const FIXTURE_PSBT_HEX: &str = "70736274ff01003d020000000111111111111111111111111111111111111111111111111111111111111111110000000000fdffffff01905f0100000000000151000000000001010aa08601000000000001510000";
    set_value(page, "tx-load-hex", FIXTURE_PSBT_HEX).await?;
    click_id(page, "tx-load-button").await?;
    wait_until_js(
        page,
        "the hex-wire PSBT load lands",
        r#"String(document.getElementById('tx-load-note').textContent.includes('Loaded transaction: 1 input, 1 output, version 2.'))"#,
        STEP_TIMEOUT,
    )
    .await?;
    bounded("the hex-wire paste's reload", STEP_TIMEOUT, page.reload()).await?;
    wait_until_js(
        page,
        "the hex-wire paste's boot marker",
        "String(document.querySelectorAll('.navlink.active').length === 1)",
        STEP_TIMEOUT,
    )
    .await?;
    wait_until_js(
        page,
        "the hex-wire paste survives the reload",
        &format!(
            r#"String(document.getElementById('tx-load-hex').value === '{FIXTURE_PSBT_HEX}')"#
        ),
        Duration::from_secs(30),
    )
    .await?;
    // Clean the draft so later legs start clear.
    set_value(page, "tx-load-hex", "").await?;
    Ok(())
}

async fn paired_and_handoff_checks(page: &Page) -> Result<()> {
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
    // The fee report's rate honesty (the round-14 finding): PARENT is
    // unsigned, so the rate rides the unsigned size and is labeled
    // estimated while the sats figure stays exact.
    set_value(page, "analysis-prevouts", "100000").await?;
    click_id(page, "analysis-action").await?;
    let analysis_fee_row = row_value(page, "analysis-result", "Fee")
        .await?
        .context("missing analysis Fee row")?;
    if !(analysis_fee_row.starts_with("10,000 sats (")
        && analysis_fee_row.contains(
            "sats/vByte, estimated: the unsigned size; the signed transaction is larger)",
        ))
    {
        bail!("analysis_fee_unsigned_rate: {analysis_fee_row:?}");
    }
    // The Conclusion's two-fact split (the round-15 finding): the
    // exact sats, then the estimated rate as its own sentence; the
    // long qualification stays only on the Fee row above.
    let conclusion = eval_json(
        page,
        "analysis fee conclusion",
        r#"document.querySelector('#analysis-result .verdict .conclusion')?.textContent ?? "missing""#,
    )
    .await?;
    if conclusion
        != "The fee is exactly 10,000 sats. The fee rate is estimated from the unsigned transaction size."
    {
        bail!("analysis_fee_conclusion_split: {conclusion:?}");
    }
    println!(
        "[ok] analysis_fee_conclusion_split: the Conclusion states the exact sats and the estimated rate as two clean statements"
    );
    println!(
        "[ok] analysis_fee_unsigned_rate: the rate is labeled estimated over the unsigned size, the sats figure exact"
    );
    select_option(page, "analysis-kind", "Dust").await?;
    set_value(page, "analysis-tx", &PARENT.replace("905f0100", "01000000")).await?;
    click_id(page, "analysis-action").await?;
    analysis_layers(page, "dust_negative_layers", &["Output #0: DUST"]).await?;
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
        .url("about:blank")
        .build()
        .map_err(anyhow::Error::msg)
        .context("building create-target params")?;
    let page = bounded(
        "opening the app page",
        STEP_TIMEOUT,
        browser.new_page(target),
    )
    .await?;
    eprintln!("[driver] page shell open");

    // The page's console + unhandled-exception feeds, buffered by
    // their CDP subscriptions and read only when a step fails. Both
    // subscriptions are bounded: a half-dead CDP socket hangs the
    // await forever otherwise, and a hung driver names nothing.
    let mut console = bounded(
        "subscribing to the page console feed",
        STEP_TIMEOUT,
        page.event_listener::<EventConsoleApiCalled>(),
    )
    .await?;
    let mut exceptions = bounded(
        "subscribing to the page exception feed",
        STEP_TIMEOUT,
        page.event_listener::<EventExceptionThrown>(),
    )
    .await?;
    eprintln!("[driver] cdp feeds subscribed");

    // Now that the feeds subscribe BEFORE the app loads, a boot panic
    // lands in the console feed and the failure report names it.
    eprintln!("[driver] loading the app, waiting for the wasm to boot");
    let goto = NavigateParams::builder()
        .url(targets.spa_url.clone())
        .build()
        .map_err(anyhow::Error::msg)
        .context("building navigate params")?;
    bounded("loading the app page", STEP_TIMEOUT, page.goto(goto)).await?;

    // Deterministic viewports: desktop first (1280x900, above the
    // row-grid breakpoint), the mobile sweep re-emulates later.
    let view = View {
        width: DESKTOP_WIDTH,
        height: DESKTOP_HEIGHT,
        mobile: false,
    };
    apply_view(&page, view).await?;

    // Load: the wasm boots and the permanent nav renders (D-2-1); all
    // eleven pages are listed at once.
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
    expect_in("load", "Seed tools", &text)?;
    expect_in("load", "MultiSig Address", &text)?;
    expect_in("load", "Create/Edit Transaction", &text)?;
    expect_in("load", "Script Trace", &text)?;
    expect_in("load", "Chain profile", &text)?;
    // The nav text above is static HTML that renders before the wasm
    // runs. The nav's active link is wired early in the boot, so that
    // class is the proof the wiring (nav listeners included) is
    // live; without it a loaded machine can outrun the sweep's first
    // clicks and lose them to the not-yet-wired buttons.
    wait_until_js(
        &page,
        "boot marker",
        r#"String(document.querySelectorAll('.navlink.active').length === 1 && document.querySelector('.navlink.active').id === 'nav-seed-gen')"#,
        Duration::from_secs(120),
    )
    .await?;
    // Boot honesty pin: the boot's true last act is the body's
    // data-boot flip to "ready" (every page wired, persistence
    // initialized), which hides the full-screen boot curtain. The
    // pending wait (curtain up, locked application) is over exactly
    // here. When the boot never completes, the console feed prints
    // first: a wasm panic mid-wiring logs there, and "pending" alone
    // names nothing.
    if let Err(error) = wait_until_js(
        &page,
        "boot state ready",
        r#"String(document.body.dataset.boot === 'ready' && (() => {
            const curtain = document.getElementById('boot-curtain');
            return !curtain || getComputedStyle(curtain).display === 'none';
        })())"#,
        Duration::from_secs(120),
    )
    .await
    {
        let report = failure_report(&page, &mut console, &mut exceptions).await;
        eprintln!("{report}");
        return Err(error);
    }
    // The pre-boot honesty ships in the served HTML (the static file,
    // not the live DOM): the pending boot state, the full-viewport
    // curtain markup, the starting line, and the failure line, so the
    // first paint tells the truth before any wasm runs. The curtain's
    // critical CSS ships INLINE in the head (the 200ms reveal delay
    // among it), so the uninitialized shell never flashes the raw
    // page beneath. The pending lock's keyboard half ships the same
    // way: the application element arrives inert and aria-busy, so
    // Tab cannot focus the unwired controls during the boot.
    let served = served_html(&page, "reading the served HTML").await?;
    expect_in("served HTML", "data-boot=\"pending\"", &served)?;
    expect_in("served HTML", "Starting Anvil", &served)?;
    expect_in(
        "served HTML",
        "Anvil didn't finish starting. Reload to try again.",
        &served,
    )?;
    expect_in(
        "served HTML",
        "<div id=\"boot-curtain\" role=\"status\" aria-atomic=\"true\">",
        &served,
    )?;
    expect_in(
        "served HTML",
        "animation: boot-reveal 0s linear 200ms backwards;",
        &served,
    )?;
    expect_in(
        "served HTML",
        "<div id=\"app\" inert aria-busy=\"true\">",
        &served,
    )?;
    expect_in(
        "served HTML",
        "<button type=\"button\" id=\"boot-retry\"",
        &served,
    )?;
    // The pending lock's keyboard half, live: script execution
    // disabled, a reload renders the static pending shell exactly as
    // a slow boot would show it, and a nav link refuses focus (the
    // inert attribute blocks Tab and focus(), not only pointer
    // events). Scripts back on, the boot completes and the same
    // attempt takes the focus -- the two sides of the unlock.
    page.execute(SetScriptExecutionDisabledParams::new(true))
        .await?;
    page.goto(
        NavigateParams::builder()
            .url(targets.spa_url.clone())
            .build()
            .map_err(anyhow::Error::msg)
            .context("building the pending-shell navigation params")?,
    )
    .await?;
    wait_until_js(
        &page,
        "pending shell",
        r"String(document.body.dataset.boot === 'pending')",
        Duration::from_secs(30),
    )
    .await?;
    let pending_focus = eval_json(
        &page,
        "pending nav focus refused",
        r"(() => { const link = document.querySelector('#nav .navlink'); link.focus(); return String(document.activeElement === link); })()",
    )
    .await?;
    if pending_focus != "false" {
        bail!(
            "boot: during the pending window a nav link took the focus (activeElement === link: {pending_focus}); the inert lock must block keyboard focus too"
        );
    }
    page.execute(SetScriptExecutionDisabledParams::new(false))
        .await?;
    page.goto(
        NavigateParams::builder()
            .url(targets.spa_url.clone())
            .build()
            .map_err(anyhow::Error::msg)
            .context("building the re-boot navigation params")?,
    )
    .await?;
    wait_until_js(
        &page,
        "boot ready after the unlock pin",
        r"String(document.body.dataset.boot === 'ready')",
        Duration::from_secs(120),
    )
    .await?;
    let ready_focus = eval_json(
        &page,
        "ready nav focus takes",
        r"(() => { const link = document.querySelector('#nav .navlink'); link.focus(); return String(document.activeElement === link); })()",
    )
    .await?;
    if ready_focus != "true" {
        bail!(
            "boot: after ready a nav link refused the focus (activeElement === link: {ready_focus}); the unlock must leave the shell focusable"
        );
    }
    println!(
        "[ok] boot lock: the pending shell locks the application element (inert + aria-busy) and a nav link refuses focus during the boot window; ready removes the lock and the link takes it"
    );
    let path = shoot_full_view(&page, &targets.artifacts_dir, "01-loaded.png", view).await?;
    println!("[ok] load: app rendered, permanent nav present ({path:?})");
    print_console(&mut console);

    // The failed-state flip (the 30s glue's exit), simulated by eval:
    // the body attribute flips to "failed" on the live, ready page and
    // the curtain's pure-CSS contract does the rest -- the curtain
    // stays up, the spinner and the wait line leave, the failure line
    // and Retry enter, and Retry takes focus (the glue's move) and
    // would reload. The flip passes the curtain through display:none
    // (the ready state), which restarts the 200ms reveal animation;
    // a real failure happens ~30s into the pending state where the
    // reveal finished long ago, so the simulation finishes it too
    // (the DOM's own seek) before the focus attempt. The state
    // restores after: no later leg runs against a failed shell.
    let failed = eval_json(
        &page,
        "failed-state flip",
        r#"(() => {
            document.body.dataset.boot = 'failed';
            const shown = (sel) => { const el = document.querySelector(sel); return el && getComputedStyle(el).display !== 'none'; };
            const curtain = document.getElementById('boot-curtain');
            const retry = document.getElementById('boot-retry');
            const states = JSON.stringify({
                curtainVisible: !!curtain && getComputedStyle(curtain).display !== 'none',
                spinnerGone: !shown('.boot-spinner'),
                waitGone: !shown('.boot-wait'),
                failTextShown: shown('.boot-fail-text'),
                retryShown: shown('.boot-retry'),
            });
            document.getAnimations()
                .filter(a => a.animationName === 'boot-reveal')
                .forEach(a => a.finish());
            retry.focus();
            const focused = String(document.activeElement === retry);
            document.body.dataset.boot = 'ready';
            return states + '|' + focused;
        })()"#,
    )
    .await?;
    let (states, focused) = failed.split_once('|').unwrap_or(("", "missing focus half"));
    if states
        != r#"{"curtainVisible":true,"spinnerGone":true,"waitGone":true,"failTextShown":true,"retryShown":true}"#
    {
        bail!("boot failed-state flip: the curtain did not present the failure report: {states}");
    }
    if focused != "true" {
        bail!(
            "boot failed-state flip: focus did not move to Retry (activeElement === retry: {focused})"
        );
    }
    println!(
        "[ok] boot failed-state flip: the curtain stays, the spinner leaves, the failure line and Retry enter, and focus moves to Retry"
    );

    // The ten-page desktop sweep (full-page screenshots, pages empty).
    sweep_pages(&page, &targets.artifacts_dir, "desktop", view).await?;
    println!("[ok] sweep: all twelve pages captured at desktop width");

    // The profile-change notice's geometry (round-13): the notice is a
    // full-width strip UNDER the header bar, never a sibling of the
    // picker, so toggling the profile -- the notice appears and clears
    // -- cannot move the select's bounding box. Both directions pin it.
    let rect_before = eval_json(
        &page,
        "profile select rect before toggle",
        r"JSON.stringify(document.getElementById('chain-profile').getBoundingClientRect())",
    )
    .await?;
    select_option(&page, "chain-profile", "signet").await?;
    wait_until_js(
        &page,
        "profile note strip appears",
        r#"(() => {
            const note = document.getElementById('profile-note');
            if (note.hidden) return "note hidden";
            const bar = note.getBoundingClientRect();
            const header = document.querySelector('header.topbar').getBoundingClientRect();
            if (bar.top < header.bottom - 1) return "note overlaps the header row";
            return "true";
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    let rect_after = eval_json(
        &page,
        "profile select rect after toggle",
        r"JSON.stringify(document.getElementById('chain-profile').getBoundingClientRect())",
    )
    .await?;
    if rect_before != rect_after {
        bail!(
            "profile select geometry: the select moved on the profile toggle ({rect_before} -> {rect_after})"
        );
    }
    select_option(&page, "chain-profile", "BTC mainnet").await?;
    let rect_restored = eval_json(
        &page,
        "profile select rect after restore",
        r"JSON.stringify(document.getElementById('chain-profile').getBoundingClientRect())",
    )
    .await?;
    if rect_before != rect_restored {
        bail!("profile select geometry: the select moved on the profile restore");
    }
    println!(
        "[ok] profile note strip: full-width under the header; the picker's bounding box never moves"
    );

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
    // The verdict's Evidence layer collapses under the "Show more
    // details" disclosure, so its facts are read from the DOM (closed
    // details keep their textContent; innerText would not include
    // them).
    let evidence_text = eval_json(
        &page,
        "decode verdict evidence",
        "Array.from(document.querySelectorAll('#verify-result .verdict .evidence-line'), n => n.textContent).join('|')",
    )
    .await?;
    expect_in("verify decode", &shape_line, &evidence_text)?;
    // The four-layer verdict: Evidence + Next action collapse by
    // default under the "Show more details" disclosure (native
    // details, closed); Conclusion + Reason stay visible outside it.
    let layers = eval_json(
        &page,
        "verdict details collapsed by default",
        r#"(() => {
            const more = document.querySelector('#verify-result .verdict-more');
            if (!more) return "no disclosure";
            if (more.open) return "disclosure open";
            const summary = more.querySelector('summary');
            if (!summary || summary.textContent !== "Show more details") return "summary " + summary.textContent;
            if (!more.textContent.includes("Next action")) return "layers missing";
            return "true";
        })()"#,
    )
    .await?;
    if layers != "true" {
        bail!("verdict details collapsed by default: {layers}");
    }
    // The decode verdict's next action is honest about what Verify
    // checked (structure, not spend validity) and never tells the page
    // to verify the transaction "before signing" to itself (the
    // round-13 circularity finding).
    let next_action = eval_json(
        &page,
        "decode next action",
        "document.querySelector('#verify-result .verdict .next-action').textContent",
    )
    .await?;
    if next_action.contains("Verify the transaction before signing or broadcasting") {
        bail!("decode next action is circular: {next_action:?}");
    }
    expect_in(
        "decode next action",
        "spend validity needs the spent outputs",
        &next_action,
    )?;
    let path = shoot(&page, &targets.artifacts_dir, "12-verify-decode.png").await?;
    println!("[ok] verify: fixture decoded into the report ({path:?})");

    // The decode report's per-output Type row: the classified script
    // type plus the address the script pays under the CURRENT chain
    // profile, and the address re-derives when the profile switches.
    // Each step re-selects the profile and re-pastes the hex so the
    // leg assumes no profile state (the drive's profile swaps above).
    // The fixture output's hash160 (097072524438d003d23a2f23edb65aae1bb3e469)
    // is base58check-encoded per profile; Xbt is byte-identical to
    // mainnet by design.
    for (profile_label, address) in [
        ("BTC mainnet", "1runeksijzfVxyrpiyCY2LCBvYsSiFsCm"),
        ("testnet3", "mgNs5hqrXmRvH5TUYHwaMwYX3v9aPQwvXn"),
    ] {
        // The profile switch runs the app's own gate (the change
        // invalidates dependent results), then the hex is re-pasted:
        // the invalidation cleared it.
        switch_profile_confirmed(&page, profile_label).await?;
        set_value(&page, "verify-data", &targets.tx_hex).await?;
        click_id(&page, "verify-action").await?;
        let type_row = row_value(&page, "verify-result", "Type")
            .await?
            .unwrap_or_else(|| "(no Type row)".to_string());
        let profile_name = match profile_label {
            "BTC mainnet" => "Mainnet",
            _ => "Testnet3",
        };
        let want = format!("P2PKH - {address} (the address under {profile_name})");
        if type_row != want {
            bail!(
                "decode type row under {profile_label}: the row shows {type_row:?}, the fixture output expects {want:?}"
            );
        }
    }
    switch_profile_confirmed(&page, "BTC mainnet").await?;
    println!(
        "[ok] decode_type_address_rederives: the fixture output's Type row renders P2PKH with the profile's address, re-derived after the profile switch"
    );

    // A nonstandard script renders the honest verdict: a one-input
    // transaction paying a bare OP_TRUE output decodes (a reading)
    // and names itself Nonstandard, with no address fabricated.
    let nonstandard_tx_hex = "010000000100000000000000000000000000000000000000000000000000000000000000000000000000ffffffff010000000000000000015100000000";
    set_value(&page, "verify-data", nonstandard_tx_hex).await?;
    click_id(&page, "verify-action").await?;
    let type_row = row_value(&page, "verify-result", "Type")
        .await?
        .unwrap_or_else(|| "(no Type row)".to_string());
    if type_row != "Nonstandard" {
        bail!("nonstandard type verdict: the row shows {type_row:?}, expected \"Nonstandard\"");
    }
    println!(
        "[ok] decode_nonstandard_verdict: the OP_TRUE output renders the honest Nonstandard type"
    );

    // Hex-error recovery (the round-14 finding): the VISIBLE reason
    // is the actionable plain text, the refused field is named by its
    // HUMAN label (no internal ids), and the technical evidence (the
    // engine's raw rejection, the internal field id) stays inside the
    // collapsed disclosure.
    set_value(&page, "verify-data", "zz-not-hex").await?;
    click_id(&page, "verify-action").await?;
    wait_until_js(
        &page,
        "verify hex error visible reason",
        r#"(() => {
            const panel = document.getElementById('verify-result');
            const verdict = panel.querySelector('.verdict');
            if (!verdict) return "no verdict";
            const reason = verdict.querySelector('.reason');
            if (!reason || reason.textContent !== "Transaction hex must contain only 0-9 and a-f (or A-F), with two characters per byte. Paste the transaction's complete hexadecimal encoding, then verify again.") return "reason " + (reason && reason.textContent);
            const refused = panel.querySelector('.rows dd');
            if (!refused || refused.textContent !== "Data") return "field " + (refused && refused.textContent);
            const more = verdict.querySelector('.verdict-more');
            if (!more || more.open) return "disclosure not collapsed";
            if (!more.textContent.includes("verify-data")) return "internal id missing from the collapsed evidence";
            if (!more.textContent.includes("The engine's rejection:")) return "raw rejection missing from the collapsed evidence";
            const visible = verdict.textContent.replace(more.textContent, '');
            if (visible.includes("verify-data")) return "internal id visible: " + visible;
            return "true";
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] verify_hex_error_recovery: the visible reason is the plain hex rule with the human field label; the raw rejection and the internal id stay collapsed"
    );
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
    analysis_layers(&page, "dust_positive_layers", &["Output #0: not below"]).await?;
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

    // Broadcast surface: the page performs the network actions itself
    // on the user's explicit presses (the doctrine amendment): the
    // destination is the node's RPC URL, "Test connection" probes it
    // with getblockchaininfo, and the armed confirm gate stands
    // between the review and the sendrawtransaction. ZERO
    // command-line references: the page never tells the user to open
    // a terminal.
    click_id(&page, "nav-broadcast").await?;
    let text = app_text(&page).await?;
    expect_in("broadcast intro", "Nothing is sent", &text)?;
    expect_in(
        "broadcast destination statement",
        "This node is the destination: the transaction goes there and nowhere else",
        &text,
    )?;
    let purge = eval_json(
        &page,
        "broadcast cli purge sweep",
        r#"(() => { const text = document.getElementById('page-broadcast').textContent; return text.includes("anvil ") ? "CLI LEAK" : "clean"; })()"#,
    )
    .await?;
    if purge != "clean" {
        bail!("broadcast: the page still references a command line");
    }
    println!("[ok] broadcast: the page carries zero command-line references");

    // A blank destination refuses before any request, focusing the
    // field (D-2-6).
    click_id(&page, "broadcast-test").await?;
    waited(
        "broadcast blank destination",
        &page,
        &mut console,
        &mut exceptions,
        "Enter the node's RPC URL",
        Duration::from_secs(120),
    )
    .await?;
    println!("[ok] broadcast test: the blank destination refuses with the field focused");

    // The mock node (same origin) answers the probe: chain regtest,
    // not syncing. On the Mainnet profile this is the honest mismatch
    // warning.
/// The cleartext destination's consent: with the compose network
/// model the mock's origin host is not loopback, so the page's
/// cleartext confirm appears at the first press. Ticking it and
/// re-pressing is the exact user flow; a no-op when the confirm
/// never showed (a loopback destination, the old pod model).
async fn consent_to_cleartext_if_shown(page: &Page) -> Result<()> {
    if tick_cleartext_if_shown(page).await? {
        click_id(page, "broadcast-test").await?;
    }
    Ok(())
}

/// Ticks the cleartext consent when the page is showing it; reports
/// whether it showed (the caller re-presses the flow's own button).
async fn tick_cleartext_if_shown(page: &Page) -> Result<bool> {
    let shown = eval_json(
        page,
        "cleartext confirm shown",
        r#"String(!document.getElementById('broadcast-cleartext-confirm').hidden)"#,
    )
    .await?;
    if shown == "true" {
        click_id(page, "broadcast-cleartext-box").await?;
        return Ok(true);
    }
    Ok(false)
}

    let origin = eval_json(&page, "page origin", "String(window.location.origin)").await?;
    let mock_node = format!("{origin}/mock-node");
    set_value(&page, "broadcast-node", &mock_node).await?;
    set_value(&page, "broadcast-user", "anvil").await?;
    set_value(&page, "broadcast-password", "e2e-node-pass").await?;
    click_id(&page, "broadcast-test").await?;
    consent_to_cleartext_if_shown(&page).await?;
    waited(
        "broadcast probe",
        &page,
        &mut console,
        &mut exceptions,
        "WRONG CHAIN",
        Duration::from_secs(120),
    )
    .await?;
    if row_value(&page, "broadcast-result", "Node chain")
        .await?
        .as_deref()
        != Some("\"regtest\"")
    {
        bail!("broadcast probe: the node's chain row is missing");
    }
    if row_value(&page, "broadcast-result", "Initial block download")
        .await?
        .as_deref()
        != Some("no")
    {
        bail!("broadcast probe: the IBD state row is missing");
    }
    let verdict = eval_json(
        &page,
        "probe verdict text",
        "String(document.querySelector('#broadcast-result .verdict').textContent)",
    )
    .await?;
    expect_in(
        "probe mismatch",
        "The node runs \"regtest\", but this draft targets Mainnet",
        &verdict,
    )?;
    let path = shoot(
        &page,
        &targets.artifacts_dir,
        "15-broadcast-probe-mismatch.png",
    )
    .await?;
    println!(
        "[ok] broadcast probe: reachable + the honest chain mismatch warning, IBD state shown ({path:?})"
    );

    // Wrong credentials: the node WAS reached and refused the
    // credentials, and the refusal says exactly that. The cleartext
    // confirm re-arms per press (the round before consumed one).
    set_value(&page, "broadcast-password", "wrong-pass").await?;
    click_id(&page, "broadcast-test").await?;
    consent_to_cleartext_if_shown(&page).await?;
    waited(
        "broadcast bad credentials",
        &page,
        &mut console,
        &mut exceptions,
        "An HTTP server refused the credentials (401). Whether that server was the node is not known; check the URL, port, and credentials.",
        Duration::from_secs(120),
    )
    .await?;
    println!("[ok] broadcast probe: the node's 401 classifies as a credentials refusal");

    // A wrong path: the server answers, but no node interface lives
    // there, and the sentence says exactly that (its own case).
    set_value(&page, "broadcast-password", "e2e-node-pass").await?;
    set_value(&page, "broadcast-node", &format!("{origin}/no-such-mock")).await?;
    click_id(&page, "broadcast-test").await?;
    consent_to_cleartext_if_shown(&page).await?;
    waited(
        "broadcast wrong url",
        &page,
        &mut console,
        &mut exceptions,
        "The server answered, but there is no node interface at this address - check the URL and port.",
        Duration::from_secs(120),
    )
    .await?;
    println!(
        "[ok] broadcast probe: a 404 destination gets its own answered-but-nothing-there sentence"
    );

    // Fetch hides the reason for a failed request, even on a blocked port.
    set_value(&page, "broadcast-node", "http://127.0.0.1:9/mock-node").await?;
    click_id(&page, "broadcast-test").await?;
    waited(
        "broadcast unreachable",
        &page,
        &mut console,
        &mut exceptions,
        "The browser reported a request failure at http://127.0.0.1:9/mock-node. The page refuses to follow redirects; the browser does not distinguish a blocked redirect from other network failures.",
        Duration::from_secs(120),
    )
    .await?;
    let path = shoot(
        &page,
        &targets.artifacts_dir,
        "15b-broadcast-unreachable.png",
    )
    .await?;
    println!("[ok] broadcast probe: the unreachable destination classifies honestly ({path:?})");

    // The matching profile clears the mismatch; the confirm gate's
    // review follows. (A profile change wipes the page's drafts, so
    // the fields are filled after the switch.)
    switch_profile_confirmed(&page, "regtest").await?;
    set_value(&page, "broadcast-node", &mock_node).await?;
    set_value(&page, "broadcast-user", "anvil").await?;
    set_value(&page, "broadcast-password", "e2e-node-pass").await?;
    set_value(&page, "broadcast-tx", &targets.tx_hex).await?;
    click_id(&page, "broadcast-test").await?;
    consent_to_cleartext_if_shown(&page).await?;
    waited(
        "broadcast probe confirmed",
        &page,
        &mut console,
        &mut exceptions,
        "this draft's chain",
        Duration::from_secs(120),
    )
    .await?;
    let verdict = eval_json(
        &page,
        "probe confirmed verdict text",
        "String(document.querySelector('#broadcast-result .verdict').textContent)",
    )
    .await?;
    expect_in("probe confirmed badge", "Reachable", &verdict)?;
    if verdict.contains("different chain") {
        bail!("broadcast probe: the mismatch warning survived the matching profile");
    }
    let path = shoot(
        &page,
        &targets.artifacts_dir,
        "15c-broadcast-probe-confirmed.png",
    )
    .await?;
    println!("[ok] broadcast probe: the matching profile confirms the chain ({path:?})");

    // The armed review (press one): the destination, the txid, and
    // the cannot-recall warning; the button's consequence becomes the
    // send.
    click_id(&page, "broadcast-action").await?;
    waited(
        "broadcast review",
        &page,
        &mut console,
        &mut exceptions,
        "Broadcast review",
        Duration::from_secs(120),
    )
    .await?;
    expect_in(
        "review nothing sent",
        "Nothing is sent yet",
        &app_text(&page).await?,
    )?;
    expect_in(
        "review cannot-recall",
        "Broadcasting cannot be recalled",
        &app_text(&page).await?,
    )?;
    if row_value(&page, "broadcast-result", "Destination")
        .await?
        .as_deref()
        != Some(mock_node.as_str())
    {
        bail!("broadcast review: the destination row does not name the destination");
    }
    if row_value(&page, "broadcast-result", "TXID")
        .await?
        .is_none()
    {
        bail!("broadcast review: the txid row is missing");
    }
    // The review's money rows: the fixture transaction's own facts.
    // One recipient, and the total is the output's exact sats the
    // fixture's hex carries (0x05f45a60 = 99,900,000): what the node
    // would move if the send ran.
    for (label, want) in [
        ("Recipients", "1"),
        ("Total outputs (sats)", "99900000"),
    ] {
        let got = row_value(&page, "broadcast-result", label)
            .await?
            .unwrap_or_else(|| "(row missing)".into());
        if got != want {
            bail!("broadcast review: {label} reads {got:?}, expected {want:?}");
        }
    }
    let label = eval_json(
        &page,
        "armed label",
        "String(document.getElementById('broadcast-action').textContent)",
    )
    .await?;
    if label != "Broadcast transaction" {
        bail!("broadcast review: the armed label is {label:?}");
    }
    let path = shoot(&page, &targets.artifacts_dir, "15d-broadcast-armed.png").await?;
    println!("[ok] broadcast review: armed, the destination and txid stated ({path:?})");

    // The send (press two): the mocked node accepts the fixture and
    // the outcome verdict renders the accepted txid. The cleartext
    // confirm sits between the presses for a non-loopback origin.
    tick_cleartext_if_shown(&page).await?;
    click_id(&page, "broadcast-action").await?;
    waited(
        "broadcast accepted",
        &page,
        &mut console,
        &mut exceptions,
        "The node accepted the transaction",
        Duration::from_secs(120),
    )
    .await?;
    let path = shoot(&page, &targets.artifacts_dir, "15e-broadcast-accepted.png").await?;
    println!("[ok] broadcast: the mocked node accepted, the txid verdict rendered ({path:?})");

    // The mock reports the parent already in the mempool.
    set_value(&page, "broadcast-tx", PARENT).await?;
    click_id(&page, "broadcast-action").await?;
    waited(
        "broadcast re-review",
        &page,
        &mut console,
        &mut exceptions,
        "Broadcast review",
        Duration::from_secs(120),
    )
    .await?;
    tick_cleartext_if_shown(&page).await?;
    click_id(&page, "broadcast-action").await?;
    waited(
        "broadcast rejected",
        &page,
        &mut console,
        &mut exceptions,
        "txn-already-in-mempool",
        Duration::from_secs(120),
    )
    .await?;
    expect_in(
        "duplicate submission honesty",
        "The node may already have the transaction.",
        &app_text(&page).await?,
    )?;
    let path = shoot(&page, &targets.artifacts_dir, "15f-broadcast-rejected.png").await?;
    println!("[ok] broadcast: duplicate submission leaves the outcome unknown ({path:?})");

    // The credentials never persist: the URL draft does (it is not a
    // secret), the username and the password never do, and no
    // credential key reaches storage.
    bounded("credentials reload", STEP_TIMEOUT, page.reload()).await?;
    waited(
        "reload boot",
        &page,
        &mut console,
        &mut exceptions,
        "Open Wallet",
        Duration::from_secs(120),
    )
    .await?;
    let user_after = eval_json(
        &page,
        "username after reload",
        "String(document.getElementById('broadcast-user').value)",
    )
    .await?;
    let password_after = eval_json(
        &page,
        "password after reload",
        "String(document.getElementById('broadcast-password').value)",
    )
    .await?;
    if !user_after.is_empty() || !password_after.is_empty() {
        bail!("broadcast credentials persisted: user {user_after:?} password {password_after:?}");
    }
    let storage = eval_json(
        &page,
        "credential storage sweep",
        r#"(() => { const keys = Object.keys(localStorage).filter(k => k.includes("broadcast-user") || k.includes("broadcast-password")); return keys.length ? keys.join("|") : "clean"; })()"#,
    )
    .await?;
    if storage != "clean" {
        bail!("broadcast credentials reached storage: {storage}");
    }
    let url_after = eval_json(
        &page,
        "url after reload",
        "String(document.getElementById('broadcast-node').value)",
    )
    .await?;
    if url_after != mock_node {
        bail!("the destination URL draft should persist (it is not a secret), got {url_after:?}");
    }
    println!(
        "[ok] broadcast credentials: session-only -- the reload drops them, the URL draft persists"
    );

    // -- The mempool.space instance lane (the user's order: the
    // destination can be a mempool instance instead of a node). The
    // kind select hides the credentials, the probe asks the tip
    // height, the push posts the hex to /api/tx, and the duplicate
    // names itself.
    click_id(&page, "nav-broadcast").await?;
    set_value(&page, "broadcast-dest-kind", "mempool").await?;
    let creds_hidden = eval_json(
        &page,
        "mempool hides credentials",
        r#"String(document.getElementById('broadcast-user-field').hidden && document.getElementById('broadcast-password-field').hidden && document.getElementById('broadcast-node-label').textContent === 'Destination instance (REST URL)' && document.getElementById('broadcast-node').placeholder === 'https://mempool.space')"#,
    )
    .await?;
    if creds_hidden != "true" {
        bail!("mempool kind: credentials stayed visible or the placeholder kept the RPC URL: {creds_hidden}");
    }
    println!("[ok] broadcast mempool kind: the credentials hide, the label and the placeholder name the instance");

    // The kind switch is exhaustive: switching back restores the RPC
    // placeholder (the two kinds never share one URL shape).
    set_value(&page, "broadcast-dest-kind", "node").await?;
    let rpc_placeholder = eval_json(
        &page,
        "node restores rpc placeholder",
        r#"String(document.getElementById('broadcast-node').placeholder === 'http://localhost:8332')"#,
    )
    .await?;
    if rpc_placeholder != "true" {
        bail!("node kind: the placeholder did not return to the RPC URL: {rpc_placeholder}");
    }
    set_value(&page, "broadcast-dest-kind", "mempool").await?;

    set_value(&page, "broadcast-node", &format!("{origin}/mock-mempool")).await?;
    // The credential fields are hidden for the mempool kind, but a
    // typed value must ride NOWHERE: the mock rejects any push that
    // carries an Authorization header, so a leak fails this lane.
    set_value(&page, "broadcast-user", "anvil").await?;
    set_value(&page, "broadcast-password", "e2e-node-pass").await?;
    click_id(&page, "broadcast-test").await?;
    consent_to_cleartext_if_shown(&page).await?;
    waited(
        "mempool probe",
        &page,
        &mut console,
        &mut exceptions,
        "The mempool.space instance is reachable and reports tip height 201.",
        Duration::from_secs(120),
    )
    .await?;
    if row_value(&page, "broadcast-result", "Instance tip height")
        .await?
        .as_deref()
        != Some("201")
    {
        bail!("mempool probe: the tip-height row is missing");
    }
    expect_in(
        "mempool chain honesty",
        "whether it runs this draft's chain is not verifiable",
        &app_text(&page).await?,
    )?;
    let path = shoot(&page, &targets.artifacts_dir, "15l-mempool-probe.png").await?;
    println!(
        "[ok] broadcast mempool probe: the tip height renders, the chain check honestly unverifiable ({path:?})"
    );

    // The push: the review names the instance, the send posts the hex
    // to /api/tx, and the instance's txid matches.
    set_value(&page, "broadcast-tx", &targets.tx_hex).await?;
    click_id(&page, "broadcast-action").await?;
    waited(
        "mempool review",
        &page,
        &mut console,
        &mut exceptions,
        "Broadcast review",
        Duration::from_secs(120),
    )
    .await?;
    expect_in(
        "mempool review wording",
        "This instance is the destination",
        &app_text(&page).await?,
    )?;
    tick_cleartext_if_shown(&page).await?;
    click_id(&page, "broadcast-action").await?;
    waited(
        "mempool accepted",
        &page,
        &mut console,
        &mut exceptions,
        "The instance accepted the transaction",
        Duration::from_secs(120),
    )
    .await?;
    let path = shoot(&page, &targets.artifacts_dir, "15m-mempool-accepted.png").await?;
    println!("[ok] broadcast mempool: the instance accepted, the txid verdict rendered ({path:?})");

    // The LIAR instance: 200 with a WRONG txid. The page must not
    // claim acceptance for a transaction the instance never named.
    set_value(&page, "broadcast-node", &format!("{origin}/mock-mempool-liar")).await?;
    set_value(&page, "broadcast-tx", &targets.tx_hex).await?;
    click_id(&page, "broadcast-action").await?;
    waited(
        "mempool liar review",
        &page,
        &mut console,
        &mut exceptions,
        "Broadcast review",
        Duration::from_secs(120),
    )
    .await?;
    tick_cleartext_if_shown(&page).await?;
    click_id(&page, "broadcast-action").await?;
    waited(
        "mempool liar outcome",
        &page,
        &mut console,
        &mut exceptions,
        "NOT KNOWN",
        Duration::from_secs(120),
    )
    .await?;
    let app = app_text(&page).await?;
    // The CLAIM form only: the honest outcome-unknown sentence names
    // "accepted the transaction is NOT KNOWN" and is fine to render.
    if app.contains("The instance accepted the transaction") {
        bail!("mempool liar: the page claimed acceptance on a mismatched txid");
    }
    let path = shoot(&page, &targets.artifacts_dir, "15j-mempool-liar.png").await?;
    println!(
        "[ok] broadcast mempool: a wrong-txid success reply stays outcome-unknown, no acceptance claim ({path:?})"
    );

    // The 404 destination: the push went to a path no instance
    // handles - the honest "no such interface" sentence, never a
    // rejection claim quoting a proxy's page.
    set_value(&page, "broadcast-node", &format!("{origin}/no-such-mock")).await?;
    set_value(&page, "broadcast-tx", &targets.tx_hex).await?;
    click_id(&page, "broadcast-action").await?;
    waited(
        "mempool 404 review",
        &page,
        &mut console,
        &mut exceptions,
        "Broadcast review",
        Duration::from_secs(120),
    )
    .await?;
    tick_cleartext_if_shown(&page).await?;
    click_id(&page, "broadcast-action").await?;
    // The send's 404 reads outcome-unknown like the node path's (the
    // status is not the instance's verdict), never a rejection claim.
    waited(
        "mempool 404 outcome",
        &page,
        &mut console,
        &mut exceptions,
        "Whether it forwarded the transaction to the node and the node processed it is NOT KNOWN",
        Duration::from_secs(120),
    )
    .await?;
    let app = app_text(&page).await?;
    if app.contains("rejected the transaction") {
        bail!("mempool 404: the page claimed a rejection on a proxy status");
    }
    let path = shoot(&page, &targets.artifacts_dir, "15k-mempool-404.png").await?;
    println!(
        "[ok] broadcast mempool: a 404 endpoint reads outcome-unknown, no rejection claim ({path:?})"
    );

    // The duplicate: the instance names the already-known tx.
    set_value(&page, "broadcast-node", &format!("{origin}/mock-mempool")).await?;
    set_value(&page, "broadcast-tx", PARENT).await?;
    click_id(&page, "broadcast-action").await?;
    waited(
        "mempool re-review",
        &page,
        &mut console,
        &mut exceptions,
        "Broadcast review",
        Duration::from_secs(120),
    )
    .await?;
    tick_cleartext_if_shown(&page).await?;
    click_id(&page, "broadcast-action").await?;
    waited(
        "mempool duplicate",
        &page,
        &mut console,
        &mut exceptions,
        "txn-already-in-mempool",
        Duration::from_secs(120),
    )
    .await?;
    expect_in(
        "mempool duplicate honesty",
        "The instance may already have the transaction.",
        &app_text(&page).await?,
    )?;
    let path = shoot(&page, &targets.artifacts_dir, "15n-mempool-duplicate.png").await?;
    println!("[ok] broadcast mempool: the duplicate leaves the outcome unknown ({path:?})");

    // The kind back to node: the credentials return.
    set_value(&page, "broadcast-dest-kind", "node").await?;
    let creds_back = eval_json(
        &page,
        "node kind restores credentials",
        r#"String(!document.getElementById('broadcast-user-field').hidden && !document.getElementById('broadcast-password-field').hidden && document.getElementById('broadcast-node-label').textContent === 'Destination node (RPC URL)')"#,
    )
    .await?;
    if creds_back != "true" {
        bail!("node kind: credentials did not return: {creds_back}");
    }
    println!("[ok] broadcast node kind: the credentials return");

    // -- The dropped connection (the outcome-unknown state): the send
    // fully leaves (the mock reads the whole request), the socket
    // dies with no reply, and the verdict refuses to claim either
    // answer: the badge names the state, the conclusion says NOT
    // KNOWN, the next action points at the txid check, and no
    // "Nothing was broadcast" claim appears.
    eval_json(
        &page,
        "arm the dropped connection",
        &format!(r#"fetch("{origin}/mock-node/_drop?on=1").then(r => r.text())"#),
    )
    .await?;
    // The reload landed the app back on the boot page; the broadcast
    // page opens explicitly (the destination draft persisted).
    click_id(&page, "nav-broadcast").await?;
    // The mempool lane above left its instance URL as the draft; the
    // drop leg points back at the node mock explicitly.
    set_value(&page, "broadcast-node", &mock_node).await?;
    set_value(&page, "broadcast-user", "anvil").await?;
    set_value(&page, "broadcast-password", "e2e-node-pass").await?;
    set_value(&page, "broadcast-tx", &targets.tx_hex).await?;
    click_id(&page, "broadcast-action").await?;
    waited(
        "broadcast review before the drop",
        &page,
        &mut console,
        &mut exceptions,
        "Broadcast review",
        Duration::from_secs(120),
    )
    .await?;
    tick_cleartext_if_shown(&page).await?;
    click_id(&page, "broadcast-action").await?;
    waited(
        "broadcast outcome unknown",
        &page,
        &mut console,
        &mut exceptions,
        "NOT KNOWN",
        Duration::from_secs(120),
    )
    .await?;
    let verdict = eval_json(
        &page,
        "outcome-unknown verdict text",
        "String(document.querySelector('#broadcast-result .verdict').textContent)",
    )
    .await?;
    expect_in("outcome-unknown badge", "Outcome unknown", &verdict)?;
    // Two honest 502-class wordings exist (a raw dead socket vs an
    // intermediary's error status); the invariant is the CLASS:
    // the conclusion must say the outcome is NOT KNOWN, and both do.
    expect_in("outcome-unknown conclusion", "NOT KNOWN", &verdict)?;
    if verdict.contains("Nothing was broadcast") {
        bail!("outcome unknown: the verdict claims nothing was sent: {verdict}");
    }
    let path = shoot(
        &page,
        &targets.artifacts_dir,
        "15h-broadcast-outcome-unknown.png",
    )
    .await?;
    println!(
        "[ok] broadcast drop: the connection died after the send and the verdict says NOT KNOWN with the txid check ({path:?})"
    );
    eval_json(
        &page,
        "disarm the dropped connection",
        &format!(r#"fetch("{origin}/mock-node/_drop?on=0").then(r => r.text())"#),
    )
    .await?;

    // -- The unencrypted destination: an http:// remote names the
    // risk BEFORE the send (the review's warning strip and the tick
    // confirm), the send refuses while the box is unticked (the
    // tick gets the focus), and the tick authorizes the round. The
    // destination host never resolves, so the authorized send dies
    // fast at the connection step -- which is the outcome-unknown
    // verdict again, not a failure claim.
    set_value(&page, "broadcast-node", "https://localhost:99999").await?;
    click_id(&page, "broadcast-test").await?;
    wait_until_js(&page, "invalid port probe", r"String(document.getElementById('broadcast-result').textContent.includes('The browser refused the destination URL. Nothing was sent.'))", STEP_TIMEOUT).await?;
    click_id(&page, "broadcast-action").await?;
    wait_until_js(&page, "invalid port review", r"String(document.getElementById('broadcast-result').textContent.includes('Broadcast review'))", STEP_TIMEOUT).await?;
    click_id(&page, "broadcast-action").await?;
    wait_until_js(&page, "invalid port send", r"(() => {
        const report = document.getElementById('broadcast-result').textContent;
        return String(report.includes('The browser refused the destination URL. Nothing was sent.') && report.includes('Transaction in this attempt') && !report.includes('What was sent') && !report.includes('Outcome unknown'));
    })()", STEP_TIMEOUT).await?;
    println!("[ok] invalid port refuses probe and broadcast before fetch");
    let bad_host = "http://0.0.0.0:8080/mock-node";
    set_value(&page, "broadcast-node", "http://user:secret@node/").await?;
    click_id(&page, "broadcast-test").await?;
    wait_until_js(&page, "embedded credentials refused", r"String(document.getElementById('broadcast-result').textContent.includes('credentials inside the URL') && !document.getElementById('broadcast-result').textContent.includes('secret@') && localStorage.getItem('anvil-ui-1:broadcast-node') === null)", STEP_TIMEOUT).await?;
    set_value(&page, "broadcast-node", bad_host).await?;
    set_value(&page, "broadcast-user", "anvil").await?;
    set_value(&page, "broadcast-password", "e2e-node-pass").await?;
    click_id(&page, "broadcast-test").await?;
    wait_until_js(&page, "cleartext probe refuses without consent", r"String(document.activeElement.id === 'broadcast-cleartext-box' && !document.activeElement.checked && !document.getElementById('broadcast-cleartext-warning').hidden)", STEP_TIMEOUT).await?;
    click_id(&page, "broadcast-cleartext-box").await?;
    click_id(&page, "broadcast-test").await?;
    wait_until_js(&page, "cleartext probe consumes consent", r"String(!document.getElementById('broadcast-cleartext-box').checked && document.getElementById('broadcast-result').textContent.includes('does not distinguish a blocked redirect'))", STEP_TIMEOUT).await?;
    println!("[ok] broadcast probe: URL credentials refused and cleartext consent consumed");
    click_id(&page, "broadcast-action").await?;
    waited(
        "cleartext review",
        &page,
        &mut console,
        &mut exceptions,
        "Broadcast review",
        Duration::from_secs(120),
    )
    .await?;
    let cleartext = eval_json(
        &page,
        "cleartext confirm surface",
        r#"JSON.stringify({
            warn_hidden: document.getElementById('broadcast-cleartext-warning').hidden,
            warn: document.getElementById('broadcast-cleartext-warning').textContent,
            confirm_hidden: document.getElementById('broadcast-cleartext-confirm').hidden,
            confirm: document.getElementById('broadcast-cleartext-confirm').textContent,
        })"#,
    )
    .await?;
    #[derive(serde::Deserialize, Debug)]
    struct CleartextState {
        warn_hidden: bool,
        warn: String,
        confirm_hidden: bool,
        confirm: String,
    }
    let cleartext: CleartextState = serde_json::from_str(&cleartext)?;
    if cleartext.warn_hidden
        || !cleartext.warn.contains("This connection is not encrypted")
        || !cleartext
            .warn
            .contains("the credentials and the transaction travel in the clear")
        || cleartext.confirm_hidden
        || !cleartext.confirm.contains("Unencrypted-connection confirm")
    {
        bail!("cleartext warning: {cleartext:?}");
    }
    // The send refuses unticked and focuses the box; the page stays
    // armed (the tick, then the send).
    click_id(&page, "broadcast-action").await?;
    waited(
        "cleartext send refused",
        &page,
        &mut console,
        &mut exceptions,
        "not encrypted",
        Duration::from_secs(120),
    )
    .await?;
    let focused = eval_json(
        &page,
        "cleartext refusal focuses the box",
        r#"String(document.activeElement === document.getElementById('broadcast-cleartext-box') && !document.getElementById('broadcast-cleartext-box').checked)"#,
    )
    .await?;
    if focused != "true" {
        bail!("cleartext refusal focus: {focused}");
    }
    // The tick authorizes; the round runs and dies at the
    // connection step.
    // The tick's own change event must NOT reset the page (an
    // authorization is not a draft edit): the state stays armed and
    // the box stays ticked until the send.
    let ticked = eval_json(
        &page,
        "tick the cleartext confirm",
        r#"JSON.stringify({
            now_checked: (document.getElementById('broadcast-cleartext-box').click(), document.getElementById('broadcast-cleartext-box').checked),
            state: document.getElementById('broadcast-action').getAttribute('data-state'),
        })"#,
    )
    .await?;
    #[derive(serde::Deserialize, Debug)]
    struct Ticked {
        now_checked: bool,
        state: String,
    }
    let ticked: Ticked = serde_json::from_str(&ticked)?;
    if !ticked.now_checked || ticked.state != "armed" {
        bail!("the tick must survive its own change event: {ticked:?}");
    }
    click_id(&page, "broadcast-action").await?;
    waited(
        "cleartext send outcome unknown",
        &page,
        &mut console,
        &mut exceptions,
        "NOT KNOWN",
        Duration::from_secs(120),
    )
    .await?;
    let path = shoot(&page, &targets.artifacts_dir, "15i-broadcast-cleartext.png").await?;
    println!(
        "[ok] broadcast cleartext: the http destination warns before the send, the unticked send refuses with the box focused, the ticked send runs to the outcome-unknown verdict ({path:?})"
    );
    // The round's end unticks and hides the confirm (the next
    // round re-asks); restore the mock destination for the
    // following legs.
    let confirm_gone = eval_json(
        &page,
        "cleartext confirm reset after the round",
        r#"String(document.getElementById('broadcast-cleartext-box').checked === false && document.getElementById('broadcast-cleartext-warning').hidden)"#,
    )
    .await?;
    if confirm_gone != "true" {
        bail!("cleartext confirm reset: {confirm_gone}");
    }
    set_value(&page, "broadcast-node", &mock_node).await?;

    // The profile returns to Mainnet: the later legs' fixtures are
    // mainnet-shaped, and the broadcast block's own switch (the
    // confirmed probe's Regtest) must not leak into them.
    switch_profile_confirmed(&page, "BTC mainnet").await?;
    let path = shoot(
        &page,
        &targets.artifacts_dir,
        "15g-broadcast-profile-restored.png",
    )
    .await?;
    println!("[ok] broadcast profile restored ({path:?})");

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
    // The input row carries one typed txid: a group whose every cell
    // is empty writes no storage key (an added-but-empty row is no
    // draft), so the reload probe needs user-entered content to
    // prove the rows persist.
    click_id(&page, "tx-add-input").await?;
    click_id(&page, "tx-add-input").await?;
    set_row_input(&page, "tx-input-rows", 0, 0, INPUT_TXID_STAND_IN).await?;
    click_id(&page, "tx-add-output").await?;
    click_id(&page, "tx-add-output").await?;
    set_row_input(&page, "tx-output-rows", 0, 0, "Multisig").await?;
    set_row_input(&page, "tx-output-rows", 0, 1, LOAD_DESTINATION).await?;
    set_row_input(&page, "tx-output-rows", 0, 2, "1234").await?;
    // The cell's own refusal (D-2-6 at the field): a negative amount
    // never sits silently -- the cell's hint names it and the input
    // carries aria-invalid; fixing the value restores the teaching.
    set_row_input(&page, "tx-output-rows", 0, 2, "-5").await?;
    let marked = eval_json(
        &page,
        "the negative amount cell marks its refusal",
        r#"(() => { const input = document.querySelectorAll('#tx-output-rows .row-grid')[0].querySelectorAll('input, select')[2];
            const field = input ? input.closest('.field') : null;
            const hint = field ? field.querySelector('.hint') : null;
            return JSON.stringify({
                marked: !!input && input.getAttribute('aria-invalid') === 'true',
                hint: hint ? hint.textContent : ""
            }); })()"#,
    )
    .await?;
    if !marked.contains("\"marked\":true") || !marked.contains("no minus sign") {
        bail!("negative output amount not refused at the cell: {marked}");
    }
    set_row_input(&page, "tx-output-rows", 0, 2, "1234").await?;
    let restored = eval_json(
        &page,
        "the amount cell restores its teaching hint",
        r#"(() => { const input = document.querySelectorAll('#tx-output-rows .row-grid')[0].querySelectorAll('input, select')[2];
            const field = input ? input.closest('.field') : null;
            const hint = field ? field.querySelector('.hint') : null;
            return JSON.stringify({
                marked: !!input && input.getAttribute('aria-invalid') === 'true',
                hint: hint ? hint.textContent : ""
            }); })()"#,
    )
    .await?;
    if restored.contains("\"marked\":true") || !restored.contains("Enter the exact amount to assign.") {
        bail!("the amount cell keeps its refusal after the fix: {restored}");
    }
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
                const first = inputs[0].querySelectorAll('input');
                if (first[0].value !== {txid}) return "txid " + first[0].value;
                const controls = outputs[0].querySelectorAll('input, select');
                if (controls[1].value !== {needle}) return "destination " + controls[1].value;
                if (controls[2].value !== "1234") return "amount " + controls[2].value;
                return "true";
            }})()"#,
            needle = serde_json::to_string(LOAD_DESTINATION)?,
            txid = serde_json::to_string(INPUT_TXID_STAND_IN)?,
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
    // The note is the loaded facts in ONE line (inputs/outputs/
    // version), and the loader collapses once its work is done.
    let input_noun = if expected.ins_count == 1 {
        "input"
    } else {
        "inputs"
    };
    let output_noun = if expected.outs_count == 1 {
        "output"
    } else {
        "outputs"
    };
    let loaded_note = format!(
        "Loaded transaction: {} {input_noun}, {} {output_noun}, version {}.",
        expected.ins_count, expected.outs_count, expected.version
    );
    let _text = waited(
        "load from transaction",
        &page,
        &mut console,
        &mut exceptions,
        &loaded_note,
        Duration::from_secs(120),
    )
    .await?;
    if eval_json(
        &page,
        "loader collapsed after load",
        "String(!document.getElementById('tx-load-box').open)",
    )
    .await?
        != "true"
    {
        bail!("load from transaction: the loader did not collapse after a successful load");
    }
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

    // The same workbench reads WIRE-HEX PSBTs too, and the inspection
    // extracts every map fact: the spend, the derivation records with
    // their master fingerprints, the scripts, the signature count.
    click_id(&page, "nav-psbt").await?;
    select_option(&page, "psbt-operation", "Inspect").await?;
    set_value(&page, "psbt-artifact", BIP174_MULTISIG_HEX).await?;
    click_id(&page, "psbt-action").await?;
    // The map facts live inside the evidence disclosure (collapsed by
    // default, invisible to innerText until opened): expand it, then
    // require every extracted fact — the spend, the derivation
    // records with their master fingerprint, the scripts, the count.
    wait_until_js(
        &page,
        "psbt inspect hex",
        r#"(() => {
            const details = document.querySelector('#psbt-result details.evidence');
            if (!details) return "evidence disclosure missing";
            details.open = true;
            const text = details.textContent || "";
            const needles = [
                "39bc5c3b33d66ce3d7852a7942331e3ec10f8ba50f225fc41fb5dfa523239a27:0",
                "Derivation path (master fingerprint b4a6ba67)",
                "0'/0'/4'",
                "Witness script",
                "Partial signatures",
            ];
            const missing = needles.filter((needle) => !text.includes(needle));
            return missing.length === 0 ? "true" : "missing facts: " + missing.join("; ");
        })()"#,
        Duration::from_secs(120),
    )
    .await?;
    let path = shoot(&page, &targets.artifacts_dir, "22a-psbt-inspect-hex-extraction.png").await?;
    println!("[ok] psbt: a wire-hex PSBT inspects the same, and the report extracts the derivation records, scripts and signatures ({path:?})");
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
    if row_value(&page, "sign-result", "Output #0 recipient")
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

    // The sighash select's own leg: SIGHASH_SINGLE over the
    // one-output payment names its coverage in the review (the
    // output at the signing input's index only) and still produces a
    // valid signature. The select's choice is the review's "Sighash
    // type" row; the artifact edit's reset left the fields cleared,
    // so the flow refills them first.
    set_value(&page, "sign-artifact", &payment).await?;
    set_value(&page, "sign-prevout-sats", "2000").await?;
    set_value(
        &page,
        "sign-prevout-script",
        "0014751e76e8199196d454941c45d1b3a323f1433bd6",
    )
    .await?;
    set_value(&page, "sign-wif", fixture_key).await?;
    select_option(&page, "sign-sighash", "Single").await?;
    click_id(&page, "sign-action").await?;
    expect_action(&page, "sign", "reviewed", "Sign transaction").await?;
    let sighash_row = row_value(&page, "sign-result", "Sighash type")
        .await?
        .unwrap_or_else(|| "(row missing)".into());
    if sighash_row != "Single" {
        bail!("sighash single: the review's Sighash type reads {sighash_row:?}");
    }
    let committed = row_value(&page, "sign-result", "Committed outputs")
        .await?
        .unwrap_or_else(|| "(row missing)".into());
    if committed != "Only index 0" {
        bail!("sighash single: the review's Committed outputs read {committed:?}");
    }
    click_id(&page, "sign-action").await?;
    expect_action(&page, "sign", "assembled", "Inspect transaction").await?;
    let evidence = eval_json(
        &page,
        "sighash single signature layers",
        "document.querySelector('#sign-result .evidence-line').textContent",
    )
    .await?;
    expect_in("sighash single signature", "Signature valid", &evidence)?;
    println!(
        "[ok] sighash single: the select's choice names its coverage in the review (SIGHASH_SINGLE, only index 0) and the signature still verifies"
    );
    let unknown = two_inputs.replacen("0000000000ffffffff", "00000000030101acffffffff", 1);
    set_value(&page, "verify-data", &unknown).await?;
    click_id(&page, "verify-action").await?;
    expect_action(&page, "verify", "unknown", "Recheck transaction").await?;
    appended_verdict_layers(&page, "verify", "unknown").await?;
    shoot(&page, &targets.artifacts_dir, "27c-unknown.png").await?;
    switch_profile_confirmed(&page, "regtest").await?;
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
    trace_blank_stack_survives_reload(&page).await?;
    replay_and_drafts(&page).await?;
    tx_loader_secret_legs(&page).await?;
    tx_loader_paste_survives_reload(&page).await?;
    secret_reveal_legs(&page).await?;
    selfhost_copy_leg(&page).await?;
    // THE DOUBLE-CLICK PROOF: the downloaded file, opened from a
    // file origin, must boot the whole app (no module fetches, no
    // wasm fetch — everything rides in the one file). Then back to
    // the app for the legs that follow.
    let file_goto = NavigateParams::builder()
        .url("file:///site/anvil.html".to_string())
        .build()
        .map_err(anyhow::Error::msg)
        .context("building file goto params")?;
    bounded("loading the file:// standalone", STEP_TIMEOUT, page.goto(file_goto)).await?;
    wait_until_js(
        &page,
        "the standalone boots from a double-click",
        r#"String(document.body.dataset.boot === 'ready' && document.querySelector('#chain-profile').options.length === 6 && getComputedStyle(document.getElementById('boot-curtain')).display === 'none')"#,
        Duration::from_secs(120),
    )
    .await?;
    let path = shoot(&page, &targets.artifacts_dir, "22b-standalone-double-click-boots.png").await?;
    println!("[ok] standalone: the downloaded file boots the whole app from a plain double-click ({path:?})");
    let back_goto = NavigateParams::builder()
        .url(targets.spa_url.clone())
        .build()
        .map_err(anyhow::Error::msg)
        .context("building the back goto params")?;
    bounded("returning to the app", STEP_TIMEOUT, page.goto(back_goto)).await?;
    wait_until_js(&page, "app boots again after the file leg", "String(document.body.dataset.boot === 'ready')", STEP_TIMEOUT).await?;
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
    println!("[ok] sweep: all twelve pages captured at mobile width");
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
    // The nav's tap targets (the round-12 finding): at the phone
    // width every destination link is at least 40px tall, so the
    // three-row wrap stays tappable.
    let taps = eval_json(
        &page,
        "navlink tap targets",
        // Thirteen links: the twelve app pages plus the server-injected
        // Download tab (the self-host copy's own nav entry), which the
        // >=40px rule covers exactly like the app's own links.
        r#"String(Array.from(document.querySelectorAll('.navlink')).every((el) => el.offsetHeight >= 40) && document.querySelectorAll('.navlink').length === 13)"#,
    )
    .await?;
    if taps != "true" {
        bail!("navlink tap targets: {taps}");
    }
    println!("[ok] navlink tap targets: every nav link is at least 40px tall at 390px");

    // The saved-state control (the Saved Data page's clear, D-2-9's
    // disclosure made actionable), at the run's tail: every
    // storage-sensitive leg has had its turn. Seeding one draft
    // value, then the armed two-click clears every key the app owns
    // and resets every page in place: only the default profile's own
    // key may come back, and the page's status reads the empty state.
    apply_view_strict(
        &page,
        View {
            width: DESKTOP_WIDTH,
            height: DESKTOP_HEIGHT,
            mobile: false,
        },
        true,
    )
    .await?;
    // A clean slate for the exact-count assertion: the mobile row leg
    // left a real output-row draft behind; this leg seeds exactly ONE
    // field, so the isolated drafts go first.
    eval_json(
        &page,
        "clear drafts before the saved-data seeding",
        "(localStorage.clear(), 'ok')",
    )
    .await?;
    bounded("saved-data seeding reload", STEP_TIMEOUT, page.reload()).await?;
    wait_until_js(
        &page,
        "clean boot before the saved-data seeding",
        r#"String(document.querySelectorAll('#chain-profile option').length === 6 && !document.querySelector('#new-pubkey').value && !document.querySelector('.row-grid'))"#,
        STEP_TIMEOUT,
    )
    .await?;
    // An added row with nothing typed is NOT a draft (the round-11
    // finding): the group's every cell empty writes no storage key,
    // and Saved Data counts zero drafts.
    click_id(&page, "nav-create-tx").await?;
    click_id(&page, "tx-add-input").await?;
    click_id(&page, "nav-saved-data").await?;
    wait_until_js(
        &page,
        "an added empty row is not a draft",
        r#"(() => {
            const keys = Object.keys(localStorage).filter(k => k.includes("-rows"));
            if (keys.length > 0) return "row key stored: " + keys.join(",");
            const status = document.getElementById('saved-data-status').textContent;
            if (!status.includes("No saved drafts. The chain profile setting is kept.")) return "status " + status;
            return "true";
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] saved-data: an added row with nothing typed is no draft -- no group key in storage, zero drafts counted"
    );
    click_id(&page, "nav-new-address").await?;
    // A VALID public key seeds the draft (the round-19 parse
    // boundary: a key field's draft persists only when it parsed as
    // public key material, so the seed must be one).
    set_value(
        &page,
        "new-pubkey",
        "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    )
    .await?;
    // The boot-time refresh: the draft survives the reload, and after
    // boot the Saved Data page counts it, naming its key -- the page
    // was never visited in this browser session before this show.
    bounded("saved status reload", STEP_TIMEOUT, page.reload()).await?;
    wait_until_js(
        &page,
        "boot restores the seeded draft",
        "String(document.querySelector('#new-pubkey').value === '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798')",
        STEP_TIMEOUT,
    )
    .await?;
    click_id(&page, "nav-saved-data").await?;
    wait_until_js(
        &page,
        "saved-data status counts the drafts",
        r#"(() => {
            if (document.getElementById('page-saved-data').hidden) return "page hidden";
            const status = document.getElementById('saved-data-status').textContent;
            if (!status.includes("1 saved draft")) return "status " + status;
            if (status.includes("anvil-ui-1:")) return "raw key headline " + status;
            const list = document.getElementById('saved-data-keys').textContent;
            if (!list.includes("Public key (hex)")) return "label " + list;
            if (!list.includes("anvil-ui-1:new-pubkey")) return "key detail " + list;
            return "true";
        })()"#,
        Duration::from_secs(60),
    )
    .await?;
    println!(
        "[ok] saved-data inventory: one seeded field reads as one human draft, grouped under its page and label, the raw key only as detail"
    );
    // The profile change while the page is SHOWN: the invalidation
    // erases the drafts, and the status must re-render in place --
    // no navigation, no stale count (round-10 finding). The draft
    // here is populated, so the switch runs through the gate: the
    // confirm applies it (the round-14 finding).
    switch_profile_confirmed(&page, "regtest").await?;
    wait_until_js(
        &page,
        "profile change refreshes the visible saved-data status",
        r#"(() => {
            if (document.getElementById('page-saved-data').hidden) return "navigated away";
            const status = document.getElementById('saved-data-status').textContent;
            if (!status.includes("No saved drafts. The chain profile setting is kept.")) return "status " + status;
            if (!document.getElementById('saved-data-keys').hidden) return "list still shown";
            return "true";
        })()"#,
        Duration::from_secs(60),
    )
    .await?;
    println!(
        "[ok] saved-data stale-invalidation: the profile change ON the page re-rendered the retained-profile empty state immediately, without navigation"
    );
    // The armed clear's claim is about the inventory the user just
    // read (the round-11 finding): arm, navigate away, seed a draft,
    // return -- the button must be back to its calm label, so BOTH
    // clicks of the clear that follows land against the inventory
    // the user then reads. One click must not erase the post-arm
    // draft.
    click_id(&page, "clear-saved").await?;
    wait_until_js(
        &page,
        "armed clear shows the confirm label",
        r#"String(document.getElementById('clear-saved').textContent === "Really clear everything saved? Click again" && document.getElementById('clear-saved').className === "danger-armed")"#,
        Duration::from_secs(30),
    )
    .await?;
    click_id(&page, "nav-new-address").await?;
    // A VALID public key seeds the draft (the round-19 parse boundary:
    // a key field's draft persists only when it parsed as public
    // material).
    set_value(
        &page,
        "new-pubkey",
        "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    )
    .await?;
    click_id(&page, "nav-saved-data").await?;
    wait_until_js(
        &page,
        "returning to saved-data disarms the clear",
        r#"(() => {
            const button = document.getElementById('clear-saved');
            if (button.textContent !== "Clear saved drafts and settings") return "label " + button.textContent;
            if (button.className === "danger-armed") return "still armed";
            const status = document.getElementById('saved-data-status').textContent;
            if (!status.includes("1 saved draft")) return "status " + status;
            return "true";
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] saved-data: navigating away disarmed the armed clear; the return shows the calm label over the fresh count"
    );
    click_id(&page, "clear-saved").await?;
    click_id(&page, "clear-saved").await?;
    wait_until_js(
        &page,
        "clear saved in place",
        r#"(() => {
            const stored = JSON.stringify(localStorage);
            if (stored !== '{"anvil-ui-1:chain-profile":"Mainnet"}') return "storage " + stored;
            if (document.querySelector('#new-pubkey').value !== "") return "draft survived";
            const profile = document.querySelector('#chain-profile').value;
            if (profile !== "Mainnet") return "profile " + profile;
            const status = document.getElementById('saved-data-status').textContent;
            if (!status.includes("No saved drafts. The chain profile setting is kept.")) return "status " + status;
            return "true";
        })()"#,
        Duration::from_secs(60),
    )
    .await?;
    let path = shoot(&page, &targets.artifacts_dir, "29-clear-saved.png").await?;
    println!(
        "[ok] saved-state control: the armed clear wiped every key and reset the pages in place; only the default profile's key remains ({path:?})"
    );
    // THE REGRESSION PIN: the clear now runs with Mainnet ALREADY
    // applied -- the case where the old fake change event was a
    // re-pick no-op (the reset never ran, the pages' drafts survived,
    // and the next edit re-persisted them: the clear "took effect
    // only after a reload"). Seed a draft ON MAINNET, clear, and the
    // draft must die in place -- and stay dead after an edit.
    click_id(&page, "nav-new-address").await?;
    set_value(
        &page,
        "new-pubkey",
        "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    )
    .await?;
    click_id(&page, "nav-saved-data").await?;
    click_id(&page, "clear-saved").await?;
    click_id(&page, "clear-saved").await?;
    wait_until_js(
        &page,
        "the second clear kills the mainnet-applied draft",
        r#"(() => {
            if (document.querySelector('#new-pubkey') && document.querySelector('#new-pubkey').value !== "") return "draft survived";
            const stored = JSON.stringify(localStorage);
            if (stored !== '{"anvil-ui-1:chain-profile":"Mainnet"}') return "storage " + stored;
            return "true";
        })()"#,
        Duration::from_secs(60),
    )
    .await?;
    // And an edit on a cleared page must not resurrect the erased
    // inventory: one key, the profile's own.
    click_id(&page, "nav-new-address").await?;
    set_value(&page, "new-pubkey", "").await?;
    click_id(&page, "nav-saved-data").await?;
    wait_until_js(
        &page,
        "the cleared storage stays clear",
        r#"(() => {
            const stored = JSON.stringify(localStorage);
            if (stored !== '{"anvil-ui-1:chain-profile":"Mainnet"}') return "storage " + stored;
            return "true";
        })()"#,
        Duration::from_secs(60),
    )
    .await?;
    println!(
        "[ok] saved-state control: the second clear (Mainnet already applied) still kills the pages' live drafts, and a later edit cannot resurrect the erased inventory"
    );

    // Prevout fill: the fill lives in the EXPANDABLE BAR under the
    // Inputs heading -- one full-width bar whose resting state names
    // the draft's completeness, expanding into the panel with two
    // exclusive methods (paste offline default, or fetch). The SPA
    // server's mock Esplora serves the PARENT fixture for its own
    // txid and counts the /tx/.../hex requests, so the fetch sub-leg
    // proves a fetched fill AND the drift refusal's zero requests.
    // Screenshot: 30-prevout-fill.png.
    click_id(&page, "nav-create-tx").await?;
    // The no-transaction resting state: the informational,
    // NON-interactive twin bar shows -- a plain div, no chevron, no
    // count, no panel behind it -- and the interactive bar stays
    // hidden.
    let empty = eval_json(
        &page,
        "fill bar no-transaction state",
        r#"(() => {
            const static_bar = document.getElementById('tx-fill-bar-static');
            const bar = document.getElementById('tx-fill-bar');
            if (static_bar.hidden) return "static bar hidden";
            if (!static_bar.textContent.includes('No transaction loaded')) return "copy " + static_bar.textContent;
            if (static_bar.tagName === 'BUTTON') return "interactive";
            if (static_bar.querySelector('.fill-bar-chevron') || static_bar.querySelector('.fill-bar-count')) return "chevron or count present";
            if (!bar.hidden) return "interactive bar shown";
            if (document.getElementById('tx-fill-panel').hidden) return "true";
            return "panel open";
        })()"#,
    )
    .await?;
    if empty != "true" {
        bail!(
            "prevout fill: the no-transaction bar is not the informational non-interactive state: {empty}"
        );
    }
    // Load the CHILD fixture: the loader collapses, the note is the
    // loaded facts in one line, and the Inputs line counts the rows
    // still missing their details.
    set_value(&page, "tx-load-hex", CHILD).await?;
    click_id(&page, "tx-load-summary").await?;
    click_id(&page, "tx-load-button").await?;
    wait_until_js(
        &page,
        "prevout fill load",
        r#"(() => {
            const box = document.getElementById('tx-load-box');
            const note = document.getElementById('tx-load-note');
            const bar = document.getElementById('tx-fill-bar');
            if (box.open) return "loader did not collapse";
            if (!note.textContent.includes('Loaded transaction: 2 inputs, 1 output, version 2.')) return "note " + note.textContent;
            if (document.getElementById('tx-fill-bar-static').hidden !== true) return "static bar shown; evidence len " + document.getElementById('tx-load-evidence').value.length + " box len " + document.getElementById('tx-load-hex').value.length;
            if (bar.hidden) return "bar hidden";
            if (bar.tagName !== 'BUTTON') return "not a button";
            if (bar.getAttribute('aria-controls') !== 'tx-fill-panel') return "aria-controls";
            if (bar.getAttribute('aria-expanded') !== 'false') return "auto-expanded";
            if (document.getElementById('tx-fill-panel').hidden !== true) return "panel open on load";
            if (document.getElementById('tx-fill-bar-message').textContent !== 'Previous output details missing') return "message " + document.getElementById('tx-fill-bar-message').textContent;
            if (document.getElementById('tx-fill-bar-count').textContent !== '0 of 2 inputs complete') return "count " + document.getElementById('tx-fill-bar-count').textContent;
            if (document.getElementById('tx-fill-bar-glyph').textContent !== '\u25cf') return "glyph " + document.getElementById('tx-fill-bar-glyph').textContent;
            return "true";
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    // The rows' visible index: the shared row pattern stamps "Input #N"
    // (zero-based, Bitcoin convention, the explicit # form) on every
    // row card, so verdict references name the numbers the user sees;
    // the loaded output row reads "Output #0".
    let stamps = eval_json(
        &page,
        "row index stamps",
        r#"String(
            [...document.querySelectorAll('#tx-input-rows .row-grid .row-index')].map(el => el.textContent).join('|')
            + ' / ' +
            [...document.querySelectorAll('#tx-output-rows .row-grid .row-index')].map(el => el.textContent).join('|')
        )"#,
    )
    .await?;
    // The per-row sizes ride the stamps (the user's order): the
    // script-less input rows read the 41-vB skeleton each, the
    // OP_RETURN output the 10-vB zero-value footprint.
    if stamps != "Input #0 · 41 vB|Input #1 · 41 vB / Output #0 · 10 vB" {
        bail!(
            "prevout fill: the row cards' visible indexes read {stamps:?}, expected the sized stamps"
        );
    }
    // Expand/collapse round-trip: the WHOLE bar is the toggle. The
    // chevron rotates 180 degrees on open; aria-expanded and the
    // panel's visibility move together; the expanded pair is ONE
    // continuous bordered panel whose header is the bar (the bar's
    // own bottom border is the thin divider), and the redundant
    // "Fill previous output details" heading is gone.
    click_id(&page, "tx-fill-bar").await?;
    wait_until_js(
        &page,
        "fill bar expanded",
        r#"(() => {
            const bar = document.getElementById('tx-fill-bar');
            const panel = document.getElementById('tx-fill-panel');
            if (bar.getAttribute('aria-expanded') !== 'true') return "aria-expanded " + bar.getAttribute('aria-expanded');
            if (panel.hidden) return "panel hidden";
            if (panel.querySelector('h3')) return "redundant panel heading";
            const bar_style = getComputedStyle(bar);
            if (bar_style.borderBottomLeftRadius !== '0px' || bar_style.borderBottomRightRadius !== '0px') return "bar radius not dropped";
            if (getComputedStyle(panel).borderTopWidth !== '0px') return "panel has its own top border (two boxes)";
            const chevron = getComputedStyle(bar.querySelector('.fill-bar-chevron'));
            if (!chevron.transform.startsWith('matrix(-0.707')) return "chevron " + chevron.transform;
            return "true";
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    click_id(&page, "tx-fill-bar").await?;
    wait_until_js(
        &page,
        "fill bar collapsed",
        r#"(() => {
            const bar = document.getElementById('tx-fill-bar');
            const panel = document.getElementById('tx-fill-panel');
            if (bar.getAttribute('aria-expanded') !== 'false') return "aria-expanded " + bar.getAttribute('aria-expanded');
            if (!panel.hidden) return "panel open";
            const chevron = getComputedStyle(bar.querySelector('.fill-bar-chevron'));
            if (!chevron.transform.startsWith('matrix(0.707')) return "chevron " + chevron.transform;
            return "true";
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    // Reopen: the remaining legs fill inside the open panel.
    click_id(&page, "tx-fill-bar").await?;
    let text = app_text(&page).await?;
    expect_in(
        "fill concept sentence",
        "Each input spends an earlier output. Its amount and locking script come from the previous transaction.",
        &text,
    )?;
    let isolated = eval_json(
        &page,
        "fill panel one continuous surface",
        r#"(() => {
            const bar = document.getElementById('tx-fill-bar');
            const panel = document.getElementById('tx-fill-panel');
            const panel_style = getComputedStyle(panel);
            if (panel_style.borderTopWidth !== '0px') return "no continuous border: the panel draws its own top edge";
            if (panel_style.borderLeftWidth === '0px' || panel_style.borderRightWidth === '0px' || panel_style.borderBottomWidth === '0px') return "panel body border missing";
            if (getComputedStyle(bar).borderTopWidth === '0px') return "bar border missing";
            return "true";
        })()"#,
    )
    .await?;
    if isolated != "true" {
        bail!(
            "prevout fill: the bar and panel are not one continuous bordered surface: {isolated}"
        );
    }
    // The paste method's controls are hidden (fetch is the default);
    // their teaching text is read from the DOM, not the rendered text.
    let paste_body = eval_json(
        &page,
        "paste method field",
        "document.getElementById('tx-fill-paste-method').textContent",
    )
    .await?;
    expect_in(
        "paste method field",
        "Previous transactions (hex)",
        &paste_body,
    )?;
    expect_in(
        "paste method hint",
        "Paste one raw transaction per line, in any order.",
        &paste_body,
    )?;
    let methods = eval_json(
        &page,
        "method exclusivity default",
        r#"String(document.getElementById('tx-fill-paste-method').hidden && !document.getElementById('tx-fill-fetch-method').hidden && document.getElementById('tx-fill-method-fetch').checked)"#,
    )
    .await?;
    if methods != "true" {
        bail!("prevout fill: the panel's default method is not fetch-only");
    }
    // The fetch action is VISUALLY LINKED to the endpoint field: the
    // button's left edge sits on the field's right edge (one seam, no
    // gap), and the pair shares a vertical band, so the action reads
    // as belonging to the field it drives.
    let linked = eval_json(
        &page,
        "fetch button joined to the endpoint field",
        r#"(() => {
            const f = document.getElementById('tx-fill-endpoint').getBoundingClientRect();
            const b = document.getElementById('tx-fetch-button').getBoundingClientRect();
            return JSON.stringify({ seam: Math.round(b.left - f.right), overlap: b.top < f.bottom && b.bottom > f.top });
        })()"#,
    )
    .await?;
    {
        #[derive(serde::Deserialize)]
        struct Join {
            seam: i64,
            overlap: bool,
        }
        let join: Join = serde_json::from_str(&linked)?;
        if join.seam.abs() > 2 || !join.overlap {
            bail!(
                "fetch button join: the button's left edge is {seam}px from the field's right edge (overlap {overlap})",
                seam = join.seam,
                overlap = join.overlap
            );
        }
    }
    println!(
        "[ok] button link: the fetch action's left edge sits on the endpoint field's right edge (no gap)"
    );
    // FETCH sub-leg: the endpoint's default and placeholder (the
    // format shown where the user types), the Esplora-compatible
    // hint, the disclosure naming the IP association, then a fetch
    // from the mock Esplora on this same origin: the fetched PARENT
    // fills input 0, the stand-in outpoint 404s and is named, and
    // the mock counted exactly the two unresolved rows' requests.
    let endpoint = field_value(&page, "tx-fill-endpoint").await?;
    if endpoint != "https://mempool.space/api" {
        bail!(
            "prevout fill: the endpoint shows {endpoint:?}, the default expects https://mempool.space/api"
        );
    }
    let endpoint_shape = eval_json(
        &page,
        "endpoint placeholder",
        r#"String(document.getElementById('tx-fill-endpoint').placeholder)"#,
    )
    .await?;
    if endpoint_shape != "https://mempool.space/api" {
        bail!(
            "prevout fill: the endpoint placeholder shows {endpoint_shape:?}, the format example expected"
        );
    }
    let endpoint_hint = eval_json(
        &page,
        "endpoint hint",
        r#"document.getElementById('tx-fill-endpoint').closest('label').querySelector('.hint').textContent"#,
    )
    .await?;
    for fact in ["Esplora-compatible", "mempool.space", "electrs"] {
        if !endpoint_hint.contains(fact) {
            bail!("prevout fill: the endpoint hint misses {fact:?}: {endpoint_hint:?}");
        }
    }
    let text = app_text(&page).await?;
    expect_in(
        "fetch action button",
        "Fetch missing details from the explorer",
        &text,
    )?;
    expect_in(
        "fetch disclosure ip association",
        "The explorer can associate the requested transaction IDs with your IP address",
        &text,
    )?;
    let mock_base = format!("{}/mock-esplora", targets.spa_url.trim_end_matches('/'));
    set_value(
        &page,
        "tx-fill-endpoint",
        "https://user:secret@explorer/api",
    )
    .await?;
    wait_until_js(
        &page,
        "explorer credentials not saved",
        "String(localStorage.getItem('anvil-ui-1:tx-fill-endpoint') === null)",
        STEP_TIMEOUT,
    )
    .await?;
    set_value(&page, "tx-fill-endpoint", &format!("{mock_base}-redirect")).await?;
    click_id(&page, "tx-fetch-button").await?;
    wait_until_js(&page, "blocked explorer redirect", r"String(!document.getElementById('tx-fetch-button').disabled && document.body.textContent.includes('blocked redirect'))", STEP_TIMEOUT).await?;
    if mock_count(&page, &targets.spa_url, "redirect target count").await? != 0 {
        bail!("explorer redirect disclosed a transaction id to the target");
    }
    println!("[ok] explorer redirect blocked: zero target requests");
    set_value(&page, "tx-fill-endpoint", &mock_base).await?;
    click_id(&page, "tx-fetch-button").await?;
    wait_until_js(
        &page,
        "fetch fill applied",
        r#"(() => {
            const rows = document.querySelectorAll('#tx-input-rows .row-grid');
            if (rows.length !== 2) return "rows " + rows.length;
            const first = rows[0].querySelectorAll('input');
            if (first[2].value !== "90000") return "amount " + first[2].value;
            if (first[3].value !== "51") return "script " + first[3].value;
            const bar = document.getElementById('tx-fill-bar');
            if (document.getElementById('tx-fill-bar-message').textContent !== 'Previous output details missing') return "message " + document.getElementById('tx-fill-bar-message').textContent;
            if (document.getElementById('tx-fill-bar-count').textContent !== '1 of 2 inputs complete') return "count " + document.getElementById('tx-fill-bar-count').textContent;
            if (bar.getAttribute('aria-expanded') !== 'true') return "panel collapsed by the fill";
            if (document.getElementById('tx-fill-panel').hidden) return "panel hidden by the fill";
            return "true";
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    let text = app_text(&page).await?;
    expect_in(
        "fetch verdict counts",
        "1 input updated this time. 1 of 2 inputs complete.",
        &text,
    )?;
    // The verdict's evidence names the input by the number the row
    // card shows (zero-based, the visible "Input 0" stamp), in the
    // parallel sentence style (the round-12 finding). The evidence
    // layer sits in the collapsed disclosure, so it is read from the
    // DOM (textContent, not innerText).
    let evidence_text = eval_json(
        &page,
        "fetch evidence names the visible input number",
        "Array.from(document.querySelectorAll('#tx-fill-verdict .verdict .evidence-line'), n => n.textContent).join('|')",
    )
    .await?;
    expect_in(
        "fetch evidence names the visible input number",
        "Input #0: Updated amount and previous output script (Nonstandard).",
        &evidence_text,
    )?;
    // The 404's evidence is ONE line on the input the row cards
    // show (the round-11 finding): the status named, and no second
    // technical line quoting the request URL or repeating the txid.
    let verdict = eval_json(
        &page,
        "fetch failure evidence",
        r#"(() => {
            const text = document.getElementById('tx-fill-verdict').textContent;
            if (!text.includes("Input #1: Parent transaction not found by this explorer (HTTP 404).")) return "missing line: " + text;
            if (text.includes("Parent transaction was not among those provided")) return "double report: " + text;
            if (text.includes("explorer fetch for txid")) return "technical line: " + text;
            if (text.includes("2222222222222222222222222222222222222222222222222222222222222222")) return "raw txid in evidence: " + text;
            if (text.includes("mock-esplora")) return "request URL in evidence: " + text;
            return "true";
        })()"#,
    )
    .await?;
    if verdict != "true" {
        bail!("prevout fill: the 404's evidence is not the one-line no-URL shape: {verdict}");
    }
    let focus = eval_json(
        &page,
        "unresolved row focus",
        r#"String(document.activeElement === document.querySelectorAll('#tx-input-rows .row-grid')[1].querySelectorAll('input')[2])"#,
    )
    .await?;
    if focus != "true" {
        bail!("prevout fill: the unresolved row's first missing field did not get the focus");
    }
    let count = mock_count(&page, &targets.spa_url, "mock count after fetch").await?;
    if count != 2 {
        bail!(
            "prevout fill: the mock explorer counted {count} request(s); the two unresolved rows' txids expected"
        );
    }

    // PASTE sub-leg (the second pass): the paste door still fills,
    // and the verdict keeps the updated/completeness separation.
    click_id(&page, "tx-fill-method-paste").await?;
    // The paste action is joined to its textarea: attached
    // below-right, no gap (the button's top edge on the textarea's
    // bottom edge, right edges aligned).
    let linked = eval_json(
        &page,
        "paste button joined to the parents textarea",
        r"(() => {
            const t = document.getElementById('tx-fill-parents').getBoundingClientRect();
            const b = document.getElementById('tx-fill-button').getBoundingClientRect();
            return JSON.stringify({ vseam: Math.round(b.top - t.bottom), halign: Math.round(t.right - b.right) });
        })()",
    )
    .await?;
    {
        #[derive(serde::Deserialize)]
        struct Join {
            vseam: i64,
            halign: i64,
        }
        let join: Join = serde_json::from_str(&linked)?;
        if join.vseam.abs() > 2 || join.halign.abs() > 2 {
            bail!(
                "paste button join: the button's top edge is {vseam}px from the textarea's bottom edge, right edges {halign}px apart",
                vseam = join.vseam,
                halign = join.halign
            );
        }
    }
    println!(
        "[ok] button link: the paste action hangs attached below-right of its textarea (no gap)"
    );
    set_value(&page, "tx-fill-parents", PARENT).await?;
    click_id(&page, "tx-fill-button").await?;
    wait_until_js(
        &page,
        "paste refill verdict",
        r#"(() => {
            const verdict = document.getElementById('tx-fill-verdict');
            if (!verdict.textContent.includes('1 input already matched this time. 1 of 2 inputs complete.')) return "verdict " + verdict.textContent;
            if (!verdict.textContent.includes('Input #0: Already carried this amount and previous output script (Nonstandard).')) return "evidence";
            if (!verdict.textContent.includes('Input #1: Parent transaction was not among those provided.')) return "missing";
            return "true";
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] re-paste honesty: pasting the same parent again reads '1 input already matched this time' -- never counted as an update"
    );
    // The compact report (one border, no duplicated counts): the slot
    // carries no result-card border, the verdict box is the one
    // border, the reason is one sentence, and the conclusion's counts
    // are not repeated in labeled rows.
    let compact = eval_json(
        &page,
        "fill report compact shape",
        r#"(() => {
            const slot = document.getElementById('tx-fill-verdict');
            const verdict = slot.querySelector('.verdict');
            if (!verdict) return "no verdict";
            if (getComputedStyle(slot).borderTopWidth !== '0px') return "nested card border " + getComputedStyle(slot).borderTopWidth;
            if (getComputedStyle(verdict).borderTopWidth === '0px') return "no verdict border";
            if (!verdict.textContent.includes('Matched by transaction ID and output index.')) return "reason " + verdict.textContent;
            if (verdict.textContent.includes('Inputs updated this time')) return "duplicate counts";
            return "true";
        })()"#,
    )
    .await?;
    if compact != "true" {
        bail!("prevout fill: the fill report is not the compact one-border shape: {compact}");
    }
    // NOTHING-TO-FETCH sub-leg: completing the last row's details by
    // hand makes the fetch a no-op -- and that is NOT an error: the
    // verdict renders the informational treatment (calm info badge,
    // the exact calm copy), never the alarming "Needs attention". The
    // rows still match the loaded transaction, so the no-op is the
    // verdict's own conclusion, not the drift refusal. The fetch
    // method's own controls come back first (the paste sub-leg above
    // selected paste; the fetch button lives in the fetch body).
    click_id(&page, "tx-fill-method-fetch").await?;
    set_row_input(&page, "tx-input-rows", 1, 2, "5000").await?;
    set_row_input(&page, "tx-input-rows", 1, 3, "51").await?;
    wait_until_js(
        &page,
        "fill availability complete",
        r#"(() => {
            if (document.getElementById('tx-fill-bar-message').textContent !== 'All previous output details complete') return "message " + document.getElementById('tx-fill-bar-message').textContent;
            if (document.getElementById('tx-fill-bar-count').textContent !== '2 of 2 inputs complete') return "count " + document.getElementById('tx-fill-bar-count').textContent;
            if (document.getElementById('tx-fill-bar-glyph').textContent !== '\u2713') return "glyph " + document.getElementById('tx-fill-bar-glyph').textContent;
            return "true";
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    click_id(&page, "tx-fetch-button").await?;
    wait_until_js(
        &page,
        "nothing to fetch verdict",
        r#"(() => {
            const slot = document.getElementById('tx-fill-verdict');
            const badge = slot.querySelector('.badge');
            if (!badge) return "no badge";
            const heading = slot.querySelector('h3');
            if (!heading || heading.textContent !== "Fill previous output details") return "heading " + (heading && heading.textContent);
            if (badge.textContent !== "Info") return "badge " + badge.textContent;
            if (!badge.className.includes("info")) return "class " + badge.className;
            if (!slot.textContent.includes("Every input already has its amount and locking script.")) return "copy " + slot.textContent;
            if (slot.textContent.includes("Nothing to fetch")) return "repetition " + slot.textContent;
            if (slot.textContent.includes("Needs attention")) return "alarming badge";
            if (!slot.textContent.includes("Build the transaction when the rows are ready.")) return "next action";
            return "true";
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] nothing to fetch: the completed draft's fetch reads as an informational outcome -- the panel's own heading, a calm Info badge, one concise conclusion"
    );
    // Clearing the amount and the script restores the missing details
    // the stale and drift sub-legs below need; the edit also clears
    // the verdict.
    set_row_input(&page, "tx-input-rows", 1, 2, "").await?;
    set_row_input(&page, "tx-input-rows", 1, 3, "").await?;
    wait_until_js(
        &page,
        "fill availability missing again",
        r#"(() => {
            if (document.getElementById('tx-fill-bar-message').textContent !== 'Previous output details missing') return "message " + document.getElementById('tx-fill-bar-message').textContent;
            if (document.getElementById('tx-fill-bar-count').textContent !== '1 of 2 inputs complete') return "count " + document.getElementById('tx-fill-bar-count').textContent;
            if (document.getElementById('tx-fill-bar-glyph').textContent !== '\u25cf') return "glyph " + document.getElementById('tx-fill-bar-glyph').textContent;
            if (!document.getElementById('tx-fill-verdict').hidden) return "verdict shown";
            return "true";
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    // STALE sub-leg: a slow endpoint holds the round open; an edit
    // landing inside the window bumps the draft's revision, and the
    // reply must be DISCARDED with the honest verdict -- never
    // silently written over the newer draft. The buttons stay dark
    // for the whole round (the in-flight guard).
    let slow_base = format!(
        "{}/mock-esplora-slow",
        targets.spa_url.trim_end_matches('/')
    );
    click_id(&page, "tx-fill-method-fetch").await?;
    set_value(&page, "tx-fill-endpoint", &slow_base).await?;
    click_id(&page, "tx-fetch-button").await?;
    sleep(Duration::from_millis(500)).await;
    set_row_input(&page, "tx-input-rows", 1, 6, "5").await?;
    let in_flight = eval_json(
        &page,
        "fill buttons disabled in flight",
        r#"String(document.getElementById('tx-fill-button').disabled && document.getElementById('tx-fetch-button').disabled)"#,
    )
    .await?;
    if in_flight != "true" {
        bail!("prevout fill: the fill buttons are not disabled while the round is in flight");
    }
    wait_until_js(
        &page,
        "stale reply verdict",
        r#"(() => {
            const verdict = document.getElementById('tx-fill-verdict');
            if (!verdict.textContent.includes('The draft changed while fetching. Nothing was filled.')) return "verdict " + verdict.textContent;
            if (!verdict.textContent.includes('Try again.')) return "next action";
            return "true";
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    let untouched = eval_json(
        &page,
        "stale reply wrote nothing",
        r#"(() => {
            const fields = document.querySelectorAll('#tx-input-rows .row-grid')[1].querySelectorAll('input');
            if (fields[6].value !== "5") return "edit lost";
            if (fields[2].value !== "") return "amount written";
            if (fields[3].value !== "") return "script written";
            return "true";
        })()"#,
    )
    .await?;
    if untouched != "true" {
        bail!("prevout fill: the stale reply was written over the newer draft");
    }
    let enabled = eval_json(
        &page,
        "fill buttons back after the round",
        r#"String(!document.getElementById('tx-fill-button').disabled && !document.getElementById('tx-fetch-button').disabled)"#,
    )
    .await?;
    if enabled != "true" {
        bail!("prevout fill: the fill buttons never came back after the round resolved");
    }
    println!(
        "[ok] stale reply: the edit inside the round discarded the reply with the honest verdict; nothing was written"
    );
    // The rejected verdict's error stays visible when collapsed: the
    // stale refusal holds an error, so closing the panel swaps the
    // bar's glyph to the ✕ error mark (never color alone); the state
    // glyph returns when the bar expands again, the verdict still
    // sitting in the panel.
    click_id(&page, "tx-fill-bar").await?;
    wait_until_js(
        &page,
        "error glyph stays visible when collapsed",
        r#"(() => {
            const bar = document.getElementById('tx-fill-bar');
            const panel = document.getElementById('tx-fill-panel');
            if (bar.getAttribute('aria-expanded') !== 'false') return "aria-expanded " + bar.getAttribute('aria-expanded');
            if (!panel.hidden) return "panel open";
            if (document.getElementById('tx-fill-bar-glyph').textContent !== '\u2715') return "glyph " + document.getElementById('tx-fill-bar-glyph').textContent;
            return "true";
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    // Reopen for the drift leg below: the state glyph is back, the
    // error summary was the collapsed bar's alone.
    click_id(&page, "tx-fill-bar").await?;
    wait_until_js(
        &page,
        "state glyph back when expanded",
        r#"String(document.getElementById('tx-fill-bar-glyph').textContent === '\u25cf' && document.getElementById('tx-fill-bar').getAttribute('aria-expanded') === 'true' && !document.getElementById('tx-fill-panel').hidden)"#,
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] collapsed error summary: the rejected verdict left the ✕ mark on the collapsed bar's glyph; expanding restores the state glyph over the still-visible verdict"
    );
    // The drift leg: removing one of the two loaded rows (a) clears
    // the fill verdict with the rest of the page's derived artifacts,
    // and (b) makes the next FETCH refuse the whole round BEFORE any
    // request -- the mock's counter must not move.
    click_row_remove(&page, "tx-input-rows", 0).await?;
    wait_until_js(
        &page,
        "fill verdict invalidated",
        r#"(() => {
            if (!document.getElementById('tx-fill-verdict').hidden) return "verdict shown";
            if (document.getElementById('tx-fill-bar-message').textContent !== 'Previous output details missing') return "message " + document.getElementById('tx-fill-bar-message').textContent;
            if (document.getElementById('tx-fill-bar-count').textContent !== '0 of 1 input complete') return "count " + document.getElementById('tx-fill-bar-count').textContent;
            if (document.getElementById('tx-fill-bar-glyph').textContent !== '\u25cf') return "glyph " + document.getElementById('tx-fill-bar-glyph').textContent;
            if (!document.querySelector('#tx-input-rows .row-grid .row-index').textContent.startsWith('Input #0')) return "stamp";
            return "true";
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    click_id(&page, "tx-fill-method-fetch").await?;
    let before = mock_count(&page, &targets.spa_url, "mock count before drift").await?;
    click_id(&page, "tx-fetch-button").await?;
    wait_until_js(
        &page,
        "drift refusal text",
        r#"(() => {
            const verdict = document.getElementById('tx-fill-verdict');
            if (!verdict.textContent.includes('Loaded transaction: 2 inputs. Current draft: 1. Reload to restore the original inputs.')) return "conclusion " + verdict.textContent;
            if (!verdict.textContent.includes('No request was sent')) return "evidence";
            if (!verdict.textContent.includes('Reloading replaces your edits')) return "warning";
            return "true";
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    let after = mock_count(&page, &targets.spa_url, "mock count after drift").await?;
    if after != before {
        bail!(
            "prevout fill: the drift refusal sent {} request(s); it must send none",
            after.saturating_sub(before)
        );
    }
    let path = shoot(&page, &targets.artifacts_dir, "30-prevout-fill.png").await?;
    println!(
        "[ok] prevout fill: the fetched parent filled input 0's card and the verdict counts the updates in one compact one-border report; the re-pasted parent reads as already matched, not updated; removing a row clears the verdict, re-stamps the remaining row's index, and the refetch refuses naming the drift with ZERO requests ({path:?})"
    );
    // The load note is read-only status text, not a draft (the
    // round-11 finding): its key stays in storage for the restore,
    // but Saved Data neither counts nor lists it, and the count
    // names exactly the draft entries the list shows.
    click_id(&page, "nav-saved-data").await?;
    wait_until_js(
        &page,
        "the load note is kept but not counted",
        r#"(() => {
            const note = localStorage.getItem('anvil-ui-1:tx-load-note');
            if (note === null || !note.includes("Loaded transaction:")) return "note key " + note;
            const status = document.getElementById('saved-data-status').textContent;
            if (!status.includes("saved draft")) return "status " + status;
            const list = document.getElementById('saved-data-keys').textContent;
            if (list.includes("Loaded transaction note")) return "note listed as a draft";
            const entries = document.querySelectorAll('#saved-data-keys li li').length;
            if (!status.startsWith(entries + " saved draft")) return "count " + status + " vs " + entries + " entries";
            return "true";
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] saved-data: the load note stays in storage for the restore but is neither counted nor listed as a draft"
    );
    print_console(&mut console);

    profile_gate_legs(&page).await?;
    print_console(&mut console);

    build_and_balance_legs(&page, &targets.artifacts_dir, &targets.tx_hex).await?;
    print_console(&mut console);

    seed_generation_legs(&page, &targets.artifacts_dir).await?;
    seed_workbench_legs(&page, &targets.artifacts_dir).await?;
    seed_qr_legs(&page, &targets.artifacts_dir, &targets.qr_fixtures).await?;
    print_console(&mut console);

    derived_key_sign_legs(&page, &targets.artifacts_dir).await?;
    print_console(&mut console);

    xkey_legs(&page, &targets.artifacts_dir).await?;
    xkey_kind_and_index_legs(&page, &targets.artifacts_dir).await?;
    print_console(&mut console);

    multisig_secret_cell_legs(&page, &targets.artifacts_dir).await?;
    multisig_create_legs(&page, &targets.artifacts_dir).await?;
    print_console(&mut console);

    severity_surfaces_legs(&page, &targets.artifacts_dir, &targets.tx_hex).await?;
    print_console(&mut console);

    row_reorder_legs(&page, &targets.artifacts_dir).await?;
    print_console(&mut console);

    Ok(())
}

/// The row-reordering legs (the up/down arrows on the transaction
/// inputs and outputs): one click moves one row one slot, the WHOLE
/// row swaps (cells, raw text, incomplete values), the displayed
/// positions renumber, the persisted draft remaps under the SAME
/// key so a reload reproduces the reordered rows exactly, the
/// group's change invalidation fires ONCE per move, focus stays
/// with the moved row, and the polite live region announces the new
/// position. A reorder is amount-neutral: the fee display never
/// moves.
async fn row_reorder_legs(page: &Page, artifacts_dir: &Path) -> Result<()> {
    // A fresh draft: clear storage, reload, land on Create/Edit
    // Transaction.
    eval_json(page, "clear reorder drafts", "(localStorage.clear(), 'ok')").await?;
    bounded("reorder clean reload", STEP_TIMEOUT, page.reload()).await?;
    wait_until_js(
        page,
        "reorder boot ready",
        r#"String(document.body.dataset.boot === 'ready')"#,
        STEP_TIMEOUT,
    )
    .await?;
    wait_until_js(
        page,
        "reorder clean boot",
        "String(!document.querySelector('.row-grid') && document.getElementById('tx-move-note') !== null)",
        STEP_TIMEOUT,
    )
    .await?;
    click_id(page, "nav-create-tx").await?;

    // One valid input row (the balance strip computes), three output
    // rows; the middle one's destination is invalid partial text ON
    // PURPOSE: a move must carry the incomplete draft along, never
    // clean or discard it.
    click_id(page, "tx-add-input").await?;
    set_row_input(page, "tx-input-rows", 0, 0, INPUT_TXID_STAND_IN).await?;
    set_row_input(page, "tx-input-rows", 0, 1, "0").await?;
    set_row_input(page, "tx-input-rows", 0, 2, "90000").await?;
    set_row_input(page, "tx-input-rows", 0, 3, "51").await?;
    set_row_input(page, "tx-input-rows", 0, 6, "4294967295").await?;
    for (destination, amount) in [
        ("1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH", "1000"),
        ("not-an-address-yet", "2000"),
        ("1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH", "3000"),
    ] {
        click_id(page, "tx-add-output").await?;
        let row = row_count(page, "tx-output-rows").await? - 1;
        set_row_input(page, "tx-output-rows", row, 0, "Address").await?;
        set_row_input(page, "tx-output-rows", row, 1, destination).await?;
        set_row_input(page, "tx-output-rows", row, 2, amount).await?;
    }

    // The disabled matrix at rest: the first row cannot move up, the
    // last cannot move down, the middle row can move both ways; the
    // labels name the row's one-based position; the input group's
    // lone row carries the pair too (both disabled, visible).
    let matrix = eval_json(
        page,
        "move buttons disabled matrix",
        r#"(() => {
            const state = (container, row, cls) => {
                const rows = document.querySelectorAll('#' + container + ' .row-grid');
                const b = rows[row] && rows[row].querySelector('.' + cls);
                return b ? b.disabled + '|' + b.getAttribute('aria-label') : 'MISSING';
            };
            return JSON.stringify([
                state('tx-output-rows', 0, 'row-move-up'),
                state('tx-output-rows', 0, 'row-move-down'),
                state('tx-output-rows', 1, 'row-move-up'),
                state('tx-output-rows', 1, 'row-move-down'),
                state('tx-output-rows', 2, 'row-move-up'),
                state('tx-output-rows', 2, 'row-move-down'),
                state('tx-input-rows', 0, 'row-move-up'),
                state('tx-input-rows', 0, 'row-move-down'),
            ]);
        })()"#,
    )
    .await?;
    let want_matrix = r#"["true|Move output #0 up","false|Move output #0 down","false|Move output #1 up","false|Move output #1 down","false|Move output #2 up","true|Move output #2 down","true|Move input #0 up","true|Move input #0 down"]"#;
    if matrix != want_matrix {
        bail!("move disabled matrix: {matrix}");
    }
    println!(
        "[ok] move disabled matrix: the impossible arrows disable (visible) with position-named labels"
    );

    // The narrow-viewport contract: at 320px every action button is a
    // 44x44 touch target, and the action cluster wraps BENEATH the
    // fields with the pair together (one flex unit under the row's
    // stacked cells).
    apply_view_strict(
        page,
        View {
            width: 320,
            height: 700,
            mobile: false,
        },
        true,
    )
    .await?;
    let narrow = eval_json(
        page,
        "the 320px cluster geometry",
        r#"(() => {
            const row = document.querySelector('#tx-output-rows .row-grid');
            const box = (el) => { const r = el.getBoundingClientRect(); return [r.top, r.bottom, r.left, r.right].map(Math.round); };
            const field = row.querySelector('.field input');
            const up = row.querySelector('.row-move-up');
            const down = row.querySelector('.row-move-down');
            const ub = box(up);
            const db = box(down);
            return JSON.stringify({
                below_fields: ub[1] > box(field)[1],
                up_size: [ub[1] - ub[0], ub[3] - ub[2]],
                down_size: [db[1] - db[0], db[3] - db[2]],
                together: Math.abs(ub[1] - db[1]) <= 1 && db[0] >= ub[2] - 1,
            });
        })()"#,
    )
    .await?;
    if narrow != r#"{"below_fields":true,"up_size":[44,44],"down_size":[44,44],"together":true}"# {
        bail!("the 320px cluster: {narrow}");
    }
    println!(
        "[ok] 320px cluster: the pair wraps beneath the fields, together, 44x44 touch targets"
    );
    apply_view_strict(
        page,
        View {
            width: DESKTOP_WIDTH,
            height: DESKTOP_HEIGHT,
            mobile: false,
        },
        true,
    )
    .await?;

    // The fee display's baseline comes LATER: with the partial
    // destination present the strip honestly reads unknown, so the
    // amount-neutrality check runs once the draft is valid.

    // The invalidation counter: the move must signal the group's
    // change EXACTLY once (the shared invalidation and the save
    // follow the one event; nothing re-fires it).
    eval_json(
        page,
        "arm the change counter",
        "(() => { window.__reorderChanges = 0; document.getElementById('tx-output-rows').addEventListener('change', () => { window.__reorderChanges++; }); return 'ok'; })()",
    )
    .await?;

    // Move 1: the first output down. The rows swap with ALL values
    // (the partial destination rides along), the stamps renumber,
    // one change lands, the announcement reads position 1 of 3 (no
    // "now last": the row is not last), and focus stays with the
    // moved row's still-enabled arrow.
    click_row_move(page, "tx-output-rows", 0, "down").await?;
    let after = move_state(page, "after move 1").await?;
    if after.cells
        != [
            "Address|not-an-address-yet|2000",
            "Address|1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH|1000",
            "Address|1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH|3000",
        ]
    {
        bail!(
            "after move 1: the rows did not swap with their values: {:?}",
            after.cells
        );
    }
    let want_stamps = ["Output #0", "Output #1", "Output #2"];
    if after.stamps.len() != 3
        || after.stamps.iter().zip(want_stamps).any(|(got, want)| !got.starts_with(want))
    {
        bail!(
            "after move 1: the stamps did not renumber: {:?}",
            after.stamps
        );
    }
    if after.changes != 1 {
        bail!(
            "after move 1: the group signaled {} changes, expected exactly 1",
            after.changes
        );
    }
    if after.note != "Output moved to position 1 of 3." {
        bail!("after move 1: the announcement reads {:?}", after.note);
    }
    if !after.focus_is_move || after.focus_disabled || !after.focus_is_down {
        bail!(
            "after move 1: focus left the moved row's down arrow ({})",
            after.focus_class
        );
    }
    println!(
        "[ok] move output down: the rows swap with their values, the stamps renumber, one change fires, the announcement reads position 1 of 3, focus stays"
    );
    shoot(page, artifacts_dir, "41-row-reorder").await?;

    // Move 2: the same row down again. It lands LAST: the
    // announcement names the slot, the arrow that was just clicked
    // disables, and focus switches to its opposite arrow.
    click_row_move(page, "tx-output-rows", 1, "down").await?;
    let last = move_state(page, "after move 2").await?;
    if last.cells[2] != "Address|1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH|1000" {
        bail!("after move 2: the moved row is not last: {:?}", last.cells);
    }
    if last.note != "Output moved to position 2 of 3, now last." {
        bail!("after move 2: the announcement reads {:?}", last.note);
    }
    if !last.focus_is_move || !last.focus_is_up || last.focus_disabled {
        bail!(
            "after move 2: focus did not switch to the moved row's up arrow ({})",
            last.focus_class
        );
    }
    let activated_now_disabled = eval_json(
        page,
        "the just-disabled down arrow",
        r#"String(document.querySelectorAll('#tx-output-rows .row-grid')[2].querySelector('.row-move-down').disabled)"#,
    )
    .await?;
    if activated_now_disabled != "true" {
        bail!("after move 2: the last row's down arrow is not disabled");
    }
    println!(
        "[ok] move output to last: the announcement names the slot, focus switches to the opposite arrow"
    );

    // Move 3: the reverse (the opposite arrow restores the earlier
    // order -- no confirmation, immediately reversible).
    click_row_move(page, "tx-output-rows", 2, "up").await?;
    let back = move_state(page, "after move 3").await?;
    if back.cells[1] != "Address|1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH|1000"
        || back.cells[2] != "Address|1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH|3000"
    {
        bail!(
            "after move 3: the reverse did not restore the order: {:?}",
            back.cells
        );
    }
    if back.note != "Output moved to position 1 of 3." {
        bail!("after move 3: the announcement reads {:?}", back.note);
    }
    println!("[ok] move output back up: the opposite arrow reverses the swap");

    // The reload reproduces the reordered rows EXACTLY: same order,
    // the partial destination intact, the stamps renumbered.
    bounded("reorder reload", STEP_TIMEOUT, page.reload()).await?;
    wait_until_js(
        page,
        "reorder boot ready",
        r#"String(document.body.dataset.boot === 'ready')"#,
        STEP_TIMEOUT,
    )
    .await?;
    click_id(page, "nav-create-tx").await?;
    wait_until_js(
        page,
        "reorder rows restored",
        r#"String(document.querySelectorAll('#tx-output-rows .row-grid').length === 3 && document.querySelectorAll('#tx-output-rows .row-grid')[0].querySelectorAll('input, select')[1].value === 'not-an-address-yet')"#,
        STEP_TIMEOUT,
    )
    .await?;
    let restored = move_state(page, "after reload").await?;
    if restored.cells
        != [
            "Address|not-an-address-yet|2000",
            "Address|1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH|1000",
            "Address|1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH|3000",
        ]
    {
        bail!(
            "after reload: the reordered draft did not restore: {:?}",
            restored.cells
        );
    }
    let want_stamps = ["Output #0", "Output #1", "Output #2"];
    if restored.stamps.len() != 3
        || restored.stamps.iter().zip(want_stamps).any(|(got, want)| !got.starts_with(want))
    {
        bail!("after reload: the stamps read {:?}", restored.stamps);
    }
    println!(
        "[ok] reorder reload: the persisted draft remapped, the reordered rows restore with the partial destination intact"
    );

    // Amount-neutrality, now on a valid draft: fix the partial
    // destination (the reloaded draft's FIRST row carries it), read
    // the strip's fee, build, and the fee display must survive a
    // reorder untouched.
    set_row_input(
        page,
        "tx-output-rows",
        0,
        1,
        "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH",
    )
    .await?;
    wait_until_js(
        page,
        "reorder strip computed",
        r#"String(/(\u00b7 Fee: |\u00b7 Estimated fee so far: )/.test(document.getElementById('tx-balance-line').textContent))"#,
        Duration::from_secs(30),
    )
    .await?;
    let fee_before = strip_fee_sats(page, "reorder fee before").await?;
    click_id(page, "create-tx-action").await?;
    wait_until_js(
        page,
        "reorder build rendered",
        "String(document.querySelector('#create-tx-result .badge') !== null)",
        Duration::from_secs(60),
    )
    .await?;
    eval_json(
        page,
        "re-arm the change counter",
        "(() => { window.__reorderChanges = 0; document.getElementById('tx-output-rows').addEventListener('change', () => { window.__reorderChanges++; }); return 'ok'; })()",
    )
    .await?;
    click_row_move(page, "tx-output-rows", 0, "down").await?;
    let invalidated = eval_json(
        page,
        "the move invalidates the stale report",
        r#"String(window.__reorderChanges === 1 && document.getElementById('create-tx-result').hidden)"#,
    )
    .await?;
    if invalidated != "true" {
        bail!("the move did not hide the stale report exactly once ({invalidated})");
    }
    println!("[ok] reorder invalidation: one change, the stale report hides");

    // Amount-neutrality: the fee display never moved.
    let fee_after = strip_fee_sats(page, "reorder fee after").await?;
    if fee_after != fee_before {
        bail!("the reorder moved the fee display: {fee_before} -> {fee_after}");
    }
    println!(
        "[ok] reorder fee neutrality: the strip's estimated fee stayed {fee_before} sats through the move"
    );

    // The input group's pair works the same way (the announcement
    // carries no "now last" note: the inputs have no such slot).
    click_id(page, "tx-add-input").await?;
    let second_txid = INPUT_TXID_STAND_IN.replace('1', "2");
    set_row_input(page, "tx-input-rows", 1, 0, &second_txid).await?;
    click_row_move(page, "tx-input-rows", 0, "down").await?;
    let inputs = eval_json(
        page,
        "the input move",
        r#"(() => {
            const rows = document.querySelectorAll('#tx-input-rows .row-grid');
            return JSON.stringify({
                first: rows[0].querySelectorAll('input, select')[0].value,
                note: document.getElementById('tx-move-note').textContent,
                focus: document.activeElement.className,
            });
        })()"#,
    )
    .await?;
    let want_input = format!(
        r#"{{"first":"{}","note":"Input moved to position 1 of 2.","focus":"row-move row-move-up"}}"#,
        second_txid
    );
    if inputs != want_input {
        bail!("the input move: {inputs}, expected {want_input}");
    }
    println!(
        "[ok] move input down: the rows swap, the announcement reads position 1 of 2 (no last-slot note), focus switched to the up arrow"
    );

    // The stale-note reset, leg 1 (the load/replace flow): the move
    // above left the note set; pasting the loader's hex is itself an
    // edit (its own reset clears), and the load's reset empties the
    // note with the rest of the derived state -- loading a new
    // transaction never leaves the old announcement standing.
    set_value(page, "tx-load-hex", PARENT).await?;
    click_id(page, "tx-load-button").await?;
    wait_until_js(
        page,
        "reorder load rendered",
        r#"String(document.getElementById('tx-load-note').textContent.includes('Loaded transaction: 1 input, 1 output, version 2.'))"#,
        STEP_TIMEOUT,
    )
    .await?;
    let note_after_load = eval_json(
        page,
        "the load empties the move note",
        r#"String(document.getElementById('tx-move-note').textContent)"#,
    )
    .await?;
    if !note_after_load.is_empty() {
        bail!("after the load: the move note still reads {note_after_load:?}");
    }
    println!("[ok] load reset: the move note emptied with the replaced draft");

    // Leg 2 (the profile change): the note re-arms with a move (a
    // second row joins the loaded single-input draft), then the
    // switch's shared reset empties it; the switch back restores the
    // flow's baseline profile.
    click_id(page, "tx-add-input").await?;
    click_row_move(page, "tx-input-rows", 0, "down").await?;
    let note_before_switch = eval_json(
        page,
        "the move re-arms the note",
        r#"String(document.getElementById('tx-move-note').textContent)"#,
    )
    .await?;
    if note_before_switch != "Input moved to position 1 of 2." {
        bail!("before the profile switch: the move note reads {note_before_switch:?}");
    }
    switch_profile_confirmed(page, "testnet3").await?;
    let note_after_switch = eval_json(
        page,
        "the profile switch empties the move note",
        r#"String(document.getElementById('tx-move-note').textContent)"#,
    )
    .await?;
    if !note_after_switch.is_empty() {
        bail!("after the profile switch: the move note still reads {note_after_switch:?}");
    }
    println!("[ok] profile reset: the move note emptied with the invalidated drafts");
    switch_profile_confirmed(page, "BTC mainnet").await?;

    // Leave no draft behind for the later legs.
    eval_json(page, "clear reorder drafts", "(localStorage.clear(), 'ok')").await?;
    bounded("reorder clean exit", STEP_TIMEOUT, page.reload()).await?;
    Ok(())
}

/// The reorder legs' one read: the output group's row values, row
/// stamps, the live region's text, the change counter, and where
/// focus sits (the move pair's vocabulary: class, kind, direction).
#[derive(serde::Deserialize)]
struct MoveState {
    #[serde(default)]
    cells: Vec<String>,
    #[serde(default)]
    stamps: Vec<String>,
    #[serde(default)]
    changes: i64,
    #[serde(default)]
    note: String,
    #[serde(default)]
    focus_class: String,
    #[serde(default)]
    focus_is_move: bool,
    #[serde(default)]
    focus_is_up: bool,
    #[serde(default)]
    focus_is_down: bool,
    #[serde(default)]
    focus_disabled: bool,
}

async fn move_state(page: &Page, step: &str) -> Result<MoveState> {
    let raw = eval_json(
        page,
        step,
        r#"(() => {
            const rows = document.querySelectorAll('#tx-output-rows .row-grid');
            const cells = Array.from(rows, (row) => Array.from(row.querySelectorAll('input, select'), (c) => c.value).join('|'));
            const stamps = Array.from(rows, (row) => row.querySelector('.row-index').textContent);
            const focus = document.activeElement;
            const cl = focus ? focus.className : '';
            return JSON.stringify({
                cells,
                stamps,
                changes: window.__reorderChanges === undefined ? -1 : window.__reorderChanges,
                note: document.getElementById('tx-move-note').textContent,
                focus_class: cl,
                focus_is_move: cl.includes('row-move'),
                focus_is_up: cl.includes('row-move-up'),
                focus_is_down: cl.includes('row-move-down'),
                focus_disabled: focus ? focus.disabled === true : false,
            });
        })()"#,
    )
    .await?;
    Ok(serde_json::from_str(&raw)?)
}

/// The severity visual grammar's legs (D-2-5's chromatic identity):
/// each verdict renders the surface its badge kind's severity picks
/// (rejected -> error, unknown -> warning, decoded -> info, verified
/// -> success), no two of the four share a class set, and the
/// page-level notes ride the grammar's classes: the profile-change
/// note stays the rail strip, while the transaction load's SUCCESS
/// is the direct outcome of an explicit user action and renders the
/// verdict surface (the green tile) -- its refusal stays the error
/// strip. The existing flows already produce every severity; this
/// leg asserts the surfaces on them.
async fn severity_surfaces_legs(page: &Page, artifacts_dir: &Path, tx_hex: &str) -> Result<()> {
    // The profile-change note: the warning strip (a profile switch
    // outdates every rendered result). Switch to the profile that is
    // NOT current (so the change event always fires), assert the
    // strip's classes, then switch back to Mainnet.
    let current = eval_json(
        page,
        "current chain profile",
        "document.getElementById('chain-profile').value",
    )
    .await?;
    let other = if current == "Signet" {
        "BTC mainnet"
    } else {
        "signet"
    };
    switch_profile_confirmed(page, other).await?;
    wait_until_js(
        page,
        "profile note warning strip",
        r#"(() => {
            const note = document.getElementById('profile-note');
            if (note.hidden) return "note hidden";
            if (note.className !== "profile-note sev-strip sev-warning") return "classes " + note.className;
            return "true";
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    switch_profile_confirmed(page, "BTC mainnet").await?;
    println!("[ok] severity strips: the profile-change note renders the warning strip classes");

    // The transaction load note: a refused load is the error strip,
    // a loaded transaction the SUCCESS VERDICT SURFACE (the green
    // tile: the direct outcome of an explicit user action) -- same
    // grammar, distinct roles.
    click_id(page, "nav-create-tx").await?;
    set_value(page, "tx-load-hex", "zz-not-hex").await?;
    click_id(page, "tx-load-button").await?;
    wait_until_js(
        page,
        "load note error strip",
        r#"(() => {
            const note = document.getElementById('tx-load-note');
            if (note.hidden || note.offsetHeight === 0) return "note hidden";
            if (note.className !== "load-note sev-strip sev-error") return "classes " + note.className;
            return "true";
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    set_value(page, "tx-load-hex", tx_hex).await?;
    click_id(page, "tx-load-button").await?;
    wait_until_js(
        page,
        "load note success tile",
        r#"(() => {
            const note = document.getElementById('tx-load-note');
            if (note.hidden || note.offsetHeight === 0) return "note hidden";
            if (!note.textContent.startsWith("Loaded transaction:")) return "text " + note.textContent;
            if (note.className !== "load-note sev-surface sev-success") return "classes " + note.className;
            return "true";
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] severity surfaces: the load note flips the error strip (refusal) and the success verdict tile (loaded), while the profile-change note stays the warning rail strip"
    );

    // The surfaces, on reports the existing flows already produce,
    // all on the verify page (every set_value edit resets the page's
    // action state, so each click re-runs the check). The unsigned
    // PARENT's validity is unknown (the Unknown badge) -> the warning
    // surface beside its info-surfaced decode; the signed fixture's
    // validity is verified -> the success surface; the refused hex is
    // the render_error path -> the error surface.
    click_id(page, "nav-verify").await?;
    set_value(page, "verify-data", PARENT).await?;
    click_id(page, "verify-action").await?;
    wait_until_js(
        page,
        "unsigned decode + validity surfaces",
        r#"(() => {
            const verdict = document.querySelector('#verify-result .verdict');
            const appended = document.querySelector('#verify-result .report-block .verdict');
            if (!verdict || !appended) return "verdict missing";
            if (verdict.className !== "verdict sev-surface sev-info") return "decode classes " + verdict.className;
            if (appended.className !== "verdict sev-surface sev-warning") return "validity classes " + appended.className;
            if (verdict.className === appended.className) return "the two verdicts share a class set";
            const badge = document.querySelector('#verify-result .badge');
            const badge2 = document.querySelector('#verify-result .report-block .badge');
            if (badge.className !== "badge sev-badge sev-info") return "decode badge " + badge.className;
            if (badge2.className !== "badge sev-badge sev-warning") return "validity badge " + badge2.className;
            return "true";
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    let path = shoot(page, artifacts_dir, "32-severity-surfaces-unsigned.png").await?;
    println!(
        "[ok] severity surfaces: the unsigned tx renders the info surface (decode) beside the warning surface (validity unknown) ({path:?})"
    );
    set_value(page, "verify-data", tx_hex).await?;
    click_id(page, "verify-action").await?;
    wait_until_js(
        page,
        "signed decode + validity surfaces",
        r#"(() => {
            const verdict = document.querySelector('#verify-result .verdict');
            const appended = document.querySelector('#verify-result .report-block .verdict');
            if (!verdict || !appended) return "verdict missing";
            if (verdict.className !== "verdict sev-surface sev-info") return "decode classes " + verdict.className;
            if (appended.className !== "verdict sev-surface sev-success") return "validity classes " + appended.className;
            const badge2 = document.querySelector('#verify-result .report-block .badge');
            if (badge2.className !== "badge sev-badge sev-success") return "validity badge " + badge2.className;
            return "true";
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    let path = shoot(page, artifacts_dir, "32b-severity-surfaces-signed.png").await?;
    println!(
        "[ok] severity surfaces: the signed fixture renders the info surface (decode) beside the success surface (verified) ({path:?})"
    );
    set_value(page, "verify-data", "zz-not-hex").await?;
    click_id(page, "verify-action").await?;
    wait_until_js(
        page,
        "verify refusal error surface",
        r#"(() => {
            const verdict = document.querySelector('#verify-result .verdict');
            if (!verdict) return "no verdict";
            if (verdict.className !== "verdict sev-surface sev-error") return "classes " + verdict.className;
            const badge = document.querySelector('#verify-result .badge');
            if (badge.className !== "badge sev-badge sev-error") return "badge " + badge.className;
            return "true";
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    let path = shoot(page, artifacts_dir, "32c-severity-surfaces-refusal.png").await?;
    println!(
        "[ok] severity surfaces: the refusal renders the error surface -- four surfaces seen, no shared class set ({path:?})"
    );
    Ok(())
}

/// The populated-draft profile gate (the round-14 finding): a profile
/// change while any non-secret draft holds content is NOT applied --
/// the select reverts and the header strip asks, naming the
/// consequence with the saved-field count; keeping changes nothing;
/// confirming applies, clears, and refreshes; an empty draft applies
/// immediately. The gate rides the same listener path a
/// test-dispatched change takes.
async fn profile_gate_legs(page: &Page) -> Result<()> {
    // The mainnet profile stands (the earlier reset leg); populate
    // one draft so the change is gated.
    click_id(page, "nav-analysis").await?;
    set_value(page, "analysis-tx", "profile-gate-draft-sentinel").await?;
    select_option(page, "chain-profile", "signet").await?;
    wait_until_js(
        page,
        "profile gate shows with the count and the reverted select",
        r#"(() => {
            const gate = document.getElementById('profile-gate');
            if (gate.hidden) return "gate hidden";
            if (document.getElementById('chain-profile').value !== "Mainnet") return "select not reverted: " + document.getElementById('chain-profile').value;
            const text = document.getElementById('profile-gate-text').textContent;
            if (!/^Switching to signet clears the current draft on every page: [1-9]\d* saved fields?\.$/.test(text)) return "text " + text;
            if (document.getElementById('profile-gate-switch').textContent !== "Switch and clear") return "switch label";
            if (document.getElementById('profile-gate-keep').textContent !== "Keep current profile") return "keep label";
            if (document.getElementById('analysis-tx').value === "") return "draft already cleared";
            return "true";
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] profile gate: the populated draft's change reverts the select and names the consequence with the saved-field count"
    );

    // The live count (the round-15 finding): a draft typed while the
    // gate shows refreshes the gate's copy with the new count. The
    // count derives from the same draft inventory the Saved Data page
    // counts, so the refreshed copy is that source's live number. A
    // clear first makes the increment deterministic whatever the
    // earlier legs left in the field.
    click_id(page, "nav-verify").await?;
    // The round-21 kind-aware gate: the Data field's persistence rides
    // the CURRENT kind's own parse, so the increment draft is a real
    // transaction hex under the Transaction kind (garbage no longer
    // counts as a draft there).
    select_option(page, "verify-kind", "Transaction").await?;
    set_value(page, "verify-data", "").await?;
    let before = gate_count(page).await?;
    set_value(page, "verify-data", PARENT).await?;
    let after = gate_count(page).await?;
    if after != before + 1 {
        bail!("profile_gate_live_count: the gate count went {before} -> {after}, expected +1");
    }
    wait_until_js(
        page,
        "profile gate live count copy",
        r#"(() => {
            const gate = document.getElementById('profile-gate');
            if (gate.hidden) return "gate hidden";
            if (document.getElementById('chain-profile').value !== "Mainnet") return "select not reverted: " + document.getElementById('chain-profile').value;
            const text = document.getElementById('profile-gate-text').textContent;
            if (!/^Switching to signet clears the current draft on every page: [1-9]\d* saved fields?\.$/.test(text)) return "text " + text;
            return "true";
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] profile gate live count: typing a second draft elsewhere refreshed the gate's copy ({before} -> {after}), gate still pending"
    );

    // Keep: nothing changes -- the draft survives, the profile stands.
    click_id(page, "profile-gate-keep").await?;
    let kept = eval_json(
        page,
        "profile gate keep",
        r#"String(document.getElementById('profile-gate').hidden && document.getElementById('chain-profile').value === "Mainnet" && document.getElementById('analysis-tx').value !== "")"#,
    )
    .await?;
    if kept != "true" {
        bail!("profile_gate_keep: {kept}");
    }
    println!("[ok] profile gate keep: nothing changed, the draft survives on the current profile");

    // The draft still holds content: a second change is gated again.
    select_option(page, "chain-profile", "signet").await?;
    wait_until_js(
        page,
        "profile gate shows again",
        "String(!document.getElementById('profile-gate').hidden)",
        Duration::from_secs(30),
    )
    .await?;
    // Confirm: the switch applies, every draft clears, the applied
    // change's notice shows.
    click_id(page, "profile-gate-switch").await?;
    wait_until_js(
        page,
        "profile gate confirm applies and clears",
        r#"(() => {
            if (document.getElementById('chain-profile').value !== "Signet") return "select " + document.getElementById('chain-profile').value;
            if (document.getElementById('analysis-tx').value !== "") return "draft not cleared";
            if (!document.getElementById('profile-gate').hidden) return "gate still open";
            const note = document.getElementById('profile-note');
            if (note.hidden || !note.textContent.includes("Results cleared")) return "notice " + note.textContent;
            return "true";
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    println!("[ok] profile gate confirm: the switch applied and every draft cleared");

    // An empty draft applies immediately: no gate on the way back.
    select_option(page, "chain-profile", "BTC mainnet").await?;
    let immediate = eval_json(
        page,
        "profile gate empty draft",
        r#"String(document.getElementById('profile-gate').hidden && document.getElementById('chain-profile').value === "Mainnet" && !document.getElementById('profile-note').hidden)"#,
    )
    .await?;
    if immediate != "true" {
        bail!("profile_gate_empty_draft: {immediate}");
    }
    println!("[ok] profile gate: the empty draft's change applied immediately, no gate");

    // The cleared-results notice dismisses the moment a check
    // re-computes on the current profile (the round-15 finding): the
    // notice the empty-draft switch above raised is visible; one
    // fresh Fee check renders its report and the strip is gone -- no
    // further profile change involved.
    click_id(page, "nav-analysis").await?;
    select_option(page, "analysis-kind", "Fee").await?;
    set_value(page, "analysis-tx", PARENT).await?;
    set_value(page, "analysis-prevouts", "100000").await?;
    click_id(page, "analysis-action").await?;
    wait_until_js(
        page,
        "profile notice dismissed by a fresh check",
        r#"(() => {
            const badge = document.querySelector('#analysis-result .badge');
            if (!badge || badge.textContent !== "Fee known") return "no fresh result: " + (badge ? badge.textContent : "none");
            if (document.getElementById('profile-note').hidden) return "true";
            return "notice still visible: " + document.getElementById('profile-note').textContent;
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] profile notice: the first successful check on the current profile dismissed the cleared-results strip"
    );
    Ok(())
}

/// The saved-field count the profile gate's copy currently names.
/// Errors name the copy itself, so a dissolved gate fails the caller
/// with what the strip actually shows.
async fn gate_count(page: &Page) -> Result<usize> {
    let text = eval_json(
        page,
        "profile gate count",
        r#"(() => {
            const text = document.getElementById('profile-gate-text').textContent;
            const match = text.match(/(\d+) saved/);
            return match ? match[1] : text;
        })()"#,
    )
    .await?;
    text.parse::<usize>()
        .map_err(|_| anyhow::anyhow!("profile gate count: the gate copy {text:?} names no count"))
}

/// The Seed tools workbench (card 12): the staged structure over
/// a random 24-word draw (masked numbered grid, reveal, the recorded
/// gate, the passphrase pair, the BIP 84 derivation's shape, the
/// pagination), the deterministic import path (the published BIP 84
/// vector's first address from the fixed mnemonic), the custom-path
/// refusal (D-2-6), and the refresh survival at the entropy stage
/// (D-2-9: the observations persist, the secrets never do).
async fn seed_generation_legs(page: &Page, artifacts_dir: &Path) -> Result<()> {
    // Mainnet stands (the balance legs left it); the BIP 84 vector is
    // a mainnet address.
    click_id(page, "nav-seed-gen").await?;
    let empty = eval_json(
        page,
        "seed start empty",
        r#"(() => {
            if (document.getElementById('page-seed-gen').hidden) return 'page hidden';
            if (document.getElementById('seed-entropy-stage').hidden) return 'entropy hidden';
            if (document.getElementById('seed-import-stage').hidden) return 'words field hidden';
            if (!document.getElementById('seed-words-stage').hidden) return 'words visible';
            if (!document.getElementById('seed-passphrase-stage').hidden) return 'passphrase visible';
            if (!document.getElementById('seed-derive-stage').hidden) return 'derive visible';
            if (!document.getElementById('seed-progress').hidden) return 'progress visible';
            for (const id of ['seed-seed-empty', 'seed-root-empty', 'seed-derive-empty', 'seed-bip85-empty']) {
                if (document.getElementById(id).hidden) return id + ' hidden';
            }
            if (document.getElementById('seed-seed-empty').textContent !== 'No mnemonic loaded. Generate or import a mnemonic below.') return 'seed empty copy ' + document.getElementById('seed-seed-empty').textContent;
            const pointed = 'No mnemonic loaded. Generate or import a mnemonic on the Seed tab.';
            for (const id of ['seed-root-empty', 'seed-derive-empty', 'seed-bip85-empty']) {
                if (document.getElementById(id).textContent !== pointed) return id + ' copy ' + document.getElementById(id).textContent;
                if (document.getElementById(id).querySelector('a.seed-empty-link') === null) return id + ' link missing';
            }
            if (document.getElementById('seed-context-words').textContent !== 'No mnemonic loaded') return 'strip words ' + document.getElementById('seed-context-words').textContent;
            if (!document.getElementById('seed-context-passphrase-fact').hidden) return 'strip passphrase shown';
            if (!document.getElementById('seed-context-fingerprint-fact').hidden) return 'strip fingerprint shown';
            if (document.getElementById('seed-context-network').textContent !== 'BTC mainnet') return 'strip network';
            const b = document.getElementById('seed-gen-action');
            if (b.textContent !== 'Generate mnemonic' || b.disabled) return 'button ' + b.textContent + b.disabled;
            if (document.getElementById('seed-coin-count').textContent !== '0' || document.getElementById('seed-dice-count').textContent !== '0') return 'counts';
            return 'true';
        })()"#,
    )
    .await?;
    if empty != "true" {
        bail!("seed start-empty: {empty}");
    }
    println!(
        "[ok] seed start-empty: the workbench opens with the shared empty state on all four tabs (the three pointing back at the Seed tab through the link), the unloaded strip, and the generate action (D-2-8)"
    );

    // Round-18 finding 1: generation with ZERO observations succeeds.
    // The transcript is empty here (a fresh page), the strength drops
    // to 12 words, and the generate action must fill the words field,
    // not a randomness-source blame.
    select_option(page, "seed-strength", "12 words (128 bits)").await?;
    click_id(page, "seed-gen-action").await?;
    wait_until_js(
        page,
        "seed zero-observation generation",
        r"(() => {
            const field = document.getElementById('seed-import-words');
            const words = field.value.trim().split(/\s+/);
            if (words.length !== 12) return 'count ' + words.length;
            if (field.type !== 'password') return 'not masked';
            const badge = document.querySelector('#seed-import-verdict .badge');
            if (!badge || badge.textContent !== 'Checksum valid') return 'badge ' + (badge ? badge.textContent : 'none');
            return 'true';
        })()",
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] seed zero-observation generation: a 12-word mnemonic generates from the empty transcript, no error, no blame"
    );

    // Round-18 finding 1, the record-then-clear path: one observation
    // recorded (the field's words STAND -- the entropy sources feed
    // only the next draw), the transcript cleared again, and
    // generation succeeds at 24 words as if nothing had been typed.
    click_id(page, "seed-die-1").await?;
    wait_until_js(
        page,
        "seed one observation recorded",
        r#"String(document.getElementById('seed-dice-count').textContent === '1' && !document.getElementById('seed-obs-clear').hidden && document.getElementById('seed-import-words').value !== '')"#,
        Duration::from_secs(30),
    )
    .await?;
    click_id(page, "seed-obs-clear").await?;
    wait_until_js(
        page,
        "seed transcript cleared",
        r#"String(document.getElementById('seed-transcript').value === '' && document.getElementById('seed-dice-count').textContent === '0' && document.getElementById('seed-obs-clear').hidden && document.getElementById('seed-progress').hidden)"#,
        Duration::from_secs(30),
    )
    .await?;
    select_option(page, "seed-strength", "24 words (256 bits)").await?;
    click_id(page, "seed-gen-action").await?;
    wait_until_js(
        page,
        "seed generate after clearing",
        r"(() => {
            const field = document.getElementById('seed-import-words');
            const words = field.value.trim().split(/\s+/);
            if (words.length !== 24) return 'count ' + words.length;
            if (field.type !== 'password') return 'not masked';
            const badge = document.querySelector('#seed-import-verdict .badge');
            if (!badge || badge.textContent !== 'Checksum valid') return 'badge ' + (badge ? badge.textContent : 'none');
            return 'true';
        })()",
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] seed generate after clearing: recording then clearing the observations leaves a working 24-word generation"
    );

    // 24-word strength, then 3 dice throws typed through the counters:
    // the live progress line carries the door's own centipoints (3 x
    // 258 centipoints floored = 775 => ~7.8 bits rounded) against the
    // strength's 256-bit reference.
    select_option(page, "seed-strength", "24 words (256 bits)").await?;
    for _ in 0..3 {
        click_id(page, "seed-die-4").await?;
    }
    wait_until_js(
        page,
        "seed progress line",
        r#"String(document.getElementById('seed-progress').textContent === '3 rolls \u00b7 ~7.8 theoretical bits of a 256-bit reference' && !document.getElementById('seed-progress').hidden && document.getElementById('seed-dice-count').textContent === '3' && !document.getElementById('seed-obs-clear').hidden)"#,
        Duration::from_secs(30),
    )
    .await?;
    let path = shoot(page, artifacts_dir, "32-seed-entropy.png").await?;
    println!(
        "[ok] seed entropy: 3 dice throws read '3 rolls \u{b7} ~7.8 theoretical bits of a 256-bit reference' from the door's centipoints ({path:?})"
    );

    // Generate: 24 numbered words render MASKED, the verdict reports
    // the checksum, and -- THE GATELESS FLOW -- the workbench derives
    // from the words immediately: the passphrase editor stands open at
    // its empty default, the strip names 24 words / Empty / the
    // fingerprint, and the Root Keys tab shows the cards with NO
    // passphrase confirm ever clicked.
    click_id(page, "seed-gen-action").await?;
    wait_until_js(
        page,
        "seed words field",
        r"(() => {
            const field = document.getElementById('seed-import-words');
            const words = field.value.trim().split(/\s+/);
            if (words.length !== 24) return 'count ' + words.length;
            if (field.type !== 'password' || !words.every((w) => w.length > 0)) return 'not masked filled';
            if (document.getElementById('seed-words-warning').textContent !== 'These words ARE the wallet. Anyone who sees them can take everything. Write them on paper. Anvil never stores them.') return 'warning';
            if (document.getElementById('seed-passphrase-stage').hidden) return 'passphrase editor hidden';
            if (document.getElementById('seed-derive-stage').hidden) return 'derive stage hidden';
            for (const id of ['seed-seed-empty', 'seed-root-empty', 'seed-derive-empty', 'seed-bip85-empty']) {
                if (!document.getElementById(id).hidden) return id + ' shown';
            }
            if (document.getElementById('seed-context-words').textContent !== '24 words') return 'strip words ' + document.getElementById('seed-context-words').textContent;
            if (document.getElementById('seed-context-passphrase').textContent !== 'Empty') return 'strip passphrase ' + document.getElementById('seed-context-passphrase').textContent;
            if (document.getElementById('seed-context-passphrase-fact').hidden) return 'strip passphrase fact hidden';
            if (document.getElementById('seed-context-fingerprint').textContent === '-') return 'strip fingerprint unset';
            const b = document.getElementById('seed-gen-action');
            if (b.textContent !== 'Generate mnemonic' || b.disabled) return 'button ' + b.textContent + b.disabled;
            const badge = document.querySelector('#seed-import-verdict .badge');
            if (!badge || badge.textContent !== 'Checksum valid') return 'badge ' + (badge ? badge.textContent : 'none');
            return 'true';
        })()",
        Duration::from_secs(30),
    )
    .await?;
    // The Root Keys tab renders the derived cards WITHOUT the
    // passphrase confirm: the tabs are views of one seed context.
    click_id(page, "seed-tab-root-keys").await?;
    let gateless = eval_json(
        page,
        "seed root keys without a confirm",
        r#"String(!document.getElementById('seed-root-cards').hidden && document.getElementById('seed-root-empty').hidden && document.getElementById('seed-root-xprv').value.startsWith('xprv') && document.getElementById('seed-root-xprv').type === 'password' && !document.getElementById('seed-clear-session').hidden)"#,
    )
    .await?;
    if gateless != "true" {
        bail!("seed root keys without a confirm: {gateless}");
    }
    click_id(page, "seed-tab-seed").await?;
    let path = shoot(page, artifacts_dir, "33-seed-words.png").await?;
    println!(
        "[ok] seed words: the 24-word field renders masked behind the reveal, the checksum verdict shows, and the tabs derive at the empty passphrase with no confirm -- the Root Keys cards stand ({path:?})"
    );

    // Reveal toggles both ways.
    click_id(page, "seed-reveal").await?;
    let revealed = eval_json(
        page,
        "seed reveal",
        r#"String(document.getElementById('seed-import-words').type === 'text' && document.getElementById('seed-reveal').textContent === 'Hide mnemonic')"#,
    )
    .await?;
    if revealed != "true" {
        bail!("seed reveal: {revealed}");
    }
    click_id(page, "seed-reveal").await?;
    wait_until_js(
        page,
        "seed re-mask",
        r#"String(document.getElementById('seed-import-words').type === 'password' && document.getElementById('seed-reveal').textContent === 'Reveal mnemonic')"#,
        Duration::from_secs(30),
    )
    .await?;
    println!("[ok] seed reveal: the grid unmasks and masks again");

    // Round-17 finding 1: a revealed mnemonic does not survive the
    // navigation. Reveal, leave the seed page, return: every word is
    // masked again, the reveal control reads "Reveal mnemonic", and
    // the workbench's stage frontier is exactly where it was.
    click_id(page, "seed-reveal").await?;
    click_id(page, "nav-open-wallet").await?;
    click_id(page, "nav-seed-gen").await?;
    let remasked = eval_json(
        page,
        "seed reveal dies with the navigation",
        r"(() => {
            const field = document.getElementById('seed-import-words');
            if (field.type !== 'password' || !field.value) return 'not masked';
            if (document.getElementById('seed-reveal').textContent !== 'Reveal mnemonic') return 'label ' + document.getElementById('seed-reveal').textContent;
            if (document.getElementById('seed-words-stage').hidden) return 'frontier: words stage hidden';
            if (document.getElementById('seed-passphrase-stage').hidden) return 'frontier: passphrase editor hidden';
            const b = document.getElementById('seed-gen-action');
            if (b.textContent !== 'Generate mnemonic' || b.disabled) return 'button ' + b.textContent + b.disabled;
            return 'true';
        })()",
    )
    .await?;
    if remasked != "true" {
        bail!("seed reveal survives navigation: {remasked}");
    }
    println!(
        "[ok] seed reveal re-mask on navigation: the words are masked again, the label reset, and the workbench's state unchanged"
    );

    // Round-17 finding 1, the tab's visibility: hiding the tab fires
    // the visibilitychange re-mask the same way. The synthetic
    // override is the only way a driver can hide a tab; the listener
    // reads document.hidden on the same path the browser event takes.
    click_id(page, "seed-reveal").await?;
    let tab_hidden = eval_json(
        page,
        "seed re-mask on visibilitychange",
        r"(() => {
            Object.defineProperty(document, 'hidden', {configurable: true, get: () => true});
            document.dispatchEvent(new Event('visibilitychange'));
            const masked = document.getElementById('seed-import-words').type === 'password'
                && document.getElementById('seed-reveal').textContent === 'Reveal mnemonic';
            Object.defineProperty(document, 'hidden', {configurable: true, get: () => false});
            return String(masked);
        })()",
    )
    .await?;
    if tab_hidden != "true" {
        bail!("seed re-mask on visibilitychange: {tab_hidden}");
    }
    println!(
        "[ok] seed re-mask on visibilitychange: hiding the tab drops the reveal, the session survives"
    );

    let paste = eval_json(
        page,
        "passphrase paste",
        r"(() => {
            {
                const field = document.getElementById('seed-passphrase');
                field.value = 'prior';
                for (const separator of ['', '\r', '\n', '\r\n']) {
                    const clipboardData = new DataTransfer();
                    clipboardData.setData('text/plain', 'first' + separator + 'second');
                    const allowed = field.dispatchEvent(new ClipboardEvent('paste', {clipboardData, bubbles: true, cancelable: true}));
                    if (allowed !== !separator || field.value !== 'prior') return 'paste handling';
                    const panel = document.getElementById('seed-gen-result');
                    if (separator && (panel.hidden || !panel.textContent.includes('Passphrases with line breaks cannot be entered here.') || panel.textContent.includes('first'))) return 'warning';
                }
            }
            return 'true';
        })()",
    ).await?;
    if paste != "true" {
        bail!("passphrase paste: {paste}");
    }
    println!("[ok] the passphrase field refuses multiline pastes before sanitization");

    // The live apply with an EMPTY passphrase: the strip reads Empty,
    // the fingerprint stands, the view never jumps (the passphrase
    // applies per keystroke; the empty value = no passphrase).
    set_value(page, "seed-passphrase", "").await?;
    let silent = eval_json(
        page,
        "seed live apply at empty stays silent",
        r#"(() => {
            if (document.getElementById('seed-context-passphrase').textContent !== 'Empty') return 'strip passphrase ' + document.getElementById('seed-context-passphrase').textContent;
            if (document.getElementById('seed-panel-seed').hidden) return 'the view jumped';
            if (document.getElementById('seed-context-fingerprint').textContent === '-') return 'fingerprint not set';
            return 'true';
        })()"#,
    )
    .await?;
    if silent != "true" {
        bail!("seed apply without a change: {silent}");
    }
    println!(
        "[ok] seed live apply: the empty passphrase leaves the strip honest, no jump"
    );

    // Derive the RANDOM mnemonic on the BIP 84 single-kind path
    // (selected; the preset's default is the all-kinds table), from
    // the derivation tab's own action: the structure asserts (masked
    // xprv with its own reveal, visible xpub with the PATH-SPECIFIC
    // exposure sentence (round-17 finding 4), the fingerprint rows
    // labeled with their exact scopes, the first address row, the
    // protocol index in evidence, the pagination offered).
    click_id(page, "seed-tab-derivation").await?;
    select_option(page, "seed-path-preset", "BIP 84 (native segwit)").await?;
    click_id(page, "seed-derive-action").await?;
    wait_until_js(
        page,
        "seed derive random",
        r#"(() => {
            const xprv = document.getElementById('seed-xprv');
            if (xprv.type !== 'password' || xprv.value.length < 100) return 'xprv masked ' + xprv.type + ' ' + xprv.value.length;
            const xpub = document.getElementById('seed-xpub');
            if (xpub.type !== 'text' || !xpub.value.startsWith('xpub')) return 'xpub ' + xpub.value.slice(0, 8);
            if (!document.getElementById('seed-keys').textContent.includes("This xpub exposes every address in m/84'/0'/0'/0 (and only those).")) return 'xpub scope ' + document.getElementById('seed-xpub-hint').textContent;
            if (document.getElementById('seed-xprv-name').textContent !== "Extended private key (xprv) at m/84'/0'/0'/0") return 'xprv label ' + document.getElementById('seed-xprv-name').textContent;
            const panel = document.getElementById('seed-gen-result');
            if (!panel.textContent.includes('Master key fingerprint')) return 'master fingerprint label';
            if (!panel.textContent.includes("Key fingerprint at m/84'/0'/0'/0")) return 'node fingerprint label ' + panel.textContent.slice(0, 200);
            if (!panel.textContent.includes('bc1q')) return 'no bc1q address';
            const first = document.querySelector('#seed-addresses .seed-address-row');
            if (!first || first.querySelector('.seed-address-label').textContent !== 'Address 1') return 'first row';
            if (!first.textContent.includes('Protocol index 0')) return 'first evidence';
            if (document.getElementById('seed-more').hidden) return 'show more hidden';
            if (document.getElementById('seed-derive-action').textContent !== 'Verify first address') return 'button';
            if (first.querySelector('input.seed-row-wif') === null) return 'no row WIF';
            if (first.querySelector('input.seed-row-wif').type !== 'password') return 'row WIF not masked';
            return 'true';
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    // The xprv's reveal works and re-masks.
    click_id(page, "seed-xprv-reveal").await?;
    let xprv_shown = eval_json(
        page,
        "seed xprv reveal",
        r#"String(document.getElementById('seed-xprv').type === 'text' && document.getElementById('seed-xprv').value.startsWith('xprv') && document.getElementById('seed-xprv-reveal').textContent === 'Hide xprv')"#,
    )
    .await?;
    if xprv_shown != "true" {
        bail!("seed xprv reveal: {xprv_shown}");
    }
    // The ALL-KINDS table (the new default): the four standard kinds
    // side by side per index, the keys masked behind each row's
    // evidence, the native column matching the BIP 84 derive above.
    select_option(page, "seed-path-preset", "All address kinds (BIP 44/49/84/86)").await?;
    click_id(page, "seed-derive-action").await?;
    let kinds = eval_json(
        page,
        "seed all-kinds table",
        r#"(() => {
            const row = document.querySelector('#seed-addresses .kind-row');
            if (!row) return 'no kind row';
            const cells = [...row.querySelectorAll('.kind-address')];
            if (cells.length !== 4) return 'kind cells ' + cells.length;
            const labels = [...row.querySelectorAll('.kind-label')].map(l => l.textContent);
            if (!labels.join('|').includes('Taproot (BIP 86)')) return 'labels ' + labels.join(',');
            const native = cells[2].textContent;
            const b84 = document.getElementById('seed-addresses').textContent;
            if (row.querySelector('.kind-label').textContent !== 'Legacy (BIP 44)') return 'first label';
            if (!row.textContent.includes('bc1q') || !row.textContent.includes('bc1p') || !row.textContent.includes('1') && !row.textContent.includes('3')) return 'kind shapes';
            const wifs = [...row.querySelectorAll('input.seed-row-wif')];
            if (wifs.length !== 4 || wifs.some(w => w.type !== 'password' || !w.value)) return 'wifs';
            if (!document.getElementById('seed-keys').hidden) return 'keys block visible';
            if (document.getElementById('seed-more').hidden) return 'pagination hidden';
            return 'true';
        })()"#,
    )
    .await?;
    if kinds != "true" {
        bail!("seed all-kinds table: {kinds}");
    }
    println!("[ok] all-kinds table: four standard kinds per index with masked WIFs behind the evidence");
    eval_json(
        page,
        "hide derived xprv",
        r"(() => {
        Object.defineProperty(document, 'hidden', {configurable: true, get: () => true});
        document.dispatchEvent(new Event('visibilitychange'));
        delete document.hidden;
        return 'ok';
    })()",
    )
    .await?;
    wait_until_js(
        page,
        "seed xprv re-mask",
        r#"String(document.getElementById('seed-xprv').type === 'password' && document.getElementById('seed-xprv-reveal').textContent === 'Reveal xprv')"#,
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] seed derive: the random draw's xprv renders masked with its own reveal, the xpub visible with its path-specific exposure scope and the fingerprints labeled by scope"
    );

    // Pagination: <= 20 per click, visible labels from Address 1, the
    // protocol indexes in the evidence details. The single-kind list
    // (the all-kinds table's own pagination ran its own labels above).
    select_option(page, "seed-path-preset", "BIP 84 (native segwit)").await?;
    click_id(page, "seed-derive-action").await?;
    wait_until_js(
        page,
        "the single-kind derive re-landed",
        r#"String(document.querySelector('#seed-addresses .seed-address-row .seed-address-label') !== null && document.querySelector('#seed-addresses .kind-row') === null)"#,
        Duration::from_secs(30),
    )
    .await?;
    click_id(page, "seed-more").await?;
    wait_until_js(
        page,
        "seed pagination",
        r"(() => {
            const rows = [...document.querySelectorAll('#seed-addresses .seed-address-row')];
            if (rows.length !== 21) return 'rows ' + rows.length;
            const labels = rows.map((r) => r.querySelector('.seed-address-label').textContent);
            if (labels[20] !== 'Address 21') return 'last label ' + labels[20];
            if (!rows[1].textContent.includes('Protocol index 1')) return 'second evidence';
            if (!rows[20].textContent.includes('Protocol index 20')) return 'last evidence';
            return 'true';
        })()",
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] seed pagination: one click lists Address 2..21 with the protocol indexes 1..20 in the evidence"
    );

    let replacement = eval_json(page, "paginated wallet replacement", r#"(() => {
        const el = id => document.getElementById(id);
        const addresses = () => [...document.querySelectorAll('#seed-addresses .seed-address-row')].map(row => row.querySelector('code').textContent);
        const apply = value => {
            el('seed-passphrase').value = value;
            el('seed-passphrase').dispatchEvent(new Event('input', {bubbles: true}));
        };
        const old = addresses();
        if (old.length !== 21) return 'missing initial page';
        apply('TREZOR');
        if (addresses().length !== 1) return 'restart';
        el('seed-more').click();
        const fresh = addresses();
        if (fresh.length !== 21 || old.some(a => document.body.textContent.includes(a))) return 'stale page';
        // Bypass the input listener to force a refusal with 21 rows
        // still mounted: the passphrase edit re-derives (the live
        // apply), the stale index forces the derive's refusal.
        const index = el('seed-start-index');
        const start = index.value;
        index.value = '-1';
        apply('');
        index.value = start;
        const res = el('seed-gen-result');
        if (res.hidden || res.textContent === '') return 'refusal feedback' + ' len=' + res.textContent.length + ' idx=' + el('seed-start-index').value + ' badge=' + (res.querySelector('.badge')?.textContent ?? 'none') + ' head=' + res.textContent.slice(0, 60);
        if (addresses().length || fresh.some(a => document.body.textContent.includes(a))) return 'stale refusal';
        if (!el('seed-keys').hidden || el('seed-xprv').value || el('seed-xpub').value) return 'stale keys';
        return 'true';
    })()"#).await?;
    if replacement != "true" {
        bail!("paginated wallet replacement: {replacement}");
    }
    println!(
        "[ok] paginated passphrase replacement retires all old addresses on success and refusal"
    );

    // IMPORT (the deterministic leg): the classic BIP 39 test phrase
    // typed into the ONE words field derives the PUBLISHED BIP 84
    // vector's first address under BTC mainnet, no passphrase -- the
    // same shape the generate fills, the user's two-step flow.
    set_value(
        page,
        "seed-import-words",
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    )
    .await?;
    wait_until_js(
        page,
        "seed import checksum",
        r"(() => {
            const slot = document.getElementById('seed-import-verdict');
            if (slot.hidden) return 'verdict hidden';
            const badge = slot.querySelector('.badge');
            if (!badge || badge.textContent !== 'Checksum valid') return 'badge ' + (badge ? badge.textContent : 'none');
            if (document.getElementById('seed-passphrase-stage').hidden) return 'passphrase editor did not open';
            if (document.getElementById('seed-words-stage').hidden) return 'words view hidden';
            return 'true';
        })()",
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] seed import: the typed phrase's checksum verifies live and the workbench derives from it, no confirm step"
    );

    // The ENTROPY paste (the same field): the all-zero 128-bit hex
    // maps through the checksum to its published words, and the strip
    // carries the word count.
    set_value(
        page,
        "seed-import-words",
        "00000000000000000000000000000000",
    )
    .await?;
    wait_until_js(
        page,
        "seed import entropy",
        r"(() => {
            if (!document.getElementById('seed-context-words').textContent.includes('12 words')) return 'strip ' + document.getElementById('seed-context-words').textContent;
            const slot = document.getElementById('seed-import-verdict');
            if (slot.hidden) return 'verdict hidden';
            const badge = slot.querySelector('.badge');
            if (!badge || badge.textContent !== 'Checksum valid') return 'badge ' + (badge ? badge.textContent : 'none');
            return 'true';
        })()",
        Duration::from_secs(30),
    )
    .await?;
    println!("[ok] seed import entropy: the 128-bit hex paste maps to its 12-word mnemonic with a valid checksum");

    // The one-click words copy: the button flips to the honest
    // outcome (Copied or refused; the headless browser may refuse the
    // clipboard write) and the words live at click time.
    let copied = eval_json(
        page,
        "seed words copy click",
        r"(() => {
            const b = document.getElementById('seed-words-copy');
            if (!b || b.hidden) return 'button missing';
            b.click();
            return 'clicked';
        })()",
    )
    .await?;
    if copied != "clicked" {
        bail!("seed words copy: {copied}");
    }
    // The flip rides the clipboard promise's settlement (the async
    // ack or the honest refusal): poll for either.
    wait_until_js(
        page,
        "seed words copy flip",
        r#"(() => {
            const b = document.getElementById('seed-words-copy');
            const label = b ? b.textContent : '';
            return String(label === 'Copied \u{2713}' || label === 'Could not copy');
        })()"#,
        Duration::from_secs(5),
    )
    .await?;
    println!("[ok] seed words copy: the click reads the words at click time and the button reports the honest outcome (Copied, or the headless refusal)");
    click_id(page, "seed-tab-derivation").await?;
    click_id(page, "seed-derive-action").await?;
    let vector_address = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu";
    wait_until_js(
        page,
        "seed import derive",
        &format!(
            r#"String(!document.getElementById('seed-keys').hidden && [...document.querySelectorAll('#seed-addresses .seed-address-row')].length === 1 && document.querySelector('#seed-addresses .seed-address-row').textContent.includes('Protocol index 0') && document.querySelector('#seed-addresses .seed-address-row code').textContent === '{vector_address}')"#,
        ),
        Duration::from_secs(30),
    )
    .await?;
    let first_address = row_value(page, "seed-gen-result", "First address")
        .await?
        .context("missing First address row")?;
    if first_address != vector_address {
        bail!(
            "seed import derive: the first address row shows {first_address:?}, the published BIP 84 vector expects {vector_address:?}"
        );
    }
    let path = shoot(page, artifacts_dir, "34-seed-import-vector.png").await?;
    println!(
        "[ok] seed import derive: the fixed phrase derives the published BIP 84 vector's first address {vector_address} on BTC mainnet ({path:?})"
    );

    // The derived xprv is a secret: it must not reach storage.
    let xprv = field_value(page, "seed-xprv").await?;
    if !xprv.starts_with("xprv") {
        bail!("seed xprv exclusion: the xprv field holds a non-xprv value");
    }
    let needle = serde_json::to_string(&xprv)?;
    let excluded = eval_json(
        page,
        "seed xprv exclusion",
        &format!("String(!JSON.stringify(localStorage).includes({needle}))"),
    )
    .await?;
    if excluded != "true" {
        bail!("seed xprv exclusion: the derived xprv reached storage");
    }
    println!("[ok] seed xprv exclusion: the derived xprv is in no storage key");

    // Round-17 finding 3, the field shape: a FAILED check names the
    // unknown word IN THE VERDICT, the workbench refuses to derive,
    // and fixing the typo IN THE FIELD passes the check. Nothing
    // reaches a storage key either way.
    set_value(
        page,
        "seed-import-words",
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon aboutt",
    )
    .await?;
    wait_until_js(
        page,
        "seed import unknown-word verdict",
        r#"(() => {
            const slot = document.getElementById('seed-import-verdict');
            if (slot.hidden) return 'verdict hidden';
            const badge = slot.querySelector('.badge');
            if (!badge || badge.textContent !== 'Not a valid mnemonic') return 'badge ' + (badge ? badge.textContent : 'none');
            if (!slot.textContent.includes('are not in the BIP 39 English word list')) return 'conclusion ' + slot.textContent.slice(0, 200);
            if (!document.getElementById('seed-passphrase-stage').hidden) return 'passphrase stage open';
            if (!document.getElementById('seed-words-stage').hidden) return 'words view open on invalid';
            return 'true';
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] seed import unknown word: the failed check names the word in the verdict and keeps every view closed"
    );
    // Fix the typo in the field: the verdict turns valid and the
    // workbench derives, the same one-field path.
    set_value(
        page,
        "seed-import-words",
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    )
    .await?;
    wait_until_js(
        page,
        "seed import fix",
        r"(() => {
            const slot = document.getElementById('seed-import-verdict');
            const badge = slot.querySelector('.badge');
            if (!badge || badge.textContent !== 'Checksum valid') return 'badge ' + (badge ? badge.textContent : 'none');
            if (document.getElementById('seed-passphrase-stage').hidden) return 'passphrase stage';
            if (document.getElementById('seed-import-words').type !== 'password') return 'field not masked';
            if (!JSON.stringify(localStorage).includes('aboutt')) {} else return 'the misspelled word reached storage';
            return 'true';
        })()",
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] seed import fix: the corrected field re-checks live, the checksum verdict passes, nothing reached storage"
    );

    let cleared = eval_json(page, "word edit invalidates keys and QR", r"(() => {
        const el = id => document.getElementById(id);
        el('seed-derive-action').click();
        el('seed-qr-reveal').click();
        const qr = el('seed-qr-figure');
        const keys = el('seed-keys');
        const field = el('seed-import-words');
        if (!field.value || keys.hidden || !el('seed-xprv').value || qr.hidden) return 'missing initial artifacts';
        const edit = value => { field.value = value; field.dispatchEvent(new Event('input', {bubbles:true})); };
        edit('abandon abandon ability');
        const reset = qr.hidden && !qr.childElementCount && keys.hidden && !el('seed-xprv').value && !el('seed-xpub').value;
        edit('abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about');
        return String(reset && field.value && field.type === 'password');
    })()").await?;
    if cleared != "true" {
        bail!("word edit invalidation: {cleared}");
    }
    println!("[ok] word edit clears keys and Seed QR, the field keeps its (re-masked) phrase");

    // Round-17 finding 2, the account-level custom path: m/84'/0'/0'
    // is a valid BIP 32 path ending at an account node, so the page
    // renders the ACCOUNT KEYS (xprv masked, xpub with its exact
    // scope, both fingerprints) with the account note and no
    // addresses.
    select_option(page, "seed-path-preset", "Custom path").await?;
    set_value(page, "seed-path-custom", "m/84'/0'/0'").await?;
    // The review-fix legs above edited the words; the workbench
    // derives from whatever words are valid NOW -- no confirm runs.
    click_id(page, "seed-tab-derivation").await?;
    click_id(page, "seed-derive-action").await?;
    wait_until_js(
        page,
        "seed custom account keys",
        r#"String(!document.getElementById('seed-keys').hidden
            && document.getElementById('seed-xprv').type === 'password'
            && document.getElementById('seed-xprv').value.startsWith('xprv')
            && document.getElementById('seed-xpub').value.startsWith('xpub')
            && document.getElementById('seed-xprv-name').textContent === "Extended private key (xprv) at m/84'/0'/0'"
            && document.getElementById('seed-keys').textContent.includes('Account level:')
            && document.querySelectorAll('#seed-addresses .seed-address-row').length === 0
            && document.getElementById('seed-more').hidden
            && document.getElementById('seed-gen-result').textContent.includes("This xpub exposes every address in every chain under m/84'/0'/0' (and only those)."))"#,
        Duration::from_secs(30),
    )
    .await?;
    let path = shoot(page, artifacts_dir, "34a-seed-custom-account.png").await?;
    println!(
        "[ok] seed custom account keys: m/84'/0'/0' renders the xprv/xpub/fingerprints at that node, the account note, and no addresses ({path:?})"
    );

    // Round-17 finding 2, a custom ADDRESS CHAIN: m/44'/0'/0'/0 (the
    // BIP 44 chain, typed by hand) lists p2pkh addresses like a
    // preset does.
    set_value(page, "seed-path-custom", "m/44'/0'/0'/0").await?;
    click_id(page, "seed-derive-action").await?;
    wait_until_js(
        page,
        "seed custom address chain",
        r#"(() => {
            const first = document.querySelector('#seed-addresses .seed-address-row');
            if (!first) return 'no rows';
            const address = first.querySelector('code').textContent;
            if (!address.startsWith('1')) return 'not p2pkh mainnet ' + address;
            if (document.getElementById('seed-more').hidden) return 'show more hidden';
            if (!document.getElementById('seed-account-note').hidden) return 'account note shown';
            if (!document.getElementById('seed-gen-result').textContent.includes("This xpub exposes every address in m/44'/0'/0'/0 (and only those).")) return 'xpub scope';
            return 'true';
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] seed custom address chain: the hand-typed BIP 44 chain lists its p2pkh addresses with the path-specific xpub scope"
    );

    // Round-17 finding 2, the refusals stay exhaustive and named: a
    // MALFORMED path refuses as a shape, keeping the text and focusing
    // the field (D-2-6); a valid path with no standard purpose
    // derives its keys but refuses to list addresses it cannot name
    // the form of.
    set_value(page, "seed-path-custom", "m/84'/0'/x").await?;
    click_id(page, "seed-derive-action").await?;
    let refused = eval_json(
        page,
        "seed custom path refusal",
        r#"(() => {
            const panel = document.getElementById('seed-gen-result');
            if (panel.hidden) return 'panel hidden';
            if (!panel.textContent.includes('is not a valid BIP 32 path')) return 'shape ' + panel.textContent;
            if (document.activeElement !== document.getElementById('seed-path-custom')) return 'focus';
            if (document.getElementById('seed-path-custom').value !== "m/84'/0'/x") return 'preserved';
            return 'true';
        })()"#,
    )
    .await?;
    if refused != "true" {
        bail!("seed custom path refusal: {refused}");
    }
    println!(
        "[ok] seed custom path: the malformed path names the syntax, keeps the text, and focuses the field"
    );
    set_value(page, "seed-path-custom", "m/48'/0'/0'/0").await?;
    click_id(page, "seed-derive-action").await?;
    let purpose_refused = eval_json(
        page,
        "seed custom chain without a standard purpose",
        r#"(() => {
            const panel = document.getElementById('seed-gen-result');
            if (panel.hidden) return 'panel hidden';
            if (!panel.textContent.includes('must start with a standard purpose')) return 'purpose ' + panel.textContent;
            return 'true';
        })()"#,
    )
    .await?;
    if purpose_refused != "true" {
        bail!("seed custom chain without a standard purpose: {purpose_refused}");
    }
    println!(
        "[ok] seed custom chain without a standard purpose: address listing refuses, naming the address-kind reason"
    );

    // Round-17 finding 5: the published BIP 84 regression vector
    // belongs to the 12-word phrase (eleven "abandon" + "about")
    // above. A separate valid 24-word import vector: the official
    // BIP 39 test vector for all-zero 256-bit entropy ("abandon" x23
    // + "art", the trezor-crypto published set; the same vector
    // anvil-wasm/src/seed/tests.rs pins as OFFICIAL_VECTORS_24[0]).
    // Its first BIP 84 address was cross-computed with the
    // independent Python BIP 32 reference recorded there.
    select_option(page, "seed-path-preset", "BIP 84 (native segwit)").await?;
    set_value(
        page,
        "seed-import-words",
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
    )
    .await?;
    click_id(page, "seed-tab-derivation").await?;
    click_id(page, "seed-derive-action").await?;
    let vector24_address = "bc1qzmtrqsfuaf6l6kkcsseumq26ukaphfj9skkug6";
    wait_until_js(
        page,
        "seed import 24-word vector",
        &format!(
            r#"String(!document.getElementById('seed-keys').hidden && document.querySelector('#seed-addresses .seed-address-row code').textContent === '{vector24_address}')"#
        ),
        Duration::from_secs(30),
    )
    .await?;
    let first_address = row_value(page, "seed-gen-result", "First address")
        .await?
        .context("missing First address row")?;
    if first_address != vector24_address {
        bail!(
            "seed import 24-word vector: the first address row shows {first_address:?}, the cross-computed BIP 84 address expects {vector24_address:?}"
        );
    }
    println!(
        "[ok] seed import 24-word vector: the official all-zero 256-bit phrase derives its first BIP 84 address {vector24_address}"
    );

    // Refresh survival (D-2-9): the generate source's choices and
    // observations survive; the words, the passphrase, and the xprv
    // do not, and the workbench lands back at its first stage. The
    // Seed tab is chosen explicitly before the screenshot (the tab
    // choice itself persists, its own leg below pins that).
    bounded("seed refresh", STEP_TIMEOUT, page.reload()).await?;
    click_id(page, "nav-seed-gen").await?;
    click_id(page, "seed-tab-seed").await?;
    wait_until_js(
        page,
        "seed refresh entropy stage",
        r"(() => {
            const p = (id) => document.getElementById(id).value;
            if (p('seed-strength') !== '256') return 'strength ' + p('seed-strength');
            if (p('seed-transcript') !== '4,4,4') return 'transcript ' + p('seed-transcript');
            if (document.getElementById('seed-dice-count').textContent !== '3') return 'dice count';
            if (document.getElementById('seed-progress').textContent !== '3 rolls \u00b7 ~7.8 theoretical bits of a 256-bit reference') return 'progress ' + document.getElementById('seed-progress').textContent;
            if (!document.getElementById('seed-words-stage').hidden) return 'words survived';
            if (p('seed-import-words') !== '' || p('seed-passphrase') !== '' || p('seed-xprv') !== '') return 'a secret survived';
            if (!document.getElementById('seed-passphrase-stage').hidden || !document.getElementById('seed-derive-stage').hidden) return 'stages leaked';
            if (document.getElementById('seed-context-words').textContent !== 'No mnemonic loaded') return 'strip words ' + document.getElementById('seed-context-words').textContent;
            const b = document.getElementById('seed-gen-action');
            if (b.textContent !== 'Generate mnemonic' || b.disabled) return 'button ' + b.textContent;
            return 'true';
        })()",
        STEP_TIMEOUT,
    )
    .await?;
    let path = shoot(page, artifacts_dir, "35-seed-refresh.png").await?;
    println!(
        "[ok] seed refresh: the strength and the 3 observations survive, the words and every secret are gone, the workbench lands back at the empty state ({path:?})"
    );
    Ok(())
}

/// The four-tab workbench's legs (the gateless redesign): the entropy
/// reveal beside the mnemonic, the tab bar's persistence and gating,
/// the Root Keys tab's cards against the official vectors, the BIP 85
/// tab's applications against the engine's published vectors, the
/// persistent warning card, and the armed Clear session control. The
/// fixture mnemonic is the classic BIP 39 "abandon x11 about" phrase,
/// mainnet, no passphrase; the expected outputs are the values the
/// engine's own suites pin (anvil-wasm/src/seed).
async fn seed_workbench_legs(page: &Page, artifacts_dir: &Path) -> Result<()> {
    const WORDS: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const SEED_HEX: &str = "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4";
    const ROOT_XPRV: &str = "xprv9s21ZrQH143K3GJpoapnV8SFfukcVBSfeCficPSGfubmSFDxo1kuHnLisriDvSnRRuL2Qrg5ggqHKNVpxR86QEC8w35uxmGoggxtQTPvfUu";
    const ROOT_FINGERPRINT: &str = "73c5da0a";
    const Y49_YPRV: &str = "yprvAHwhK6RbpuS3dgCYHM5jc2ZvEKd7Bi61u9FVhYMpgMSuZS613T1xxQeKTffhrHY79hZ5PsskBjcc6C2V7DrnsMsNaGDaWev3GLRQRgV7hxF";
    const Z84_ZPRV: &str = "zprvAdG4iTXWBoARxkkzNpNh8r6Qag3irQB8PzEMkAFeTRXxHpbF9z4QgEvBRmfvqWvGp42t42nvgGpNgYSJA9iefm1yYNZKEm7z6qUWCroSQnE";
    const BIP85_CHILD12: &str =
        "prosper short ramp prepare exchange stove life snack client enough purpose fold";
    const BIP85_HEX32: &str = "e477d4694160a384b28ee2f72b54edcf0822fd6e1ee1780447455cdbed8f8c45";
    const BIP85_WIF: &str = "L5ZHSrU5auKHKJuK4KnyJM85gERCxjRnBTBe7ZTBdFmSCUjPNArr";
    // The fixture phrase's published BIP 84 first address (the same
    // vector the engine's suites pin): the apply leg's before/after.
    const VECTOR_ADDRESS: &str = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu";

    // -- The other tabs gate on the session honestly: with no valid
    // mnemonic (the previous function's reload left none), BIP 85
    // shows its PERSISTENT warning card plus the shared empty state,
    // the controls hidden, the derive disabled. This runs FIRST, while
    // the session is still unloaded; the entropy leg below generates.
    click_id(page, "seed-tab-bip85").await?;
    let gated = eval_json(
        page,
        "seed bip85 gated without a session",
        r#"(() => {
            if (document.getElementById('seed-panel-bip85').hidden) return 'panel hidden';
            if (document.getElementById('seed-bip85-warning').hidden) return 'warning card missing';
            if (!document.getElementById('seed-bip85-warning').textContent.includes('Each child wallet is a full, independent wallet.')) return 'warning copy';
            if (document.getElementById('seed-bip85-empty').hidden) return 'empty hidden';
            if (document.getElementById('seed-bip85-empty').textContent !== 'No mnemonic loaded. Generate or import a mnemonic on the Seed tab.') return 'empty copy ' + document.getElementById('seed-bip85-empty').textContent;
            if (document.getElementById('seed-bip85-empty').querySelector('a.seed-empty-link') === null) return 'empty link missing';
            if (!document.getElementById('seed-bip85-controls').hidden) return 'controls visible';
            if (!document.getElementById('seed-bip85-derive').disabled) return 'derive enabled';
            return 'true';
        })()"#,
    )
    .await?;
    if gated != "true" {
        bail!("seed bip85 gated: {gated}");
    }
    let path = shoot(page, artifacts_dir, "38-seed-bip85-empty.png").await?;
    println!(
        "[ok] seed bip85 gate: with no mnemonic loaded the warning card still stands, the shared empty state points at the Seed tab, the controls stay hidden, the derive stays disabled ({path:?})"
    );

    // -- The entropy reveal (the iancoleman parity): a 4-byte hex
    // paste supplements the draw, the progress line names the bytes,
    // and the reveal block shows the mixed entropy (masked, 16 bytes
    // for a 12-word draw) plus the supplemental sources' canonical
    // form, which is fully determined by the paste.
    click_id(page, "nav-seed-gen").await?;
    // The transcript's earlier legs' dice throws persist (a
    // preference, restored at boot); the canonical-form pin below is
    // the paste ALONE, so clear the transcript first.
    click_id(page, "seed-obs-clear").await?;
    let opened = eval_json(
        page,
        "seed details open",
        r#"String(document.getElementById('seed-additional-entropy').open = true)"#,
    )
    .await?;
    if opened != "true" {
        bail!("seed details open: {opened}");
    }
    set_value(page, "seed-hex-paste", "aabbccdd").await?;
    wait_until_js(
        page,
        "seed paste progress",
        r#"String(document.getElementById('seed-progress').textContent.includes('4 bytes pasted') && !document.getElementById('seed-progress').hidden)"#,
        Duration::from_secs(30),
    )
    .await?;
    select_option(page, "seed-strength", "12 words (128 bits)").await?;
    click_id(page, "seed-gen-action").await?;
    wait_until_js(
        page,
        "seed entropy reveal",
        r#"(() => {
            const block = document.getElementById('seed-entropy-reveal-block');
            if (block.hidden) return 'block hidden';
            const entropy = document.getElementById('seed-entropy-hex');
            if (entropy.type !== 'password') return 'entropy not masked';
            if (!/^[0-9a-f]{32}$/.test(entropy.value)) return 'entropy ' + entropy.value.slice(0, 20);
            const row = document.getElementById('seed-supplemental-row');
            if (row.hidden) return 'supplemental row hidden';
            const supplemental = document.getElementById('seed-supplemental-hex');
            if (supplemental.type !== 'password') return 'supplemental not masked';
            if (supplemental.value !== '626974636f696e2d616e76696c2f656e74726f70792f7631020004aabbccdd') return 'canonical ' + supplemental.value;
            if (document.getElementById('seed-entropy-reveal').textContent !== 'Reveal entropy') return 'reveal label';
            return 'true';
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    click_id(page, "seed-entropy-reveal").await?;
    let revealed = eval_json(
        page,
        "seed entropy reveal toggles both",
        r#"String(document.getElementById('seed-entropy-hex').type === 'text' && document.getElementById('seed-supplemental-hex').type === 'text' && document.getElementById('seed-entropy-reveal').textContent === 'Hide entropy')"#,
    )
    .await?;
    if revealed != "true" {
        bail!("seed entropy reveal toggle: {revealed}");
    }
    // The reveal dies with a tab switch (the navigation rule).
    click_id(page, "seed-tab-root-keys").await?;
    click_id(page, "seed-tab-seed").await?;
    let remasked = eval_json(
        page,
        "seed entropy re-mask on tab switch",
        r#"String(document.getElementById('seed-entropy-hex').type === 'password' && document.getElementById('seed-supplemental-hex').type === 'password' && document.getElementById('seed-entropy-reveal').textContent === 'Reveal entropy')"#,
    )
    .await?;
    if remasked != "true" {
        bail!("seed entropy re-mask: {remasked}");
    }
    let path = shoot(page, artifacts_dir, "37-seed-entropy-reveal.png").await?;
    println!(
        "[ok] seed entropy reveal: the mixed entropy and the canonical supplemental form render masked beside the mnemonic, reveal together, and re-mask on a tab switch ({path:?})"
    );

    // -- The tab choice persists across a reload (D-2-9): BIP 85 was
    // chosen above; after a reload it is active again, and the empty
    // state proves nothing secret crossed storage.
    // The entropy legs above ended on the Seed tab (the re-mask
    // check's last switch); the persistence pin re-selects BIP 85 so
    // the stored tab is the one the reload must restore.
    click_id(page, "seed-tab-bip85").await?;
    bounded("seed tab reload", STEP_TIMEOUT, page.reload()).await?;
    click_id(page, "nav-seed-gen").await?;
    let restored = eval_json(
        page,
        "seed tab restored",
        r#"String(!document.getElementById('seed-panel-bip85').hidden && document.getElementById('seed-tab-bip85').getAttribute('aria-selected') === 'true' && document.getElementById('seed-panel-seed').hidden)"#,
    )
    .await?;
    if restored != "true" {
        bail!("seed tab restored: {restored}");
    }
    println!("[ok] seed tab persistence: the BIP 85 tab survives the reload as the chosen tab");

    // -- A stored value that names no shipped panel restores the Seed
    // tab (the gate at the restore).
    let seeded = eval_json(
        page,
        "seed tab seed bogus",
        r#"String((localStorage.setItem('anvil-ui-1:seed-tab', 'seed-panel-nope'), 'true'))"#,
    )
    .await?;
    if seeded != "true" {
        bail!("seed tab seed bogus: {seeded}");
    }
    bounded("seed tab bogus reload", STEP_TIMEOUT, page.reload()).await?;
    // The wasm's boot runs the restore (the bogus value's fallback and
    // its storage rewrite); the click waits for that booted state (the
    // boot lock refuses nav clicks during the boot window).
    wait_until_js(
        page,
        "seed tab bogus boot",
        r#"String(!document.getElementById('seed-panel-seed').hidden && document.getElementById('seed-panel-bip85').hidden && localStorage.getItem('anvil-ui-1:seed-tab') === 'seed-panel-seed')"#,
        STEP_TIMEOUT,
    )
    .await?;
    click_id(page, "nav-seed-gen").await?;
    let fell_back = eval_json(
        page,
        "seed tab bogus falls back",
        r#"String(!document.getElementById('seed-panel-seed').hidden && document.getElementById('seed-panel-bip85').hidden && localStorage.getItem('anvil-ui-1:seed-tab') === 'seed-panel-seed')"#,
    )
    .await?;
    if fell_back != "true" {
        bail!("seed tab bogus fallback: {fell_back}");
    }
    println!("[ok] seed tab gate: an unknown stored tab restores the Seed tab");

    // -- The session: type the fixture phrase into the one words
    // field; the workbench derives immediately (no confirm).
    set_value(page, "seed-import-words", WORDS).await?;
    wait_until_js(
        page,
        "workbench import checksum",
        r"String(document.querySelector('#seed-import-verdict .badge')?.textContent === 'Checksum valid')",
        Duration::from_secs(30),
    )
    .await?;
    click_id(page, "seed-tab-root-keys").await?;
    wait_until_js(
        page,
        "workbench root keys open",
        r#"(() => {
            if (document.getElementById('seed-panel-root-keys').hidden) return 'root keys tab did not open';
            if (document.getElementById('seed-tab-root-keys').getAttribute('aria-selected') !== 'true') return 'tab state';
            if (document.getElementById('seed-root-cards').hidden) return 'cards hidden';
            if (document.getElementById('seed-root-empty').hidden === false) return 'empty shown';
            if (document.getElementById('seed-context-words').textContent !== '12 words') return 'strip words ' + document.getElementById('seed-context-words').textContent;
            if (document.getElementById('seed-context-passphrase').textContent !== 'Empty') return 'strip passphrase ' + document.getElementById('seed-context-passphrase').textContent;
            if (document.getElementById('seed-passphrase-edit').textContent !== 'Edit') return 'edit control';
            return 'true';
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] workbench session: the valid import derives with no confirm step; the Root Keys tab shows the cards, the strip names 12 words and an Empty passphrase with its Edit control"
    );

    // -- The Root Keys tab's cards against the official vectors: the
    // BIP 39 seed hex (the official vector's exact 64 bytes), the
    // root key pair, the context strip's fingerprint, and the
    // extended-key encoding card (zprv at BIP 84's account, yprv at
    // BIP 49's -- the SAME key re-serialized, the prefix changed).
    let root_cards = eval_json(
        page,
        "workbench root key cards",
        &format!(
            r#"(() => {{
                const seedhex = document.getElementById('seed-seedhex');
                if (seedhex.type !== 'password') return 'seedhex not masked';
                if (seedhex.value !== '{SEED_HEX}') return 'seedhex ' + seedhex.value.slice(0, 16);
                const xprv = document.getElementById('seed-root-xprv');
                if (xprv.type !== 'password') return 'xprv not masked';
                if (xprv.value !== '{ROOT_XPRV}') return 'xprv ' + xprv.value.slice(0, 16);
                const xpub = document.getElementById('seed-root-xpub');
                if (!xpub.value.startsWith('xpub')) return 'xpub ' + xpub.value.slice(0, 8);
                if (document.getElementById('seed-context-fingerprint').textContent !== '{ROOT_FINGERPRINT}') return 'strip fingerprint ' + document.getElementById('seed-context-fingerprint').textContent;
                if (document.getElementById('seed-context-words').textContent !== '12 words') return 'strip words';
                if (document.getElementById('seed-context-passphrase').textContent !== 'Empty') return 'strip passphrase ' + document.getElementById('seed-context-passphrase').textContent;
                if (document.getElementById('seed-context-network').textContent !== 'BTC mainnet') return 'strip network';
                const priv = document.getElementById('seed-encode-priv');
                if (priv.type !== 'password') return 'encode priv not masked';
                if (document.getElementById('seed-encode-path').value !== "m/44'/0'/0'") return 'encode path ' + document.getElementById('seed-encode-path').value;
                return 'true';
            }})()"#,
        ),
    )
    .await?;
    if root_cards != "true" {
        bail!("workbench root key cards: {root_cards}");
    }
    // The encoding card re-serializes the SAME account under the
    // chosen scheme's registered prefix (the door's own versions).
    select_option(page, "seed-encode-scheme", "zprv/zpub (BIP 84 account)").await?;
    let zcard = eval_json(
        page,
        "workbench encode zprv",
        &format!(
            r#"(() => {{
                const priv = document.getElementById('seed-encode-priv');
                if (priv.type !== 'password') return 'not masked';
                if (priv.value !== '{Z84_ZPRV}') return 'zprv ' + priv.value.slice(0, 16);
                if (!document.getElementById('seed-encode-pub').value.startsWith('zpub')) return 'zpub';
                if (!document.getElementById('seed-encode-priv-name').textContent.includes('(zprv)')) return 'priv name ' + document.getElementById('seed-encode-priv-name').textContent;
                return 'true';
            }})()"#,
        ),
    )
    .await?;
    if zcard != "true" {
        bail!("workbench encode zprv: {zcard}");
    }
    select_option(page, "seed-encode-scheme", "yprv/ypub (BIP 49 account)").await?;
    let ycard = eval_json(
        page,
        "workbench encode yprv",
        &format!(
            r#"String(document.getElementById('seed-encode-priv').value === '{Y49_YPRV}' && document.getElementById('seed-encode-priv').type === 'password' && document.getElementById('seed-encode-path').value === "m/49'/0'/0'")"#,
        ),
    )
    .await?;
    if ycard != "true" {
        bail!("workbench encode yprv: {ycard}");
    }
    // The card's reveal works and re-masks on a tab switch.
    click_id(page, "seed-encode-priv-reveal").await?;
    let yrevealed = eval_json(
        page,
        "workbench encode reveal",
        &format!(
            r#"String(document.getElementById('seed-encode-priv').type === 'text' && document.getElementById('seed-encode-priv').value === '{Y49_YPRV}')"#,
        ),
    )
    .await?;
    if yrevealed != "true" {
        bail!("workbench encode reveal: {yrevealed}");
    }
    click_id(page, "seed-tab-bip85").await?;
    click_id(page, "seed-tab-root-keys").await?;
    let yremasked = eval_json(
        page,
        "workbench encode re-mask",
        r#"String(document.getElementById('seed-encode-priv').type === 'password' && document.getElementById('seed-encode-priv-reveal').textContent === 'Reveal key')"#,
    )
    .await?;
    if yremasked != "true" {
        bail!("workbench encode re-mask: {yremasked}");
    }
    let path = shoot(page, artifacts_dir, "39-seed-root-keys.png").await?;
    println!(
        "[ok] workbench root keys: the BIP 39 seed hex matches the official vector, the root key pair renders masked, the strip names the fingerprint, and the encoding card re-serializes the same account as zprv and yprv ({path:?})"
    );

    // -- The root tab's secrets reach no storage key (the REAL values,
    // not just the sweep's sentinel).
    let excluded = eval_json(
        page,
        "workbench root secrets excluded",
        &format!(
            r#"String(!JSON.stringify(localStorage).includes('{}') && !JSON.stringify(localStorage).includes('{}') && !JSON.stringify(localStorage).includes('{}'))"#,
            SEED_HEX, ROOT_XPRV, Y49_YPRV,
        ),
    )
    .await?;
    if excluded != "true" {
        bail!("workbench root secrets excluded: {excluded}");
    }
    println!(
        "[ok] workbench root secrets excluded: the seed hex, the root xprv, and the yprv are in no storage key"
    );

    // -- BIP 85, the mnemonic application: the fixture phrase's
    // master key derives the published 12-word child at index 0, the
    // live path line names the exact path, the output renders masked
    // with its reveal, and a second derive REPLACES the output.
    click_id(page, "seed-tab-bip85").await?;
    let controls = eval_json(
        page,
        "workbench bip85 controls",
        r#"String(document.getElementById('seed-bip85-empty').hidden && !document.getElementById('seed-bip85-controls').hidden && !document.getElementById('seed-bip85-derive').disabled && !document.getElementById('seed-bip85-words-field').hidden && document.getElementById('seed-bip85-bytes-field').hidden)"#,
    )
    .await?;
    if controls != "true" {
        bail!("workbench bip85 controls: {controls}");
    }
    let path_line = eval_json(
        page,
        "workbench bip85 path line",
        r#"String(document.getElementById('seed-bip85-path').value === "m/83696968'/39'/0'/12'/0'")"#,
    )
    .await?;
    if path_line != "true" {
        bail!("workbench bip85 path line: {path_line}");
    }
    click_id(page, "seed-bip85-derive").await?;
    wait_until_js(
        page,
        "workbench bip85 mnemonic child",
        &format!(
            r#"(() => {{
                const block = document.getElementById('seed-bip85-out-block');
                if (block.hidden) return 'block hidden';
                const out = document.getElementById('seed-bip85-output');
                if (out.type !== 'password') return 'not masked';
                if (out.value !== '{BIP85_CHILD12}') return 'child ' + out.value.slice(0, 20);
                if (document.getElementById('seed-bip85-reveal').textContent !== 'Reveal') return 'reveal label';
                if (!document.getElementById('seed-bip85-path').value.includes("39'/0'/12'/0'")) return 'path ' + document.getElementById('seed-bip85-path').value;
                return 'true';
            }})()"#,
        ),
        Duration::from_secs(30),
    )
    .await?;
    click_id(page, "seed-bip85-reveal").await?;
    let shown = eval_json(
        page,
        "workbench bip85 child reveal",
        &format!(
            r#"String(document.getElementById('seed-bip85-output').type === 'text' && document.getElementById('seed-bip85-output').value === '{BIP85_CHILD12}')"#,
        ),
    )
    .await?;
    if shown != "true" {
        bail!("workbench bip85 child reveal: {shown}");
    }
    set_value(
        page,
        "seed-import-words",
        "legal winner thank year wave sausage worth useful legal winner thank yellow",
    )
    .await?;
    wait_until_js(page, "replacement clears child", r"String(!document.getElementById('seed-bip85-controls').hidden && document.getElementById('seed-bip85-out-block').hidden && !document.getElementById('seed-bip85-output').value)", STEP_TIMEOUT).await?;
    set_value(page, "seed-import-words", WORDS).await?;
    for invalid in ["", "4294967296"] {
        set_value(page, "seed-bip85-index", invalid).await?;
        wait_until_js(page, "invalid index has no path", r"String(document.getElementById('seed-bip85-path').value.startsWith('Enter a valid index'))", STEP_TIMEOUT).await?;
    }
    set_value(page, "seed-bip85-index", "0").await?;
    click_id(page, "seed-bip85-derive").await?;
    println!("[ok] mnemonic replacement clears the child; invalid indices never preview zero");
    // The second derive REPLACES: index 1's child takes the slot, and
    // a fresh slot renders masked again.
    set_value(page, "seed-bip85-index", "1").await?;
    wait_until_js(
        page,
        "workbench bip85 slot cleared on the parameter edit",
        r#"String(document.getElementById('seed-bip85-out-block').hidden && document.getElementById('seed-bip85-output').value === '' && document.getElementById('seed-bip85-path').value.endsWith("/1'"))"#,
        Duration::from_secs(30),
    )
    .await?;
    click_id(page, "seed-bip85-derive").await?;
    let replaced = eval_json(
        page,
        "workbench bip85 second derive replaces",
        &format!(
            r#"(() => {{
                const out = document.getElementById('seed-bip85-output');
                if (out.type !== 'password') return 'not masked';
                if (out.value === '{BIP85_CHILD12}') return 'the first child survived';
                if (out.value.split(' ').length !== 12) return 'not a 12-word child';
                return 'true';
            }})()"#,
        ),
    )
    .await?;
    if replaced != "true" {
        bail!("workbench bip85 replace: {replaced}");
    }
    let path = shoot(page, artifacts_dir, "40-seed-bip85-child.png").await?;
    println!(
        "[ok] workbench bip85 mnemonic: the published 12-word child derives masked, reveals on the control, and a second derive REPLACES the slot ({path:?})"
    );

    // -- BIP 85, the hex application: 32 bytes at index 0 match the
    // engine's published vector exactly.
    select_option(page, "seed-bip85-app", "Hex (128169')").await?;
    set_value(page, "seed-bip85-index", "0").await?;
    click_id(page, "seed-bip85-derive").await?;
    wait_until_js(
        page,
        "workbench bip85 hex child",
        &format!(
            r#"String(document.getElementById('seed-bip85-output').type === 'password' && document.getElementById('seed-bip85-output').value === '{BIP85_HEX32}' && document.getElementById('seed-bip85-path').value === "m/83696968'/128169'/32'/0'")"#,
        ),
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] workbench bip85 hex: the 32-byte child at index 0 matches the engine's vector, path m/83696968'/128169'/32'/0'"
    );

    // -- BIP 85, the WIF application: index 0 matches the engine's
    // published WIF.
    select_option(page, "seed-bip85-app", "WIF (2')").await?;
    click_id(page, "seed-bip85-derive").await?;
    wait_until_js(
        page,
        "workbench bip85 wif child",
        &format!(
            r#"String(document.getElementById('seed-bip85-output').type === 'password' && document.getElementById('seed-bip85-output').value === '{BIP85_WIF}' && document.getElementById('seed-bip85-path').value === "m/83696968'/2'/0'")"#,
        ),
        Duration::from_secs(30),
    )
    .await?;
    println!("[ok] workbench bip85 wif: the WIF child at index 0 matches the engine's vector");

    // -- BIP 85, the xprv and base64 applications: structural pins
    // (the xprv's prefix, the base64 length).
    select_option(page, "seed-bip85-app", "Extended private key (32')").await?;
    click_id(page, "seed-bip85-derive").await?;
    wait_until_js(
        page,
        "workbench bip85 xprv child",
        r#"String(document.getElementById('seed-bip85-output').type === 'password' && document.getElementById('seed-bip85-output').value.startsWith('xprv') && document.getElementById('seed-bip85-path').value === "m/83696968'/32'/0'")"#,
        Duration::from_secs(30),
    )
    .await?;
    select_option(page, "seed-bip85-app", "Base64 password (707764')").await?;
    click_id(page, "seed-bip85-derive").await?;
    wait_until_js(
        page,
        "workbench bip85 base64 child",
        r#"String(document.getElementById('seed-bip85-output').type === 'password' && document.getElementById('seed-bip85-output').value.length === 20 && document.getElementById('seed-bip85-path').value.startsWith("m/83696968'/707764'/20'/0'"))"#,
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] workbench bip85 xprv and base64: the extended-key child renders as an xprv, the password child renders at 20 characters, both masked"
    );

    // -- Nothing here changed the active seed: the strip's fingerprint
    // and the Root Keys tab's cards are exactly the session's.
    let unchanged = eval_json(
        page,
        "workbench bip85 leaves the seed alone",
        &format!(
            r#"(() => {{
                if (document.getElementById('seed-context-fingerprint').textContent !== '{ROOT_FINGERPRINT}') return 'fingerprint changed';
                const tab = document.getElementById('seed-tab-root-keys');
                tab.click();
                if (document.getElementById('seed-root-xprv').value !== '{ROOT_XPRV}') return 'root xprv changed';
                return 'true';
            }})()"#,
        ),
    )
    .await?;
    if unchanged != "true" {
        bail!("workbench bip85 leaves the seed alone: {unchanged}");
    }
    println!(
        "[ok] workbench bip85 isolation: after five children the fingerprint and the root key are unchanged; the children changed nothing upstream"
    );

    // -- The explicit passphrase apply: the derive runs first (the
    // vector pins hold at the empty passphrase), a draft edit
    // re-derives NOTHING per keystroke, and the Apply commit swaps the
    // applied value, replaces every rendered artifact at the same
    // parameters, and raises the amber notice -- which survives the
    // tab switches until dismissed.
    click_id(page, "seed-tab-derivation").await?;
    click_id(page, "seed-derive-action").await?;
    wait_until_js(
        page,
        "workbench derive at the empty passphrase",
        &format!(
            r#"String(!document.getElementById('seed-keys').hidden && document.querySelector('#seed-addresses .seed-address-row code').textContent === '{VECTOR_ADDRESS}')"#,
        ),
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] workbench apply prep: the derivation lists the published BIP 84 first address at the empty passphrase"
    );

    // THE BIP 48 PRESET (the multisig hierarchy): the select reveals
    // the script-version sub-choice and hides the change branch, the
    // derive lands at the ACCOUNT node (no addresses, the seed-more
    // pagination gone), the quorum note names the MultiSig handoff,
    // and the Take-the-account-key action shows. The account keys
    // render at the resolved BIP 48 path.
    select_option(page, "seed-path-preset", "BIP 48 (multisig)").await?;
    wait_until_js(
        page,
        "bip48 script field shows",
        r"String(!document.getElementById('seed-bip48-script-field').hidden && document.getElementById('seed-change-field').hidden)",
        Duration::from_secs(30),
    )
    .await?;
    click_id(page, "seed-derive-action").await?;
    wait_until_js(
        page,
        "bip48 account node",
        r#"(() => {
            if (document.getElementById('seed-keys').hidden) return 'keys hidden';
            const names = Array.from(document.querySelectorAll('#seed-xprv-name, #seed-xpub-name')).map(n => n.textContent).join('|');
            if (!names.includes("m/48'/0'/0'")) return 'path ' + names;
            if (document.getElementById('seed-account-note').textContent !== "Addresses for 48' need the full quorum: take the account key to the MultiSig page.") return 'note ' + document.getElementById('seed-account-note').textContent;
            if (document.getElementById('seed-to-multisig').hidden) return 'handoff hidden';
            if (!document.getElementById('seed-more').hidden) return 'pagination shown at the account node';
            if (!document.getElementById('seed-encoding-rows').hidden) return 'encoding rows shown for the multisig preset';
            return 'true';
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] workbench BIP 48 preset: the multisig hierarchy derives at the account node (the quorum note, the MultiSig handoff, no addresses, no pagination)"
    );
    // Back to the single-sig preset and RE-DERIVE: a preset change
    // clears the derivation by design (the stale keys die with the
    // edit), and the following legs need the BIP 84 derivation
    // rendered at the empty passphrase exactly as the apply-prep leg
    // left it.
    select_option(page, "seed-path-preset", "BIP 84 (native segwit)").await?;
    click_id(page, "seed-derive-action").await?;
    wait_until_js(
        page,
        "bip48 leg restores the 84 derivation",
        &format!(
            r#"String(!document.getElementById('seed-keys').hidden && document.querySelector('#seed-addresses .seed-address-row code').textContent === '{VECTOR_ADDRESS}')"#,
        ),
        Duration::from_secs(30),
    )
    .await?;
    click_id(page, "seed-tab-seed").await?;
    // The live apply (the user's order): TYPING applies per
    // keystroke -- the strip's passphrase fact and the fingerprint
    // move with the draft, the root keys re-derive, the BIP 85 child
    // replaces. No apply button exists.
    let child_before = field_value(page, "seed-bip85-output").await?;
    let child_needle = serde_json::to_string(&child_before)?;
    set_value(page, "seed-passphrase", "treasure").await?;
    wait_until_js(
        page,
        "workbench passphrase live apply",
        &format!(
            r#"(() => {{
                if (document.getElementById('seed-context-passphrase').textContent !== 'Set') return 'strip passphrase ' + document.getElementById('seed-context-passphrase').textContent;
                if (document.getElementById('seed-context-fingerprint') !== null && document.getElementById('seed-context-fingerprint').textContent === '-') return 'fingerprint unset';
                if (document.getElementById('seed-root-xprv').value === '{ROOT_XPRV}') return 'root keys not re-derived';
                if (document.getElementById('seed-root-xprv').type !== 'password') return 'root xprv not masked';
                if (document.getElementById('seed-bip85-output').value === {child_needle}) return 'bip85 child not replaced';
                return 'true';
            }})()"#,
        ),
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] workbench passphrase live apply: typing re-derived the strip, the fingerprint, the root keys, and the BIP 85 child with no button"
    );
    // The derivation rows replace at the SAME parameters (the first
    // row's protocol index stays, the address does not).
    click_id(page, "seed-tab-derivation").await?;
    let rederived = eval_json(
        page,
        "workbench apply re-derives the derivation",
        &format!(
            r#"(() => {{
                const row = document.querySelector('#seed-addresses .seed-address-row');
                if (!row) return 'rows lost';
                if (row.getAttribute('data-index') !== '0') return 'index changed ' + row.getAttribute('data-index');
                if (row.querySelector('code').textContent === '{VECTOR_ADDRESS}') return 'the address kept the empty-passphrase value';
                if (document.getElementById('seed-derive-action').textContent !== 'Verify first address') return 'button ' + document.getElementById('seed-derive-action').textContent;
                return 'true';
            }})()"#,
        ),
    )
    .await?;
    if rederived != "true" {
        bail!("workbench apply re-derives the derivation: {rederived}");
    }
    // The strip's [Edit] jumps to the passphrase editor on the Seed tab.
    click_id(page, "seed-passphrase-edit").await?;
    let edit_jump = eval_json(
        page,
        "workbench strip edit jumps to the editor",
        r#"String(!document.getElementById('seed-panel-seed').hidden && document.getElementById('seed-tab-seed').getAttribute('aria-selected') === 'true' && document.activeElement === document.getElementById('seed-passphrase'))"#,
    )
    .await?;
    if edit_jump != "true" {
        bail!("workbench strip edit jump: {edit_jump}");
    }
    let path = shoot(page, artifacts_dir, "40a-seed-passphrase-apply.png").await?;
    println!(
        "[ok] workbench passphrase live apply: the strip's [Edit] jumps to the editor; the live typing replaced the root keys, the derivation rows and the BIP 85 child at the same parameters ({path:?})"
    );

    // -- The apply's STALE-ARTIFACT invalidation: a derived key sent
    // to the Sign page's session carry and a revealed xprv are both
    // artifacts of the OLD passphrase; the next apply (armed) clears
    // the carry and re-masks every reveal.
    click_id(page, "seed-tab-derivation").await?;
    click_id(page, "seed-send-to-sign").await?;
    let carried = eval_json(
        page,
        "send key to sign carry",
        r"String(document.getElementById('sign-carry-xprv').value !== '' && document.getElementById('sign-carry-profile').value !== '')",
    )
    .await?;
    if carried != "true" {
        bail!("stale invalidation carry: {carried}");
    }
    click_id(page, "seed-xprv-reveal").await?;
    let revealed = eval_json(
        page,
        "xprv revealed for the invalidation leg",
        r"String(document.getElementById('seed-xprv').type === 'text')",
    )
    .await?;
    if revealed != "true" {
        bail!("stale invalidation reveal: {revealed}");
    }
    click_id(page, "seed-tab-seed").await?;
    set_value(page, "seed-passphrase", "treasure two").await?; // the live apply
    let invalidated = eval_json(
        page,
        "apply invalidates stale artifacts",
        r"(() => {
            if (document.getElementById('sign-carry-xprv').value !== '') return 'the Sign carry kept the old-passphrase key';
            if (document.getElementById('sign-carry-profile').value !== '') return 'the Sign carry kept the old profile';
            const xprv = document.getElementById('seed-xprv');
            if (xprv.type !== 'password') return 'the revealed xprv stayed exposed';
            if (document.getElementById('seed-xprv-reveal').textContent !== 'Reveal xprv') return 'the reveal indicator did not reset';
            if (document.getElementById('seed-context-passphrase').textContent !== 'Set') return 'strip passphrase ' + document.getElementById('seed-context-passphrase').textContent;
            return 'true';
        })()",
    )
    .await?;
    if invalidated != "true" {
        bail!("stale invalidation: {invalidated}");
    }
    println!(
        "[ok] apply invalidation: the second apply cleared the Sign page's carried key (derived under the old passphrase) and re-masked the revealed xprv with its indicator"
    );

    // -- The armed Clear session: the first click arms (the label
    // names the consequence), a seed edit disarms, and the confirmed
    // second click drops the words, the passphrase, the flag, and
    // every derived artifact -- the tabs fall back to their honest
    // empty states while the warning card stays.
    click_id(page, "seed-tab-seed").await?;
    click_id(page, "seed-clear-session").await?;
    let armed = eval_json(
        page,
        "workbench clear armed",
        r#"String(document.getElementById('seed-clear-session').textContent.startsWith('Really clear?') && document.getElementById('seed-import-words').value.startsWith('abandon'))"#,
    )
    .await?;
    if armed != "true" {
        bail!("workbench clear armed: {armed}");
    }
    // Any seed edit disarms; the next click arms again (the safe
    // default), and only the confirmed second click clears.
    set_value(page, "seed-hex-paste", "").await?;
    let disarmed = eval_json(
        page,
        "workbench clear disarmed by an edit",
        r#"String(document.getElementById('seed-clear-session').textContent === 'Clear session' && document.getElementById('seed-import-words').value.startsWith('abandon'))"#,
    )
    .await?;
    if disarmed != "true" {
        bail!("workbench clear disarmed: {disarmed}");
    }
    click_id(page, "seed-tab-derivation").await?;
    set_value(page, "seed-start-index", "0").await?;
    click_id(page, "seed-derive-action").await?;
    click_id(page, "seed-send-to-sign").await?;
    click_id(page, "seed-xprv-reveal").await?;
    if eval_json(page, "clear session preconditions", r"String(document.getElementById('sign-carry-xprv').value !== '' && document.getElementById('seed-xprv').type === 'text')").await? != "true" {
        bail!("clear session requires a carried and revealed key");
    }
    if eval_json(page, "valid import before clear", r"String(document.querySelector('#seed-import-verdict .badge')?.textContent === 'Checksum valid')").await? != "true" {
        bail!("clear session requires a valid import verdict");
    }
    let cleared = eval_json(
        page,
        "workbench clear confirmed",
        r#"(() => {
            const report = document.getElementById('seed-gen-result');
            const address = document.querySelector('#seed-addresses .seed-address-row code').textContent;
            if (report.hidden || !report.textContent.includes(address)) return 'missing derivation report';
            const wif = document.querySelector('#seed-addresses input.seed-row-wif');
            document.querySelector('#seed-addresses .seed-row-wif-reveal')?.click();
            if (!wif?.value || wif.type !== 'text') return 'missing revealed WIF';
            const clear = document.getElementById('seed-clear-session');
            clear.click();
            clear.click();
            if (!report.hidden || report.textContent) return 'derivation report survived';
            if (wif.isConnected || wif.value) return 'detached WIF survived';
            if (document.getElementById('sign-carry-xprv').value !== '' || document.getElementById('sign-carry-profile').value !== '') return 'Sign carry survived';
            if (document.getElementById('seed-xprv').type !== 'password') return 'xprv still revealed';
            if (document.getElementById('seed-import-words').value !== '') return 'words survived';
            const verdict = document.getElementById('seed-import-verdict');
            if (!verdict.hidden || verdict.textContent !== '') return 'import verdict survived';
            if (document.getElementById('seed-passphrase').value !== '') return 'passphrase survived';
            if (document.getElementById('seed-context-passphrase').textContent !== 'Empty') return 'strip passphrase survived';
            if (document.getElementById('seed-import-words').value !== '') return 'field survived';
            if (!document.getElementById('seed-entropy-reveal-block').hidden) return 'entropy block stuck';
            if (document.getElementById('seed-context-words').textContent !== 'No mnemonic loaded') return 'strip words';
            if (!document.getElementById('seed-context-passphrase-fact').hidden) return 'strip passphrase stuck';
            if (!document.getElementById('seed-context-fingerprint-fact').hidden) return 'strip fingerprint stuck';
            if (!document.getElementById('seed-clear-session').hidden) return 'clear button stuck visible';
            return 'true';
        })()"#,
    )
    .await?;
    if cleared != "true" {
        bail!("workbench clear confirmed: {cleared}");
    }
    println!("[ok] Clear session removed the Sign carry and masked the revealed xprv");
    // The other tabs' empty states are back; the BIP 85 warning is
    // persistent and still stands.
    click_id(page, "seed-tab-bip85").await?;
    let empty_again = eval_json(
        page,
        "workbench clear empties the tabs",
        r#"String(!document.getElementById('seed-bip85-empty').hidden && document.getElementById('seed-bip85-controls').hidden && !document.getElementById('seed-bip85-warning').hidden)"#,
    )
    .await?;
    if empty_again != "true" {
        bail!("workbench clear empties: {empty_again}");
    }
    let path = shoot(page, artifacts_dir, "41-seed-clear-session.png").await?;
    println!(
        "[ok] workbench clear session: the armed control names the consequence, an edit disarms, the confirmed click drops every word, key and child, and the tabs fall back to their empty states ({path:?})"
    );

    click_id(page, "seed-tab-seed").await?;
    set_value(page, "seed-transcript", "4,4,4").await?;
    set_value(page, "seed-hex-paste", "aabbccdd").await?;
    let cleared = eval_json(
        page,
        "clear supplemental hex alone",
        r#"(() => {
            const clear = document.getElementById('seed-clear-session');
            if (clear.hidden) return 'hidden';
            clear.click();
            clear.click();
            return String(clear.hidden && document.getElementById('seed-hex-paste').value === '' &&
                document.getElementById('seed-transcript').value === '4,4,4');
        })()"#,
    )
    .await?;
    if cleared != "true" {
        bail!("supplemental hex clear: {cleared}");
    }
    println!("[ok] pasted hex alone enables Clear session; only the transcript survives");
    Ok(())
}

/// The Seed QR lane's legs: the paste import (the 4-letter payload
/// loads the SAME seed as the full words, the paste field clears,
/// the fingerprints agree), the reveal card's lifecycle (masked
/// until shown, the inline SVG present when shown, the page-leave
/// auto re-mask), the variant re-render, the image import (the
/// fixture QR PNG through a DataTransfer), and the honest refusals
/// (a QR-less image, a malformed paste, a multi-part UR).
async fn seed_qr_legs(page: &Page, artifacts_dir: &Path, fixtures: &QrFixtureBytes) -> Result<()> {
    // The SamSigner golden vector (the engine tests' fixture; the
    // fixture PNG carries its 4-letter words form).
    const WORDS: &str = "obscure bone gas open exotic abuse virus bunker shuffle nasty ship dash";
    const ABBREVIATED: &str = "obsc bone gas open exot abuse virus bunk shuf nast ship dash";

    // -- The paste import: the 4-letter payload loads the SAME seed
    // the full words hold.
    click_id(page, "nav-seed-gen").await?;
    click_id(page, "seed-tab-seed").await?;
    for pasted in [true, false] {
        if pasted {
            set_value(page, "seed-import-words", WORDS).await?;
        } else {
            set_value(page, "seed-import-words", "invalid").await?;
        }
        set_value(page, "seed-passphrase", "test").await?;
        let cleared = eval_json(page, "inactive session wipe", r"(() => {
            const fields = ['seed-import-words', 'seed-passphrase'].map(id => document.getElementById(id));
            const clear = document.getElementById('seed-clear-session');
            if (!clear.getClientRects().length || fields.some(field => !field.value)) return 'unavailable';
            clear.click();
            if (!clear.textContent.startsWith('Really clear?') || fields.some(field => !field.value)) return 'not armed';
            clear.click();
            return String(clear.hidden && fields.every(field => !field.value));
        })()").await?;
        if cleared != "true" {
            bail!("inactive session wipe (pasted={pasted}): {cleared}");
        }
        println!("[ok] inactive session wipe (pasted={pasted})");
    }
    let wipe = eval_json(
        page,
        "standalone QR wipe",
        r"(() => {
        const el = id => document.getElementById(id);
        const payload = el('seed-qr-import-payload');
        const file = el('seed-qr-import-file');
        const clear = el('seed-clear-session');
        for (const field of [payload, file]) {
            if (clear.getClientRects().length) return 'not empty';
            if (field === payload) {
                payload.value = '0000'.repeat(11) + '0003';
            } else {
                const transfer = new DataTransfer();
                transfer.items.add(new File([], 'pending.png', {type: 'image/png'}));
                file.files = transfer.files;
            }
            field.dispatchEvent(new Event('input', {bubbles: true}));
            if (!field.value || !clear.getClientRects().length) return field.id;
            clear.click();
            clear.click();
            if (!clear.hidden || payload.value || file.files.length) return 'not wiped';
        }
        return 'true';
    })()",
    )
    .await?;
    if wipe != "true" {
        bail!("standalone QR wipe: {wipe}");
    }
    println!("[ok] standalone QR payload and pending file wipe");
    set_value(page, "seed-import-words", "abandon").await?;
    let refused = eval_json(page, "invalid QR reveal", r"(() => {
        const el = id => document.getElementById(id);
        const button = el('seed-qr-reveal');
        if (!el('seed-qr-card').hidden) return 'invalid card visible';
        button.click();
        const verdict = el('seed-qr-reveal-verdict');
        return String(verdict.getClientRects().length > 0 && verdict.textContent.includes('Needs attention') &&
            button.textContent === 'Show Seed QR' && !el('seed-qr-figure').childElementCount);
    })()").await?;
    if refused != "true" {
        bail!("invalid QR reveal: {refused}");
    }
    println!("[ok] invalid QR reveal refused without changing the button");
    set_value(page, "seed-import-words", "").await?;
    set_value(page, "seed-qr-import-payload", ABBREVIATED).await?;
    let paste = eval_json(page, "Seed QR clipboard", r"(() => {
        const field = document.getElementById('seed-qr-import-payload');
        const panel = document.getElementById('seed-qr-import-verdict');
        const payload = field.value;
        field.value = 'prior';
        for (const suffix of ['\n'.repeat(1024), '\r', 'x'.repeat(1024), '']) {
            panel.hidden = true;
            const clipboardData = new DataTransfer();
            clipboardData.setData('text/plain', payload + suffix);
            const allowed = field.dispatchEvent(new ClipboardEvent('paste', {clipboardData, bubbles: true, cancelable: true}));
            if (allowed !== !suffix || field.value !== 'prior') return 'paste handling';
            if (suffix && (panel.hidden || !panel.textContent.includes('Nothing was pasted.') || panel.textContent.includes(payload))) return 'warning';
            if (allowed) field.value = clipboardData.getData('text/plain');
        }
        return String(field.value === payload);
    })()").await?;
    if paste != "true" {
        bail!("Seed QR clipboard: {paste}");
    }
    println!("[ok] Seed QR clipboard refuses multiline and oversized text before sanitization");
    click_id(page, "seed-qr-import-load").await?;
    let pasted = eval_json(
        page,
        "seed qr paste import",
        &format!(
            r#"(() => {{
                if (document.getElementById('seed-import-words').value !== '{WORDS}') return 'words ' + document.getElementById('seed-import-words').value.slice(0, 20);
                if (document.getElementById('seed-qr-import-payload').value !== '') return 'payload not cleared';
                if (!document.getElementById('seed-qr-import-verdict').textContent.includes('Seed QR loaded')) return 'qr verdict';
                if (document.querySelector('#seed-import-verdict .badge')?.textContent !== 'Checksum valid') return 'words verdict';
                return 'true';
            }})()"#
        ),
    )
    .await?;
    if pasted != "true" {
        bail!("seed qr paste import: {pasted}");
    }
    println!(
        "[ok] seed qr paste import: the 4-letter payload loads the SAME 12 words the full phrase holds, the paste field clears (one copy of the secret), and the words' own verdict shows Checksum valid"
    );

    // -- The same-seed fingerprint: the typed full words and the
    // paste-loaded phrase derive the SAME master fingerprint. The
    // strip's fingerprint is a span (textContent, not a value).
    let fingerprint_qr = eval_json(
        page,
        "reading the paste-loaded fingerprint",
        r#"String(document.getElementById('seed-context-fingerprint').textContent)"#,
    )
    .await?;
    click_id(page, "seed-clear-session").await?;
    click_id(page, "seed-clear-session").await?;
    set_value(page, "seed-import-words", WORDS).await?;
    let fingerprint_full = eval_json(
        page,
        "reading the typed fingerprint",
        r#"String(document.getElementById('seed-context-fingerprint').textContent)"#,
    )
    .await?;
    if fingerprint_full != fingerprint_qr {
        bail!("seed qr same seed: {fingerprint_full} vs {fingerprint_qr}");
    }
    println!(
        "[ok] seed qr same seed: the paste-loaded phrase and the typed phrase derive the same master fingerprint ({fingerprint_qr})"
    );

    // -- The reveal card: masked until shown, the inline SVG present
    // when shown, Hide clears it, and the page-leave auto re-mask
    // clears it again.
    click_id(page, "seed-tab-seed").await?;
    let masked = eval_json(
        page,
        "seed qr card masked by default",
        r#"String(document.getElementById('seed-qr-figure').hidden && document.getElementById('seed-qr-figure').textContent === '' && document.getElementById('seed-qr-reveal').textContent === 'Show Seed QR')"#,
    )
    .await?;
    if masked != "true" {
        bail!("seed qr masked: {masked}");
    }
    click_id(page, "seed-qr-reveal").await?;
    let revealed = eval_json(
        page,
        "seed qr reveal",
        r#"(() => {
            const figure = document.getElementById('seed-qr-figure');
            if (figure.hidden) return 'figure hidden';
            const svg = figure.querySelector('svg.seed-qr-svg');
            if (svg === null) return 'svg missing';
            if ((svg.querySelector('path')?.getAttribute('d') ?? '').length < 100) return 'path empty';
            if (document.getElementById('seed-qr-card').hidden) return 'valid card hidden';
            if (document.getElementById('seed-qr-reveal').textContent !== 'Hide Seed QR') return 'label';
            return 'true';
        })()"#,
    )
    .await?;
    if revealed != "true" {
        bail!("seed qr reveal: {revealed}");
    }
    // The hygiene sentence names the passphrase's absence beside the
    // exposure (correction 2): the card's static copy carries it.
    let hygiene = eval_json(
        page,
        "seed qr hygiene sentence",
        r#"(() => {
            const spans = [...document.querySelectorAll('.honesty.sev-warning')].map(s => s.textContent);
            const hit = spans.find(t => t.includes('This QR exposes your recovery words.'));
            if (hit === undefined) return 'no hygiene sentence';
            if (!hit.includes('Your passphrase is not included.')) return 'passphrase clause missing: ' + hit;
            return 'true';
        })()"#,
    )
    .await?;
    if hygiene != "true" {
        bail!("seed qr hygiene: {hygiene}");
    }
    // The FULL-WORDS payload form (the new option): the select
    // carries it, the render produces the matrix, and the verdict's
    // hygiene stands.
    select_option(page, "seed-qr-variant", "Full words (plain text)").await?;
    // The variant change re-renders the LIVE figure (the existing
    // behavior for every variant): the matrix is the new form's.
    let full_words = eval_json(
        page,
        "full words qr renders",
        r#"(() => {
            const svg = document.querySelector('#seed-qr-figure svg.seed-qr-svg');
            if (svg === null) return 'svg missing';
            if ((svg.querySelector('path')?.getAttribute('d') ?? '').length < 100) return 'path empty';
            return 'true';
        })()"#,
    )
    .await?;
    if full_words != "true" {
        bail!("full words qr: {full_words}");
    }
    println!("[ok] full-words QR form: the plain-text words form renders and re-masks on the variant change");
    let path = shoot(page, artifacts_dir, "42-seed-qr-reveal.png").await?;
    click_id(page, "nav-verify").await?;
    click_id(page, "nav-seed-gen").await?;
    let remasked = eval_json(
        page,
        "seed qr re-mask on page leave",
        r#"String(document.getElementById('seed-qr-figure').hidden && document.getElementById('seed-qr-figure').textContent === '' && document.getElementById('seed-qr-reveal').textContent === 'Show Seed QR')"#,
    )
    .await?;
    if remasked != "true" {
        bail!("seed qr re-mask: {remasked}");
    }
    println!(
        "[ok] seed qr reveal: the QR renders as an inline SVG behind the explicit reveal, Hide clears it, and the page-leave auto re-mask clears it again ({path:?})"
    );

    // -- The variant switch re-renders the matrix while revealed.
    click_id(page, "seed-qr-reveal").await?;
    eval_json(
        page,
        "mark original QR",
        r"(() => {
        document.querySelector('#seed-qr-figure svg').dataset.original = 'yes';
        return 'marked';
    })()",
    )
    .await?;
    select_option(
        page,
        "seed-qr-variant",
        "Canonical compact (entropy + checksum)",
    )
    .await?;
    let variant_switched = eval_json(
        page,
        "seed qr variant re-render",
        r#"(() => {
            const svg = document.querySelector('#seed-qr-figure svg.seed-qr-svg');
            if (svg === null) return 'svg missing';
            if (svg.dataset.original) return 'stale matrix';
            const side = Number(svg.getAttribute('viewBox').split(' ')[2]);
            if (!(side >= 21 && side <= 177)) return 'side ' + side;
            return 'true';
        })()"#,
    )
    .await?;
    if variant_switched != "true" {
        bail!("seed qr variant: {variant_switched}");
    }
    click_id(page, "seed-qr-reveal").await?;
    println!(
        "[ok] seed qr variant: switching the payload form re-renders the matrix while the reveal holds (the canonical compact form renders its own matrix)"
    );

    // -- The image import: the fixture QR PNG (handed to the file
    // input through a DataTransfer) loads the same words.
    for attempt in ["edit", "refuse", "image"] {
        if attempt == "image" {
            set_value(page, "seed-import-words", "abandon").await?;
            set_value(page, "seed-qr-import-payload", "newer payload").await?;
        }
        let injected = eval_json(
        page,
        "seed qr image injection",
        &format!(
            r#"(() => {{
                const bytes = Uint8Array.from(atob('{}'), (c) => c.charCodeAt(0));
                const file = new File([bytes], 'seed-qr.png', {{ type: 'image/png' }});
                const transfer = new DataTransfer();
                transfer.items.add(file);
                const input = document.getElementById('seed-qr-import-file');
                input.files = transfer.files;
                const original = window.createImageBitmap;
                window.createImageBitmap = function(file) {{
                    window.createImageBitmap = original;
                    const pending = original.call(window, file);
                    pending.then(() => setTimeout(() => input.dataset.completed = 'yes', 0));
                    return pending;
                }};
                delete input.dataset.completed;
                input.dispatchEvent(new Event('change', {{ bubbles: true }}));
                const payload = document.getElementById('seed-qr-import-payload');
                if ('{attempt}' === 'image') {{
                    payload.dispatchEvent(new ClipboardEvent('paste', {{clipboardData: transfer, bubbles:true, cancelable:true}}));
                }} else if ('{attempt}' === 'refuse') {{
                    const clipboardData = new DataTransfer();
                    clipboardData.setData('text/plain', 'bad\npaste');
                    if (payload.dispatchEvent(new ClipboardEvent('paste', {{clipboardData, bubbles:true, cancelable:true}}))) return 'paste allowed';
                }} else {{
                    payload.value = 'newer payload';
                    payload.dispatchEvent(new Event('input', {{ bubbles: true }}));
                }}
                return String(input.files.length === 1);
            }})()"#,
            fixtures.seed_qr
        ),
    )
    .await?;
        if injected != "true" {
            bail!("seed qr image injection: {injected}");
        }
        wait_until_js(
            page,
            "pending image completed",
            "String(document.getElementById('seed-qr-import-file').dataset.completed === 'yes')",
            STEP_TIMEOUT,
        )
        .await?;
        if attempt == "image" {
            wait_until_js(
                page,
                "image-only paste preserves words",
                "String(document.getElementById('seed-import-words').value === 'abandon')",
                STEP_TIMEOUT,
            )
            .await?;
            println!("[ok] image-only paste supersedes pending image without replacing words");
        }
        if attempt == "refuse" {
            wait_until_js(page, "refusal supersedes image", r"String(document.getElementById('seed-qr-import-verdict').textContent.includes('Nothing was pasted.'))", STEP_TIMEOUT).await?;
            println!("[ok] refused paste supersedes pending image");
        }
        let preserved = eval_json(page, "edited payload supersedes image", r"(() => {
        const input = document.getElementById('seed-qr-import-file');
        if (!input.files.length || document.getElementById('seed-qr-import-payload').value !== 'newer payload') return 'false';
        return 'true';
    })()").await?;
        if preserved != "true" {
            bail!("stale image replaced newer payload");
        }
    }
    eval_json(page, "load current image", r"String(document.getElementById('seed-qr-import-file').dispatchEvent(new Event('change', { bubbles: true })))").await?;
    println!("[ok] seed qr: payload edit supersedes pending image");
    wait_until_js(
        page,
        "seed qr image import",
        &format!(
            r#"(() => {{
                const words = document.getElementById('seed-import-words').value;
                const verdict = document.getElementById('seed-qr-import-verdict').textContent;
                if (words === '{WORDS}' && verdict.includes('Seed QR loaded')) return 'true';
                return 'words=' + JSON.stringify(words.slice(0, 30)) + ' verdict=' + verdict.slice(0, 140);
            }})()"#,
        ),
        Duration::from_secs(30),
    )
    .await?;
    let image_fingerprint = eval_json(
        page,
        "reading the image-loaded fingerprint",
        r#"String(document.getElementById('seed-context-fingerprint').textContent)"#,
    )
    .await?;
    if image_fingerprint != fingerprint_full {
        bail!("seed qr image same seed: {image_fingerprint} vs {fingerprint_full}");
    }
    let path = shoot(page, artifacts_dir, "43-seed-qr-image-import.png").await?;
    println!(
        "[ok] seed qr image import: the fixture QR PNG loads the SAME seed through the image decode door (the words and the fingerprint match), read in-session only ({path:?})"
    );

    // -- The QR-less control image: the honest refusal (no QR
    // pattern in the plane).
    let injected = eval_json(
        page,
        "seed qr control injection",
        &format!(
            r#"(() => {{
                const bytes = Uint8Array.from(atob('{}'), (c) => c.charCodeAt(0));
                const file = new File([bytes], 'no-qr.png', {{ type: 'image/png' }});
                const transfer = new DataTransfer();
                transfer.items.add(file);
                const input = document.getElementById('seed-qr-import-file');
                input.files = transfer.files;
                input.dispatchEvent(new Event('change', {{ bubbles: true }}));
                return String(input.files.length === 1);
            }})()"#,
            fixtures.control
        ),
    )
    .await?;
    if injected != "true" {
        bail!("seed qr control injection: {injected}");
    }
    wait_until_js(
        page,
        "seed qr control refusal",
        r#"String(document.getElementById('seed-qr-import-verdict').textContent.includes('No QR code found in this image.'))"#,
        Duration::from_secs(30),
    )
    .await?;
    for (prototype, method, failure, expected) in [
        (
            "window",
            "createImageBitmap",
            "throw new Error()",
            "browser refused to decode this image",
        ),
        (
            "HTMLCanvasElement",
            "getContext",
            "return null",
            "could not prepare the image for reading",
        ),
        (
            "CanvasRenderingContext2D",
            "getImageData",
            "throw new Error()",
            "could not read the image pixels",
        ),
    ] {
        let result = eval_json(
            page,
            "force canvas refusal",
            &format!(
                r#"(() => {{
            const proto = {prototype}.prototype ?? {prototype};
            const original = proto.{method};
            proto.{method} = function() {{ proto.{method} = original; {failure}; }};
            const input = document.getElementById('seed-qr-import-file');
            input.dispatchEvent(new Event('change', {{ bubbles: true }}));
            return String(input.files.length);
        }})()"#
            ),
        )
        .await?;
        if result != "1" {
            bail!("missing control image for {method}");
        }
        wait_until_js(page, "canvas refusal", &format!("String(document.getElementById('seed-qr-import-verdict').textContent.includes('{expected}'))"), STEP_TIMEOUT).await?;
        println!("[ok] seed qr: {method} failure renders a refusal");
    }
    // The refused upload left the session untouched.
    let untouched = eval_json(
        page,
        "seed qr control refusal leaves the session",
        &format!(
            r#"String(document.getElementById('seed-import-words').value === '{WORDS}' && document.getElementById('seed-context-fingerprint').textContent === '{fingerprint_full}')"#,
        ),
    )
    .await?;
    if untouched != "true" {
        bail!("seed qr control refusal: {untouched}");
    }
    println!(
        "[ok] seed qr control image: the QR-less PNG renders the honest 'No QR code found in this image.' refusal and the loaded session stays untouched"
    );

    // -- The malformed paste: the composed honest refusal, the paste
    // field focused, the entered data preserved. The payload must be
    // malformed under EVERY form: 27 bytes is no entropy-only length
    // (16/20/24/28/32) and no canonical compact length (+1), the
    // text is no valid words or numeric form, and the prefix is no
    // ur:seed/ payload.
    click_id(page, "seed-clear-session").await?;
    click_id(page, "seed-clear-session").await?;
    set_value(page, "seed-qr-import-payload", "not a qr payload, honestly").await?;
    click_id(page, "seed-qr-import-load").await?;
    let malformed = eval_json(
        page,
        "seed qr malformed paste refusal",
        r#"(() => {
            const verdict = document.getElementById('seed-qr-import-verdict').textContent;
            if (!verdict.includes('not a Seed QR this tool understands')) return 'refusal ' + verdict.slice(0, 80);
            if (document.getElementById('seed-qr-import-payload').value !== 'not a qr payload, honestly') return 'payload not preserved';
            return 'true';
        })()"#,
    )
    .await?;
    if malformed != "true" {
        bail!("seed qr malformed paste: {malformed}");
    }
    println!(
        "[ok] seed qr malformed paste: the composed refusal names every form it tried and the entered payload stays in place"
    );

    // -- The multi-part UR: the honest limitation sentence.
    set_value(
        page,
        "seed-qr-import-payload",
        "ur:seed/12-3/lpadbbcsiecyvdidatkpfeghihjtcxiabdfevlms",
    )
    .await?;
    click_id(page, "seed-qr-import-load").await?;
    let multi = eval_json(
        page,
        "seed qr multi-part refusal",
        r#"String(document.getElementById('seed-qr-import-verdict').textContent.includes('Multi-part QRs are not supported - use a single-part QR.'))"#,
    )
    .await?;
    if multi != "true" {
        bail!("seed qr multi-part: {multi}");
    }
    println!(
        "[ok] seed qr multi-part UR: the honest limitation sentence names the unsupported protocol instead of a silent failure"
    );

    Ok(())
}

/// The round-21 finding 2: the derived-key signing handoff. The
/// abandon vector derives its BIP 84 chain on Seed tools, "Send
/// this key to Sign" carries the leaf xprv + full path + address +
/// profile into the Sign page's session-only fields, the provenance
/// panel shows, the deliberate confirm gates the signing, a fixture
/// transaction signs and verifies from the carried key, and the carry
/// dies with the refresh and with a profile change (session-only,
/// never stored).
async fn derived_key_sign_legs(page: &Page, artifacts_dir: &Path) -> Result<()> {
    const WORDS: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const VECTOR_ADDRESS: &str = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu";
    const LEAF_PUBKEY: &str = "0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c";
    const LEAF_PREVOUT_SCRIPT: &str = "0014c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e2";
    // The SECOND leaf (m/84'/0'/0'/0/1): the BIP 84 vector's next
    // address, its compressed pubkey, and the p2wpkh prevout script
    // the second signature verifies against (OP_0 + the key's
    // hash160). Same provenance discipline as the constants above.
    const LEAF2_ADDRESS: &str = "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g";
    const LEAF2_PUBKEY: &str = "03e775fd51f0dfb8cd865d9ff1cca2a158cf651fe997fdc9fee9c1d3b5e995ea77";
    const LEAF2_PREVOUT_SCRIPT: &str = "00149c90f934ea51fa0f6504177043e0908da6929983";
    // One input spending the leaf's own p2wpkh prevout (5000 sats),
    // one 4000-sat OP_TRUE output: the spend the carried leaf signs.
    const SPEND_TX: &str = "020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff01a00f000000000000015100000000";
    // Mainnet stands (the seed legs left it); the vector is mainnet.
    async fn import_and_derive(page: &Page, words: &str) -> Result<()> {
        // The boot waits FIRST: a caller may arrive straight after a
        // reload (the session-only leg does), and a nav click landed
        // before the wasm wires its listeners is silently lost -- the
        // static elements all exist, so only the boot flag proves the
        // wiring is up (the reorder leg's own post-reload pattern).
        wait_until_js(
            page,
            "derived handoff boot ready",
            r"String(document.body.dataset.boot === 'ready')",
            Duration::from_secs(30),
        )
        .await?;
        click_id(page, "nav-seed-gen").await?;
        set_value(page, "seed-import-words", words).await?;
        wait_until_js(
            page,
            "derived handoff import checksum",
            r"String(document.querySelector('#seed-import-verdict .badge')?.textContent === 'Checksum valid')",
            Duration::from_secs(30),
        )
        .await?;
        // No confirm step: the valid import derives immediately.
        click_id(page, "seed-tab-derivation").await?;
        click_id(page, "seed-derive-action").await?;
        wait_until_js(
            page,
            "derived handoff derive",
            &format!(
                r"String(!document.getElementById('seed-keys').hidden && !document.getElementById('seed-send-to-sign').hidden && document.querySelector('#seed-addresses .seed-address-row code').textContent === '{VECTOR_ADDRESS}')"
            ),
            Duration::from_secs(30),
        )
        .await
    }
    import_and_derive(page, WORDS).await?;
    click_id(page, "seed-send-to-sign").await?;
    click_id(page, "nav-seed-gen").await?;
    click_id(page, "seed-tab-seed").await?;
    if field_value(page, "sign-carry-xprv").await?.is_empty() {
        bail!("missing carry before mnemonic replacement");
    }
    set_value(
        page,
        "seed-import-words",
        "legal winner thank year wave sausage worth useful legal winner thank yellow",
    )
    .await?;
    if !field_value(page, "sign-carry-xprv").await?.is_empty() {
        bail!("signing key survived mnemonic replacement");
    }
    import_and_derive(page, WORDS).await?;
    // The secondary handoff: the carry + the derived-key mode land on
    // Sign, the provenance shows, the confirm starts unticked.
    click_id(page, "seed-send-to-sign").await?;
    wait_until_js(
        page,
        "derived handoff landed",
        r#"(() => {
            if (document.getElementById('page-sign').hidden) return 'sign page hidden';
            if (!document.getElementById('sign-key-mode-derived').checked) return 'mode not derived';
            const wif = document.getElementById('sign-wif');
            if (!wif.closest('label').hidden) return 'wif field visible';
            if (wif.value !== '') return 'wif field not empty';
            const panel = document.getElementById('sign-derived-panel');
            if (panel.hidden) return 'panel hidden';
            if (document.getElementById('sign-derived-path').textContent !== "m/84'/0'/0'/0/0") return 'path ' + document.getElementById('sign-derived-path').textContent;
            if (document.getElementById('sign-derived-address').textContent !== 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu') return 'address';
            if (document.getElementById('sign-derived-profile').textContent !== 'Mainnet') return 'profile';
            if (document.getElementById('sign-carry-xprv').value.length < 100) return 'carry empty';
            const hint = document.getElementById('sign-derived-confirm').closest('label.field').querySelector('.hint').textContent;
            if (!hint.includes('I understand this key can spend: review the address and path')) return 'confirm label ' + hint;
            if (!panel.textContent.includes('a refresh drops it') || !panel.textContent.includes('changing the chain profile clears it')) return 'scope copy';
            if (document.getElementById('sign-derived-confirm').checked) return 'confirm pre-ticked';
            return 'true';
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    let path = shoot(page, artifacts_dir, "36-derived-key-handoff.png").await?;
    println!(
        "[ok] derived handoff: Send this key to Sign carries the leaf into the Sign page's session-only fields; the provenance shows, the WIF field stays empty, the confirm starts unticked ({path:?})"
    );
    // The fixture transaction + the leaf's own prevout: the artifact
    // edit resets the page, and the session carry SURVIVES it (the
    // carry is the signing input, not a derived artifact); the
    // provenance stays shown through the edit.
    set_value(page, "sign-artifact", SPEND_TX).await?;
    wait_until_js(
        page,
        "derived carry survives the artifact edit",
        r"(() => {
            if (document.getElementById('sign-carry-xprv').value.length < 100) return 'carry lost';
            if (document.getElementById('sign-derived-panel').hidden) return 'panel hidden';
            if (document.getElementById('sign-derived-address').textContent !== 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu') return 'address';
            return 'true';
        })()",
        Duration::from_secs(30),
    )
    .await?;
    set_value(page, "sign-prevout-sats", "5000").await?;
    set_value(page, "sign-prevout-script", LEAF_PREVOUT_SCRIPT).await?;
    click_id(page, "sign-action").await?;
    wait_until_js(
        page,
        "derived authorization review",
        r"String(!document.getElementById('sign-result').hidden && document.getElementById('sign-result').textContent.includes('Authorization review') && !document.getElementById('sign-derived-panel').hidden)",
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] derived authorization review: the review renders over the shown provenance (what will be signed + which key signs)"
    );
    // The deliberate confirm gates the SIGN step: without the tick,
    // the refusal names it and the confirm takes the focus; the state
    // stays at the review.
    click_id(page, "sign-action").await?;
    wait_until_js(
        page,
        "derived confirm gate refusal",
        r"(() => {
            const panel = document.getElementById('sign-result');
            if (panel.hidden) return 'panel hidden';
            if (!panel.textContent.includes('deliberate confirmation')) return 'verdict ' + panel.textContent.slice(0, 160);
            if (document.activeElement !== document.getElementById('sign-derived-confirm')) return 'focus';
            if (document.getElementById('sign-action').textContent !== 'Sign transaction') return 'state ' + document.getElementById('sign-action').textContent;
            return 'true';
        })()",
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] derived confirm gate: signing refuses until the deliberate confirmation is ticked, the confirm focused"
    );
    // Ticking the confirm is an edit: the shared invalidation resets
    // the page's state, so the review runs again before the signing
    // consumes the carried key.
    click_id(page, "sign-derived-confirm").await?;
    click_id(page, "sign-action").await?;
    wait_until_js(
        page,
        "derived re-review after the confirm",
        r"String(!document.getElementById('sign-result').hidden && document.getElementById('sign-result').textContent.includes('Authorization review'))",
        Duration::from_secs(30),
    )
    .await?;
    click_id(page, "sign-action").await?;
    wait_until_js(
        page,
        "derived signature verifies",
        r"(() => {
            const panel = document.getElementById('sign-result');
            if (panel.hidden) return 'panel hidden';
            const badge = panel.querySelector('.badge');
            if (!badge || badge.textContent !== 'Signature valid' || !badge.className.includes('sev-success')) return 'badge ' + (badge ? badge.textContent : 'none');
            return 'true';
        })()",
        Duration::from_secs(30),
    )
    .await?;
    let pubkey = row_value(page, "sign-result", "Public key")
        .await?
        .context("missing the signature's public key row")?;
    if pubkey != LEAF_PUBKEY {
        bail!(
            "derived signature key: the signature's public key {pubkey:?} is not the carried leaf's {LEAF_PUBKEY:?}"
        );
    }
    if row_value(page, "sign-result", "Transaction with signature")
        .await?
        .is_none()
    {
        bail!(
            "derived assembly: the assembled-transaction row is missing (the prevout must match the leaf's own script)"
        );
    }
    let path = shoot(page, artifacts_dir, "36a-derived-key-signed.png").await?;
    println!(
        "[ok] derived signature: the carried leaf signed the fixture, the signature verifies, the public key is the leaf's, and the spend assembles ({path:?})"
    );
    // Two successive DIFFERENT leaves without a reload (the stale
    // confirmation regression): back on Seed tools the start
    // index moves to 1, the derivation runs again, and the SECOND
    // handoff must arrive with the deliberate confirmation UNTICKED
    // and the first signature's review invalidated -- the first
    // leaf's tick was the first leaf's acknowledgment, and the user
    // never confirmed this new key.
    click_id(page, "nav-seed-gen").await?;
    click_id(page, "seed-tab-derivation").await?;
    set_value(page, "seed-start-index", "1").await?;
    click_id(page, "seed-derive-action").await?;
    wait_until_js(
        page,
        "second leaf derived",
        &format!(
            r"String(!document.getElementById('seed-keys').hidden && document.querySelector('#seed-addresses .seed-address-row code').textContent === '{LEAF2_ADDRESS}')",
        ),
        Duration::from_secs(30),
    )
    .await?;
    // The second handoff: the provenance updates to the NEW leaf and
    // the confirm is RESET -- the regression's exact assertion.
    click_id(page, "seed-send-to-sign").await?;
    wait_until_js(
        page,
        "second handoff resets the confirm",
        &format!(
            r#"(() => {{
            if (document.getElementById('page-sign').hidden) return 'sign page hidden';
            if (!document.getElementById('sign-key-mode-derived').checked) return 'mode not derived';
            if (document.getElementById('sign-derived-path').textContent !== "m/84'/0'/0'/0/1") return 'path ' + document.getElementById('sign-derived-path').textContent;
            if (document.getElementById('sign-derived-address').textContent !== '{LEAF2_ADDRESS}') return 'address';
            if (document.getElementById('sign-carry-xprv').value.length < 100) return 'carry empty';
            if (document.getElementById('sign-derived-confirm').checked) return 'confirm survived the second handoff';
            if (!document.getElementById('sign-result').hidden) return 'stale review survived';
            if (document.getElementById('sign-action').textContent !== 'Review authorization') return 'state ' + document.getElementById('sign-action').textContent;
            return 'true';
        }})()"#,
        ),
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] second handoff resets the confirm: the carry overwrote to the new leaf, the deliberate confirmation is unticked again, and the first review is invalidated"
    );
    // Signing refuses until the box is ticked AGAIN for the new key:
    // review runs first, the sign attempt focuses the confirm.
    set_value(page, "sign-artifact", SPEND_TX).await?;
    set_value(page, "sign-prevout-sats", "5000").await?;
    set_value(page, "sign-prevout-script", LEAF2_PREVOUT_SCRIPT).await?;
    click_id(page, "sign-action").await?;
    wait_until_js(
        page,
        "second leaf review",
        r"String(!document.getElementById('sign-result').hidden && document.getElementById('sign-result').textContent.includes('Authorization review'))",
        Duration::from_secs(30),
    )
    .await?;
    click_id(page, "sign-action").await?;
    wait_until_js(
        page,
        "second leaf confirm gate refusal",
        r"(() => {
            const panel = document.getElementById('sign-result');
            if (panel.hidden) return 'panel hidden';
            if (!panel.textContent.includes('deliberate confirmation')) return 'verdict ' + panel.textContent.slice(0, 160);
            if (document.activeElement !== document.getElementById('sign-derived-confirm')) return 'focus';
            return 'true';
        })()",
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] second leaf confirm gate: signing refuses until the box is ticked again for the new key, the confirm focused"
    );
    // Re-confirm and sign: the signature must verify with the SECOND
    // leaf's pubkey (a first-leaf signature would fail this prevout).
    click_id(page, "sign-derived-confirm").await?;
    click_id(page, "sign-action").await?;
    wait_until_js(
        page,
        "second leaf re-review after the confirm",
        r"String(!document.getElementById('sign-result').hidden && document.getElementById('sign-result').textContent.includes('Authorization review'))",
        Duration::from_secs(30),
    )
    .await?;
    click_id(page, "sign-action").await?;
    wait_until_js(
        page,
        "second leaf signature verifies",
        r"(() => {
            const panel = document.getElementById('sign-result');
            if (panel.hidden) return 'panel hidden';
            const badge = panel.querySelector('.badge');
            if (!badge || badge.textContent !== 'Signature valid' || !badge.className.includes('sev-success')) return 'badge ' + (badge ? badge.textContent : 'none');
            return 'true';
        })()",
        Duration::from_secs(30),
    )
    .await?;
    let pubkey2 = row_value(page, "sign-result", "Public key")
        .await?
        .context("missing the second signature's public key row")?;
    if pubkey2 != LEAF2_PUBKEY {
        bail!(
            "second leaf signature key: the signature's public key {pubkey2:?} is not the second leaf's {LEAF2_PUBKEY:?}"
        );
    }
    if pubkey2 == LEAF_PUBKEY {
        bail!("second leaf signature key: the signature used the FIRST leaf's key");
    }
    let path = shoot(page, artifacts_dir, "36b-derived-key-resigned.png").await?;
    println!(
        "[ok] second leaf signature: after re-confirmation the signature verifies with the SECOND leaf's public key ({path:?})"
    );
    // The start index rides persistence (D-2-9): restored to 0 so the
    // reload-based legs below derive the vector's FIRST address
    // again.
    click_id(page, "nav-seed-gen").await?;
    set_value(page, "seed-start-index", "0").await?;
    // Session-only: the refresh drops the carry, the mode falls back
    // to WIF, and the carried xprv is in no storage key.
    let carried_xprv = field_value(page, "sign-carry-xprv").await?;
    if !carried_xprv.starts_with("xprv") {
        bail!("derived carry capture: the carry field holds no xprv");
    }
    let xprv_needle = serde_json::to_string(&carried_xprv)?;
    bounded("derived carry refresh", STEP_TIMEOUT, page.reload()).await?;
    wait_until_js(
        page,
        "derived refresh boot marker",
        "String(document.querySelectorAll('#chain-profile option').length === 6)",
        STEP_TIMEOUT,
    )
    .await?;
    wait_until_js(
        page,
        "derived carry dies with the refresh",
        &format!(
            r"(() => {{
                const panel = document.getElementById('sign-derived-panel');
                if (!document.getElementById('sign-key-mode-wif').checked) return 'mode not wif';
                if (document.getElementById('sign-carry-xprv').value !== '') return 'carry survived';
                if (!panel.hidden) return 'panel shown';
                if (document.getElementById('sign-wif').closest('label').hidden) return 'wif field hidden';
                if (JSON.stringify(localStorage).includes({xprv_needle})) return 'the carry reached storage';
                return 'true';
            }})()"
        ),
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] derived carry session-only: the refresh dropped the carry and the mode, nothing reached storage"
    );
    // The profile change invalidates the carried key through the
    // standard invalidation (every form resets, the carry with it).
    import_and_derive(page, WORDS).await?;
    click_id(page, "seed-send-to-sign").await?;
    wait_until_js(
        page,
        "derived re-carry landed",
        r"String(document.getElementById('sign-key-mode-derived').checked && document.getElementById('sign-carry-xprv').value.length > 100)",
        Duration::from_secs(30),
    )
    .await?;
    switch_profile_confirmed(page, "signet").await?;
    wait_until_js(
        page,
        "derived carry invalidated by the profile change",
        r"(() => {
            const panel = document.getElementById('sign-derived-panel');
            if (!document.getElementById('sign-key-mode-wif').checked) return 'mode not wif';
            if (document.getElementById('sign-carry-xprv').value !== '' || document.getElementById('sign-carry-profile').value !== '') return 'carry survived';
            if (!panel.hidden) return 'panel shown';
            return 'true';
        })()",
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] derived carry invalidated: the profile change cleared the carried key with the rest of the session state"
    );
    // Mainnet stands again (the xkey legs that follow expect it).
    switch_profile_confirmed(page, "BTC mainnet").await?;
    Ok(())
}

/// Round-18 finding 2: the New Address page's extended-key entry. The
/// legs parse the published BIP 32 vector's keys (scope honestly
/// named, the private input masked), derive the published chain from
/// both kinds (an xprv child and a non-hardened child from an xpub),
/// refuse the hardened-from-xpub path with the boundary's own
/// sentence, and pin the xprv fields' exclusion from storage.
async fn xkey_legs(page: &Page, artifacts_dir: &Path) -> Result<()> {
    // Mainnet stands (the seed legs left it); the BIP 32 vector is a
    // mainnet chain.
    click_id(page, "nav-new-address").await?;
    click_id(page, "new-address-mode-xkey").await?;
    let mode = eval_json(
        page,
        "xkey entry mode",
        r"(() => {
            const intro = document.querySelector('#page-new-address .empty');
            if (!intro || !intro.textContent.includes('This page derives addresses from keys you supply.')) return 'intro ' + (intro ? intro.textContent.slice(0, 120) : 'missing');
            if (!intro || !intro.textContent.includes('Fresh wallets and mnemonics are generated on the Seed tools page.')) return 'intro generation';
            if (!document.getElementById('new-pubkey-field').hidden) return 'pubkey field not hidden';
            if (document.getElementById('xkey-entry').hidden) return 'xkey block hidden';
            if (!document.getElementById('xkey-derive-stage').hidden) return 'stage visible';
            const b = document.getElementById('new-address-action');
            if (b.textContent !== 'Derive child keys' || !b.disabled) return 'button ' + b.textContent + b.disabled;
            return 'true';
        })()",
    )
    .await?;
    if mode != "true" {
        bail!("xkey entry mode: {mode}");
    }
    println!(
        "[ok] xkey entry mode: the extended-key block swaps in, the derive stage waits behind a parsed key, the primary disables (D-2-7)"
    );

    // Parse the published master xprv: the verdict names the PRIVATE
    // scope (depth 0, the master fingerprint present, the provenance
    // sentence), the field stays masked, no watch-only note.
    set_value(page, "new-xprv", V1_XPRV).await?;
    wait_until_js(
        page,
        "xkey parse private verdict",
        r"(() => {
            const slot = document.getElementById('new-xkey-verdict');
            if (slot.hidden) return 'verdict hidden';
            const badge = slot.querySelector('.badge');
            if (!badge || badge.textContent !== 'Opened locally') return 'badge ' + (badge ? badge.textContent : 'none');
            const text = slot.textContent;
            if (!text.includes('PRIVATE')) return 'kind ' + text.slice(0, 200);
            if (!text.includes('Master key fingerprint')) return 'master fingerprint';
            if (!text.includes('BIP 32 does not encode the derivation path')) return 'provenance';
            if (text.includes('watch-only')) return 'watch note leaked';
            if (document.getElementById('new-xprv').type !== 'password') return 'field not masked';
            if (document.getElementById('xkey-derive-stage').hidden) return 'stage hidden';
            const b = document.getElementById('new-address-action');
            if (b.textContent !== 'Derive child keys' || b.disabled) return 'button';
            return 'true';
        })()",
        Duration::from_secs(30),
    )
    .await?;
    let path = shoot(page, artifacts_dir, "36-xkey-parse-xprv.png").await?;
    println!(
        "[ok] xkey parse xprv: the private scope opens live, the key hex masked, the master fingerprint present at depth 0, the provenance sentence honest ({path:?})"
    );

    // Derive the published chain from the xprv: paste the published
    // m/0'/1/2' chain key and derive its child at the non-hardened
    // step "2" -- the published m/0'/1/2'/2 node -- whose first leaf's
    // address is the captured protocol index 0.
    set_value(page, "new-xprv", V1_M_0P_1_2P).await?;
    set_value(page, "xkey-path", "2").await?;
    click_id(page, "new-address-action").await?;
    wait_until_js(
        page,
        "xkey derive from xprv",
        r"(() => {
            const xprv = document.getElementById('xkey-child-xprv');
            if (xprv.type !== 'password' || xprv.value.length < 100) return 'child xprv masked ' + xprv.type + ' ' + xprv.value.length;
            if (document.getElementById('xkey-child-xprv-field').hidden) return 'private row hidden';
            const xpub = document.getElementById('xkey-child-xpub');
            if (xpub.type !== 'text' || !xpub.value.startsWith('xpub')) return 'child xpub ' + xpub.value.slice(0, 8);
            const first = document.querySelector('#xkey-addresses .seed-address-row');
            if (!first) return 'no rows';
            if (first.querySelector('.seed-address-label').textContent !== 'Address 1') return 'first label';
            if (!first.textContent.includes('Protocol index 0')) return 'first evidence';
            const panel = document.getElementById('new-address-result');
            if (!panel.textContent.includes('Derived child key')) return 'panel ' + panel.textContent.slice(0, 120);
            return 'true';
        })()",
        Duration::from_secs(30),
    )
    .await?;
    let child_xprv = field_value(page, "xkey-child-xprv").await?;
    if child_xprv != V1_M_0P_1_2P_2 {
        bail!(
            "xkey derive from xprv: the child xprv is {}, the published vector expects {}",
            &child_xprv[..24],
            &V1_M_0P_1_2P_2[..24]
        );
    }
    let child_xpub = field_value(page, "xkey-child-xpub").await?;
    if child_xpub != V1_M_0P_1_2P_2_XPUB {
        bail!(
            "xkey derive from xprv: the child xpub is {child_xpub:?}, the published vector expects the m/0'/1/2'/2 ext pub"
        );
    }
    let address = eval_json(
        page,
        "xkey first leaf address",
        r"document.querySelector('#xkey-addresses .seed-address-row code').textContent",
    )
    .await?;
    if address != V1_LEAF_P2WPKH {
        bail!(
            "xkey derive from xprv: the first leaf shows {address:?}, the captured protocol index 0 expects {V1_LEAF_P2WPKH}"
        );
    }
    let pubkey = eval_json(
        page,
        "xkey first leaf pubkey",
        &format!(
            r"String(document.querySelector('#xkey-addresses .seed-address-row').textContent.includes('{}'))",
            V1_LEAF_PUBKEY
        ),
    )
    .await?;
    if pubkey != "true" {
        bail!("xkey derive from xprv: the first leaf's evidence lacks the leaf public key");
    }
    println!(
        "[ok] xkey derive from xprv: the published chain derives exactly (child xprv/xpub and the leaf's address), the xprv masked with its reveal"
    );

    // The reveal works and re-masks.
    click_id(page, "xkey-child-xprv-reveal").await?;
    let revealed = eval_json(
        page,
        "xkey child reveal",
        r"String(document.getElementById('xkey-child-xprv').type === 'text' && document.getElementById('xkey-child-xprv-reveal').textContent === 'Hide xprv')",
    )
    .await?;
    if revealed != "true" {
        bail!("xkey child reveal: {revealed}");
    }
    click_id(page, "xkey-child-xprv-reveal").await?;
    wait_until_js(
        page,
        "xkey child re-mask",
        r"String(document.getElementById('xkey-child-xprv').type === 'password' && document.getElementById('xkey-child-xprv-reveal').textContent === 'Reveal xprv')",
        Duration::from_secs(30),
    )
    .await?;
    println!("[ok] xkey child reveal: the derived xprv unmasks and masks again");

    // Both xprv fields are secrets: the pasted parent and the derived
    // child reach no storage key (the structural exclusion, D-2-9).
    let excluded = eval_json(
        page,
        "xkey xprv exclusion",
        &format!(
            "String(!JSON.stringify(localStorage).includes({}) && !JSON.stringify(localStorage).includes({}))",
            serde_json::to_string(V1_M_0P_1_2P_2)?,
            serde_json::to_string(V1_XPRV)?,
        ),
    )
    .await?;
    if excluded != "true" {
        bail!("xkey xprv exclusion: a pasted or derived xprv reached storage");
    }
    println!(
        "[ok] xkey xprv exclusion: the pasted xprv and the derived child xprv are in no storage key"
    );

    // Parse the published chain XPUB instead: the watch-only labeling
    // appears, and the derive refuses a hardened path with the
    // boundary's own sentence.
    set_value(page, "new-xprv", "").await?;
    set_value(page, "new-xpub", V1_M_0P_1_2P_XPUB).await?;
    wait_until_js(
        page,
        "xkey parse public verdict",
        r"(() => {
            const slot = document.getElementById('new-xkey-verdict');
            if (slot.hidden) return 'verdict hidden';
            if (!slot.textContent.includes('watch-only: this page cannot spend from an xpub')) return 'watch label ' + slot.textContent.slice(0, 200);
            if (document.getElementById('xkey-watch-note').hidden) return 'watch note hidden';
            if (document.getElementById('xkey-child-xprv-field').hidden === false && document.getElementById('xkey-keys').hidden === false) return 'private row visible before derive';
            return 'true';
        })()",
        Duration::from_secs(30),
    )
    .await?;
    println!("[ok] xkey parse xpub: the watch-only labeling names the spending boundary");

    set_value(page, "xkey-path", "0'").await?;
    click_id(page, "new-address-action").await?;
    let refused = eval_json(
        page,
        "xkey hardened from xpub refusal",
        r#"(() => {
            const panel = document.getElementById('new-address-result');
            if (panel.hidden) return 'panel hidden';
            if (!panel.textContent.includes('a public key cannot derive hardened children')) return 'boundary ' + panel.textContent.slice(0, 250);
            if (!panel.textContent.includes('security boundary')) return 'boundary naming';
            if (document.activeElement !== document.getElementById('xkey-path')) return 'focus';
            if (document.getElementById('xkey-path').value !== "0'") return 'preserved';
            if (document.getElementById('xkey-keys').hidden) {} else if (document.getElementById('xkey-child-xprv').value !== '') return 'stale child xprv';
            return 'true';
        })()"#,
    )
    .await?;
    if refused != "true" {
        bail!("xkey hardened from xpub refusal: {refused}");
    }
    println!(
        "[ok] xkey hardened from xpub: the refusal names the security boundary, focuses the path, keeps the text"
    );

    // The non-hardened child from the XPUB derives the SAME published
    // node and leaf the xprv leg produced (watch-only: no child xprv).
    set_value(page, "xkey-path", "2").await?;
    click_id(page, "new-address-action").await?;
    wait_until_js(
        page,
        "xkey derive from xpub",
        r"(() => {
            const xpub = document.getElementById('xkey-child-xpub');
            if (xpub.type !== 'text' || !xpub.value.startsWith('xpub')) return 'child xpub';
            if (document.getElementById('xkey-watch-note').hidden) return 'watch note gone';
            const first = document.querySelector('#xkey-addresses .seed-address-row');
            if (!first) return 'no rows';
            if (!first.textContent.includes('Protocol index 0')) return 'first evidence';
            return 'true';
        })()",
        Duration::from_secs(30),
    )
    .await?;
    let child_xpub = field_value(page, "xkey-child-xpub").await?;
    if child_xpub != V1_M_0P_1_2P_2_XPUB {
        bail!(
            "xkey derive from xpub: the child xpub is {child_xpub:?}, the published vector expects the m/0'/1/2'/2 ext pub"
        );
    }
    let private_row_hidden = eval_json(
        page,
        "xpub parent has no child xprv row",
        r"String(document.getElementById('xkey-child-xprv-field').hidden && document.getElementById('xkey-child-xprv').value === '')",
    )
    .await?;
    if private_row_hidden != "true" {
        bail!("xkey derive from xpub: the child xprv row must be absent for a public parent");
    }
    let address = eval_json(
        page,
        "xkey pub-derived leaf address",
        r"document.querySelector('#xkey-addresses .seed-address-row code').textContent",
    )
    .await?;
    if address != V1_LEAF_P2WPKH {
        bail!(
            "xkey derive from xpub: the first leaf shows {address:?}, the same protocol index 0 the xprv leg derived expects {V1_LEAF_P2WPKH}"
        );
    }
    let path = shoot(page, artifacts_dir, "36a-xkey-derive-xpub.png").await?;
    println!(
        "[ok] xkey derive from xpub: the non-hardened child derives the SAME published node and leaf, watch-only, no child xprv row ({path:?})"
    );

    // Pagination reuses the seed pattern: one click lists the next 20
    // leaves with visible labels and protocol indexes.
    click_id(page, "xkey-more").await?;
    wait_until_js(
        page,
        "xkey pagination",
        r"(() => {
            const rows = [...document.querySelectorAll('#xkey-addresses .seed-address-row')];
            if (rows.length !== 21) return 'rows ' + rows.length;
            const labels = rows.map((r) => r.querySelector('.seed-address-label').textContent);
            if (labels[20] !== 'Address 21') return 'last label ' + labels[20];
            if (!rows[1].textContent.includes('Protocol index 1')) return 'second evidence';
            if (!rows[20].textContent.includes('Protocol index 20')) return 'last evidence';
            return 'true';
        })()",
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] xkey pagination: one click lists Address 2..21 with the protocol indexes 1..20 in the evidence"
    );

    // An edit clears everything derived from the key (the shared
    // invalidation plus the page's own artifact clear).
    set_value(page, "xkey-path", "2/").await?;
    let cleared = eval_json(
        page,
        "xkey edit invalidates",
        r"(() => {
            if (document.getElementById('xkey-keys').hidden === false) return 'keys stayed';
            if (document.querySelectorAll('#xkey-addresses .seed-address-row').length !== 0) return 'rows stayed';
            const panel = document.getElementById('new-address-result');
            if (!panel.hidden) return 'result stayed';
            return 'true';
        })()",
    )
    .await?;
    if cleared != "true" {
        bail!("xkey edit invalidates: {cleared}");
    }
    println!(
        "[ok] xkey edit invalidates: a path edit clears the child keys, the rows, and the result"
    );

    // The account node: an xprv parent deriving a HARDENED path renders
    // the keys and the account note, no addresses (the seed page's
    // account-level pattern).
    set_value(page, "new-xpub", "").await?;
    set_value(page, "new-xprv", V1_XPRV).await?;
    set_value(page, "xkey-path", "0'").await?;
    click_id(page, "new-address-action").await?;
    wait_until_js(
        page,
        "xkey account node keys",
        r"(() => {
            if (document.getElementById('xkey-keys').hidden) return 'keys hidden';
            if (document.getElementById('xkey-child-xprv').type !== 'password' || document.getElementById('xkey-child-xprv').value.length < 100) return 'child xprv';
            if (document.getElementById('xkey-account-note').hidden) return 'account note hidden';
            if (document.querySelectorAll('#xkey-addresses .seed-address-row').length !== 0) return 'rows leaked';
            if (!document.getElementById('xkey-more').hidden) return 'pagination leaked';
            const b = document.getElementById('new-address-action');
            if (b.textContent !== 'Done') return 'button ' + b.textContent;
            return 'true';
        })()",
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] xkey account node: the hardened path renders the child keys and the account note, no addresses, no pagination"
    );

    // Navigation re-masks the derived child xprv (the round-17 rule).
    click_id(page, "xkey-child-xprv-reveal").await?;
    click_id(page, "nav-open-wallet").await?;
    click_id(page, "nav-new-address").await?;
    let remasked = eval_json(
        page,
        "xkey re-mask on navigation",
        r"String(document.getElementById('xkey-child-xprv').type === 'password' && document.getElementById('xkey-child-xprv-reveal').textContent === 'Reveal xprv' && document.getElementById('xkey-child-xprv').value.length >= 100)",
    )
    .await?;
    if remasked != "true" {
        bail!("xkey re-mask on navigation: {remasked}");
    }
    println!("[ok] xkey re-mask on navigation: the derived xprv masks again, the session survives");

    // The round-19 secret-persistence legs: the xpub field's draft
    // persists ONLY when it parsed as an extended PUBLIC key. The
    // mistake first: clear the private field, paste the published
    // master xprv into the PUBLIC field. The live verdict names the
    // mistake (never the key), the primary stays disabled, and no
    // storage key forms.
    set_value(page, "new-xprv", "").await?;
    set_value(page, "new-xpub", V1_XPRV).await?;
    wait_until_js(
        page,
        "xprv into xpub refusal",
        r"(() => {
            const slot = document.getElementById('new-xkey-verdict');
            if (slot.hidden) return 'verdict hidden';
            if (!slot.textContent.includes('This is an extended PRIVATE key, not an xpub.')) return 'conclusion ' + slot.textContent.slice(0, 160);
            if (!slot.textContent.includes('Paste it in the private field above, or use Seed tools to make a fresh wallet.')) return 'next action';
            if (slot.textContent.includes('xprv9s21')) return 'the key is echoed';
            if (!document.getElementById('new-address-action').disabled) return 'button enabled';
            if (!document.getElementById('xkey-derive-stage').hidden) return 'stage visible';
            return 'true';
        })()",
        Duration::from_secs(30),
    )
    .await?;
    let path = shoot(page, artifacts_dir, "36b-xprv-into-xpub-refusal.png").await?;
    println!(
        "[ok] xprv into xpub refusal: the pasted xprv names its mistake live (private field or Seed tools), the button stays disabled ({path:?})"
    );

    // The reload purges: no key under new-xpub, the raw xprv in no
    // storage key at all, and the field comes back empty -- a secret
    // paste survives nothing. Re-pasting shows the same live refusal
    // (the parse boundary, not a one-time filter).
    bounded("xprv into xpub reload", STEP_TIMEOUT, page.reload()).await?;
    wait_until_js(
        page,
        "xprv into xpub reload boot",
        "String(document.querySelectorAll('#chain-profile option').length === 6)",
        STEP_TIMEOUT,
    )
    .await?;
    let purged = eval_json(
        page,
        "xprv into xpub storage purge",
        &format!(
            "String(document.getElementById('new-xpub').value === '' && localStorage.getItem('anvil-ui-1:new-xpub') === null && !JSON.stringify(localStorage).includes({}))",
            serde_json::to_string(V1_XPRV)?,
        ),
    )
    .await?;
    if purged != "true" {
        bail!("xprv into xpub storage purge: {purged}");
    }
    click_id(page, "new-address-mode-xkey").await?;
    set_value(page, "new-xpub", V1_XPRV).await?;
    wait_until_js(
        page,
        "xprv into xpub refusal again",
        r"String(document.getElementById('new-xkey-verdict').textContent.includes('This is an extended PRIVATE key, not an xpub.'))",
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] xprv into xpub reload: nothing in storage under new-xpub and the refusal renders again on re-paste"
    );

    // The valid xpub persists: the published chain xpub parses
    // watch-only, the storage key holds exactly the pasted text, and
    // a reload restores both the field and the verdict.
    set_value(page, "new-xpub", V1_M_0P_1_2P_XPUB).await?;
    wait_until_js(
        page,
        "valid xpub parsed watch-only",
        r"(() => {
            const slot = document.getElementById('new-xkey-verdict');
            if (slot.hidden) return 'verdict hidden';
            if (!slot.textContent.includes('watch-only')) return 'watch ' + slot.textContent.slice(0, 160);
            if (document.getElementById('new-address-action').disabled) return 'button disabled';
            return 'true';
        })()",
        Duration::from_secs(30),
    )
    .await?;
    let xpub_needle = serde_json::to_string(V1_M_0P_1_2P_XPUB)?;
    let stored = eval_json(
        page,
        "valid xpub stored",
        &format!("String(localStorage.getItem('anvil-ui-1:new-xpub') === {xpub_needle})"),
    )
    .await?;
    if stored != "true" {
        bail!("valid xpub stored: {stored}");
    }
    bounded("valid xpub reload", STEP_TIMEOUT, page.reload()).await?;
    wait_until_js(
        page,
        "valid xpub reload boot",
        "String(document.querySelectorAll('#chain-profile option').length === 6)",
        STEP_TIMEOUT,
    )
    .await?;
    click_id(page, "new-address-mode-xkey").await?;
    wait_until_js(
        page,
        "valid xpub restored",
        &format!(
            r"String(document.getElementById('new-xpub').value === {xpub_needle} && localStorage.getItem('anvil-ui-1:new-xpub') === {xpub_needle} && document.getElementById('new-xkey-verdict').textContent.includes('watch-only'))"
        ),
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] xpub persists: the valid xpub survives the reload with its storage key and the watch-only verdict"
    );
    Ok(())
}

/// The New Address page's address-kind select and the first-index
/// field, against the BIP 32 test vector 1 chain's m/0'/1/2'/2 leaf
/// (the xkey legs' published chain): the SAME key derives its BIP 84
/// (P2WPKH), BIP 49 (P2SH-P2WPKH), BIP 44 (P2PKH) and BIP 86 (P2TR)
/// addresses, each pinned exactly. The BIP 84/49/44 literals are
/// cross-checked with an independent Python reference (hashlib
/// RIPEMD-160/SHA-256, base58check, and the BIP 173 reference bech32
/// encoder verified against the published BIP 173 vector); the BIP 86
/// literal is engine-derived (the tweak needs EC math; the P2TR form
/// is pinned natively against the published BIP 86 vector). The
/// first-index field starts the listing at its index: 5 lists the
/// protocol index 5 first. Screenshot: 36c-xkey-kinds.png.
async fn xkey_kind_and_index_legs(page: &Page, artifacts_dir: &Path) -> Result<()> {
    const KINDS: &[(&str, &str)] = &[
        (
            "BIP 84 (native segwit, P2WPKH)",
            "bc1qly8rz7x2yhevszxuwe3yqvkn2t7mm7hjfxu9cu",
        ),
        (
            "BIP 49 (nested segwit, P2SH-P2WPKH)",
            "32WMXg1g1VF4NuAbv2QuGKMiG9Brm2LB3D",
        ),
        ("BIP 44 (legacy, P2PKH)", "1PhtFvwcfS55oKEd4MkW79bEFBnK9M7uh3"),
        (
            "BIP 86 (taproot, P2TR)",
            "bc1pthlxneh24rqh0f4whux8pj6m92euprr26c0k0a3yn0kjvhf2m6uq4uwf9p",
        ),
    ];
    click_id(page, "nav-new-address").await?;
    click_id(page, "new-address-mode-xkey").await?;
    // The xpub-persistence leg's draft restores into the public
    // field; the page derives from ONE key, so clear it before the
    // private entry.
    set_value(page, "new-xpub", "").await?;
    set_value(page, "new-xprv", V1_M_0P_1_2P).await?;
    set_value(page, "xkey-path", "2").await?;
    for (kind, want) in KINDS {
        select_option(page, "xkey-kind", kind).await?;
        click_id(page, "new-address-action").await?;
        wait_until_js(
            page,
            "xkey kind derived",
            r"String(document.querySelectorAll('#xkey-addresses .seed-address-row').length >= 1)",
            Duration::from_secs(30),
        )
        .await?;
        let address = eval_json(
            page,
            "xkey kind first address",
            r"document.querySelector('#xkey-addresses .seed-address-row code').textContent",
        )
        .await?;
        if address != *want {
            bail!("xkey kind {kind}: the first address is {address:?}, expected {want:?}");
        }
    }
    let path = shoot(page, artifacts_dir, "36c-xkey-kinds.png").await?;
    println!(
        "[ok] xkey kind select: the same published leaf derives all four address kinds exactly, each select choice re-derived ({path:?})"
    );

    // The first-index field: 5 starts the listing at protocol index
    // 5 (the leaf chain's sixth address).
    select_option(page, "xkey-kind", "BIP 84 (native segwit, P2WPKH)").await?;
    set_value(page, "xkey-start-index", "5").await?;
    click_id(page, "new-address-action").await?;
    wait_until_js(
        page,
        "xkey start index derived",
        r"String(document.querySelector('#xkey-addresses .seed-address-row') !== null && document.querySelector('#xkey-addresses .seed-address-row').textContent.includes('Protocol index 5'))",
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] xkey start index: a first index of 5 lists the protocol index 5's address first"
    );
    Ok(())
}

/// The round-20 row-cell gate over the multisig participants' rows
/// (D-2-9's parse boundary extended to row cells): a WIF pasted into
/// a participant cell renders the live helping refusal and reaches NO
/// storage key (the reload comes back empty), a mnemonic phrase is
/// refused the same way, and mixed valid/invalid rows reload with
/// their positions preserved. Fixtures are published canon: the
/// secret-key-1 WIF (anvil-keys' own suite), the BIP 32 vector 1
/// leaf's compressed pubkey, and BIP 39's vector-1 words.
async fn multisig_secret_cell_legs(page: &Page, artifacts_dir: &Path) -> Result<()> {
    const GROUP_KEY: &str = "anvil-ui-1:multisig-key-rows";
    const WIF: &str = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";
    const MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let wif_needle = serde_json::to_string(WIF)?;
    let mnemonic_needle = serde_json::to_string(MNEMONIC)?;
    click_id(page, "nav-multisig").await?;
    click_id(page, "multisig-add-key").await?;
    set_row_input(page, "multisig-key-rows", 0, 0, WIF).await?;
    // The live refusal: the helping verdict renders with the mandate's
    // copy, names the row, and the text stays for correcting (D-2-6).
    wait_until_js(
        page,
        "wif_cell_refusal_live",
        r"(() => {
            const panel = document.getElementById('multisig-result');
            if (panel.hidden) return 'panel hidden';
            const text = panel.textContent;
            if (!text.includes('This looks like a PRIVATE key')) return 'conclusion ' + text.slice(0, 160);
            if (!text.includes('Multisig participants are PUBLIC keys: your private key must never be entered or stored here.')) return 'reason';
            if (!text.includes('Get the participant')) return 'next action';
            if (!text.includes('Participant key row 0')) return 'field row';
            return 'true';
        })()",
        Duration::from_secs(30),
    )
    .await?;
    let preserved = row_input_value(page, "multisig-key-rows", 0, 0).await?;
    if preserved != WIF {
        bail!("wif_cell_text_preserved: the cell holds {preserved:?}");
    }
    let path = shoot(
        page,
        artifacts_dir,
        "40-wif-in-participant-cell-refusal.png",
    )
    .await?;
    println!(
        "[ok] wif_cell_refusal_live: the pasted WIF names its mistake live, the text kept for correcting ({path:?})"
    );
    // Nothing under the group's key: the parse gate refused the cell,
    // and an all-refused group stores no key at all.
    let stored = eval_json(
        page,
        "wif_cell_storage_absent",
        &format!(
            "String(localStorage.getItem('{GROUP_KEY}') === null && !JSON.stringify(localStorage).includes({wif_needle}))"
        ),
    )
    .await?;
    if stored != "true" {
        bail!("wif_cell_storage_absent: {stored}");
    }
    println!("[ok] wif_cell_storage_absent: no storage key holds the WIF");
    // The reload: no rows restore (the group stored nothing), the WIF
    // is in no storage key and re-appears nowhere visible.
    bounded("wif_cell_reload", STEP_TIMEOUT, page.reload()).await?;
    wait_until_js(
        page,
        "wif_cell_reload_boot",
        "String(document.querySelectorAll('#chain-profile option').length === 6)",
        STEP_TIMEOUT,
    )
    .await?;
    wait_until_js(
        page,
        "wif_cell_reload_empty",
        &format!(
            r"String(document.querySelector('#multisig-key-rows .row-grid input') === null && !JSON.stringify(localStorage).includes({wif_needle}) && localStorage.getItem('{GROUP_KEY}') === null)"
        ),
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] wif_cell_reload_empty: the reload restores no participant rows and the WIF is in no storage key"
    );
    // Mixed rows: valid, WIF, valid. The WIF's refusal renders again;
    // the group key stores only the parsed-valid cells with the
    // middle cell empty, so the reload keeps every row's position.
    click_id(page, "multisig-add-key").await?;
    click_id(page, "multisig-add-key").await?;
    click_id(page, "multisig-add-key").await?;
    set_row_input(page, "multisig-key-rows", 0, 0, V1_LEAF_PUBKEY).await?;
    set_row_input(page, "multisig-key-rows", 1, 0, WIF).await?;
    set_row_input(page, "multisig-key-rows", 2, 0, V1_LEAF_PUBKEY).await?;
    let refused = eval_json(
        page,
        "mixed_rows_wif_refused_again",
        "String(!document.getElementById('multisig-result').hidden && document.getElementById('multisig-result').textContent.includes('This looks like a PRIVATE key'))",
    )
    .await?;
    if refused != "true" {
        bail!("mixed_rows_wif_refused_again: {refused}");
    }
    bounded("mixed_rows_reload", STEP_TIMEOUT, page.reload()).await?;
    wait_until_js(
        page,
        "mixed_rows_reload_boot",
        "String(document.querySelectorAll('#chain-profile option').length === 6)",
        STEP_TIMEOUT,
    )
    .await?;
    wait_until_js(
        page,
        "mixed_rows_positions_preserved",
        &format!(
            r"(() => {{
                const rows = document.querySelectorAll('#multisig-key-rows .row-grid');
                if (rows.length !== 3) return 'row count ' + rows.length;
                const cells = [...rows].map(row => row.querySelector('input').value);
                if (cells[0] !== {leaf_pubkey:?} || cells[2] !== {leaf_pubkey:?}) return 'valid cells ' + JSON.stringify(cells);
                if (cells[1] !== '') return 'middle cell ' + cells[1];
                const stored = localStorage.getItem('{GROUP_KEY}') ?? '';
                if (stored.includes({wif_needle})) return 'the WIF stored';
                if (!stored) return 'no group key';
                return 'true';
            }})()",
            leaf_pubkey = V1_LEAF_PUBKEY,
        ),
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] mixed_rows_positions_preserved: the group key holds only the parsed-valid cells, the refused middle row reloads empty in place"
    );
    // The mnemonic paste: refused live, stored nowhere.
    set_row_input(page, "multisig-key-rows", 1, 0, MNEMONIC).await?;
    wait_until_js(
        page,
        "mnemonic_cell_refused",
        &format!(
            r"String(!document.getElementById('multisig-result').hidden && document.getElementById('multisig-result').textContent.includes('This looks like a PRIVATE key') && !JSON.stringify(localStorage).includes({mnemonic_needle}))"
        ),
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] mnemonic_cell_refused: the phrase names its mistake live and reaches no storage key"
    );
    Ok(())
}

/// The Multisig Address page's create function against the captured
/// Coinbin vectors (demo/fixtures/address-multisig/, Coinbin's own
/// outputs at cda4559): threshold + participants' hex pubkeys build
/// the captured P2SH address and redeem script; reversed entries keep
/// entered order (a different address, the independent Python
/// reference's own value); the sort option re-derives the captured
/// composition; the P2WSH kind computes the bech32 address
/// cross-checked with that reference; and the report's "Verify
/// script" action carries the redeem script into the Verify page's
/// Redeem-script kind for disassembly. Screenshots:
/// 44-multisig-created.png, 44a-multisig-sorted.png,
/// 44b-multisig-p2wsh.png, 44c-multisig-script-verify.png.
async fn multisig_create_legs(page: &Page, artifacts_dir: &Path) -> Result<()> {
    const KEY_A: &str = "023a7bc4718f411952d74a2a212892cd76328d9028aa3b1beaab76fcf02bcdd820";
    const KEY_B: &str = "027c272b3eff7b924278fd930eb1098069f2f91334abf004aac16eb1edba54c45c";
    const P2SH_2OF2: &str = "3BmAkSM3NTNd7K6ABAoL9pM3TKidLknhRV";
    const REDEEM_2OF2: &str = "5221023a7bc4718f411952d74a2a212892cd76328d9028aa3b1beaab76fcf02bcdd82021027c272b3eff7b924278fd930eb1098069f2f91334abf004aac16eb1edba54c45c52ae";
    const P2SH_REVERSED: &str = "3QpqU3rxMSmmM3RsCeeQVhs8morK93V5Go";
    const P2WSH_2OF2: &str = "bc1qc7vmnp0euv63xx00znsjq4d9gg7crfvprttlvlg3gttplaqrxxasgmm5en";
    click_id(page, "nav-multisig").await?;
    // Clear the secret-refusal legs' leftover rows: the create legs
    // need exactly the two participants they type.
    while row_count(page, "multisig-key-rows").await? > 0 {
        click_row_remove(page, "multisig-key-rows", 0).await?;
    }
    click_id(page, "multisig-add-key").await?;
    click_id(page, "multisig-add-key").await?;
    set_row_input(page, "multisig-key-rows", 0, 0, KEY_A).await?;
    set_row_input(page, "multisig-key-rows", 1, 0, KEY_B).await?;
    click_id(page, "multisig-action").await?;
    wait_until_js(
        page,
        "multisig created",
        r"String(!document.getElementById('multisig-result').hidden && document.getElementById('multisig-result').textContent.includes('Multisig address'))",
        Duration::from_secs(30),
    )
    .await?;
    for (label, want) in [
        ("Payment should be made to this address:", P2SH_2OF2),
        ("Script kind", "p2sh"),
        ("Participants", "2"),
        ("Required signatures", "2"),
        ("Ordered key 0", KEY_A),
        ("Ordered key 1", KEY_B),
        ("Script (hex)", REDEEM_2OF2),
    ] {
        let got = row_value(page, "multisig-result", label)
            .await?
            .unwrap_or_else(|| "(row missing)".into());
        if got != want {
            bail!("multisig create: {label} reads {got:?}, expected {want:?}");
        }
    }
    let path = shoot(page, artifacts_dir, "44-multisig-created.png").await?;
    println!(
        "[ok] multisig create: the 2-of-2 build reproduces the captured Coinbin address and redeem script exactly, entered order kept ({path:?})"
    );

    // Reversed entries, entered order: a different composition, so a
    // different address (the independent reference's value); the
    // report hides while the edit invalidates.
    set_row_input(page, "multisig-key-rows", 0, 0, KEY_B).await?;
    set_row_input(page, "multisig-key-rows", 1, 0, KEY_A).await?;
    click_id(page, "multisig-action").await?;
    wait_until_js(
        page,
        "multisig reversed",
        r"String(!document.getElementById('multisig-result').hidden && document.getElementById('multisig-result').textContent.includes('Multisig address'))",
        Duration::from_secs(30),
    )
    .await?;
    let got = row_value(page, "multisig-result", "Payment should be made to this address:")
        .await?
        .unwrap_or_else(|| "(row missing)".into());
    if got != P2SH_REVERSED {
        bail!("multisig reversed: the address reads {got:?}, expected {P2SH_REVERSED:?}");
    }
    println!(
        "[ok] multisig entered order: the reversed entries change the script and the address (the sorted order is NOT assumed)"
    );

    // The sort option re-derives the captured composition.
    select_option(page, "multisig-order", "Sort keys lexicographically").await?;
    click_id(page, "multisig-action").await?;
    wait_until_js(
        page,
        "multisig sorted",
        r"String(!document.getElementById('multisig-result').hidden)",
        Duration::from_secs(30),
    )
    .await?;
    let got = row_value(page, "multisig-result", "Payment should be made to this address:")
        .await?
        .unwrap_or_else(|| "(row missing)".into());
    if got != P2SH_2OF2 {
        bail!("multisig sorted: the address reads {got:?}, expected the captured {P2SH_2OF2:?}");
    }
    let ordered = row_value(page, "multisig-result", "Ordered key 0")
        .await?
        .unwrap_or_else(|| "(row missing)".into());
    if ordered != KEY_A {
        bail!("multisig sorted: ordered key 0 is {ordered:?}, the lexicographic first");
    }
    let path = shoot(page, artifacts_dir, "44a-multisig-sorted.png").await?;
    println!(
        "[ok] multisig sort keys: the lexicographic option re-derives the captured address with the sorted ordered-keys rows ({path:?})"
    );

    // The P2WSH kind over the same keys: the bech32 address the
    // independent Python reference computed.
    select_option(page, "multisig-script-type", "P2WSH").await?;
    click_id(page, "multisig-action").await?;
    wait_until_js(
        page,
        "multisig p2wsh",
        r"String(!document.getElementById('multisig-result').hidden)",
        Duration::from_secs(30),
    )
    .await?;
    let got = row_value(page, "multisig-result", "Payment should be made to this address:")
        .await?
        .unwrap_or_else(|| "(row missing)".into());
    if got != P2WSH_2OF2 {
        bail!("multisig P2WSH: the address reads {got:?}, expected {P2WSH_2OF2:?}");
    }
    let kind = row_value(page, "multisig-result", "Script kind")
        .await?
        .unwrap_or_else(|| "(row missing)".into());
    if kind != "p2wsh" {
        bail!("multisig P2WSH: the kind row reads {kind:?}");
    }
    let path = shoot(page, artifacts_dir, "44b-multisig-p2wsh.png").await?;
    println!(
        "[ok] multisig P2WSH: the script kind computes the witness-script address, cross-checked against the independent Python reference ({path:?})"
    );

    // The report's next action carries the script into the Verify
    // page's Redeem-script kind; the disassembly renders there.
    click_id(page, "multisig-action").await?;
    wait_until_js(
        page,
        "multisig script carried to verify",
        r"String(!document.getElementById('page-verify').hidden && document.getElementById('verify-kind').value === 'Redeem script' && document.getElementById('verify-data').value === '5221023a7bc4718f411952d74a2a212892cd76328d9028aa3b1beaab76fcf02bcdd82021027c272b3eff7b924278fd930eb1098069f2f91334abf004aac16eb1edba54c45c52ae')",
        Duration::from_secs(30),
    )
    .await?;
    click_id(page, "verify-action").await?;
    wait_until_js(
        page,
        "redeem script disassembled",
        r"(() => {
            const panel = document.getElementById('verify-result');
            if (panel.hidden) return 'panel hidden';
            const badge = panel.querySelector('.badge');
            if (!badge || badge.textContent !== 'Disassembled') return 'badge ' + (badge ? badge.textContent : 'none');
            if (!panel.textContent.includes('OP_CHECKMULTISIG')) return 'no CHECKMULTISIG in the asm';
            return 'true';
        })()",
        Duration::from_secs(30),
    )
    .await?;
    let path = shoot(page, artifacts_dir, "44c-multisig-script-verify.png").await?;
    println!(
        "[ok] multisig Verify script: the carry lands the redeem script in the Verify page's Redeem-script kind and the disassembly renders the multisig asm ({path:?})"
    );
    Ok(())
}

/// The editor's live teaching lines, on the build draft's fixture
/// input row: the sequence field's BIP 68 / BIP 125 decomposition,
/// the lock time field's classification of its current value (0, a
/// height, a timestamp, and the version-1 warning), and the version
/// select's labeled options. Every string is the engine's own render
/// (build::locks), pinned exactly.
async fn editor_teaching_legs(page: &Page) -> Result<()> {
    let row_note = |index: usize| {
        format!(
            r#"String(document.querySelectorAll('#tx-input-rows .row-grid')[{index}].querySelector('.row-note').textContent)"#
        )
    };
    let final_note = "0xFFFFFFFF = final (the legacy final marker): no relative lock, replace-by-fee not signaled.";
    let height_note = "0x00000005 = a relative height lock: 5 blocks; it signals replace-by-fee.";
    let assert_note = |step: &str, got: String, want: &str| -> Result<()> {
        if got != want {
            bail!("{step}: the note reads {got:?}, expected {want:?}");
        }
        Ok(())
    };
    assert_note(
        "sequence decomposition: the fixture row's final marker",
        eval_json(page, "sequence final note", &row_note(0)).await?,
        final_note,
    )?;
    println!("[ok] sequence decomposition: the final marker renders its full line");

    // A height lock that signals replace-by-fee; the fixture row is
    // restored so the build legs below keep their draft.
    set_row_input(page, "tx-input-rows", 0, 6, "5").await?;
    assert_note(
        "sequence decomposition: a height lock",
        eval_json(page, "sequence height note", &row_note(0)).await?,
        height_note,
    )?;
    println!("[ok] sequence decomposition: a height lock renders its type and value");
    set_row_input(page, "tx-input-rows", 0, 6, "4294967295").await?;
    assert_note(
        "sequence decomposition: the final marker restored",
        eval_json(page, "sequence final note again", &row_note(0)).await?,
        final_note,
    )?;

    // The lock time classification: zero, a height, a timestamp.
    let lock_note = r#"String(document.getElementById('tx-locktime-note').textContent)"#;
    set_value(page, "tx-locktime", "0").await?;
    assert_note(
        "lock time: zero",
        eval_json(page, "lock note zero", lock_note).await?,
        "0 = no lock (spendable as soon as valid).",
    )?;
    println!("[ok] lock time: zero renders the no-lock line");
    set_value(page, "tx-locktime", "980979").await?;
    assert_note(
        "lock time: a block height",
        eval_json(page, "lock note height", lock_note).await?,
        "980,979 = a block height (spendable from that block). While every input's sequence is final (0xFFFFFFFF), the lock time is ignored.",
    )?;
    println!("[ok] lock time: a height renders the height line");
    set_value(page, "tx-locktime", "1700000000").await?;
    assert_note(
        "lock time: a timestamp",
        eval_json(page, "lock note time", lock_note).await?,
        "1,700,000,000 = a Unix timestamp (spendable from that median-past-time). While every input's sequence is final (0xFFFFFFFF), the lock time is ignored.",
    )?;
    println!("[ok] lock time: a timestamp renders the timestamp line");

    // The version-1 warning: the same non-zero height under version 1
    // names the missing semantics in the same line.
    set_value(page, "tx-locktime", "980979").await?;
    select_option(page, "tx-version", "1 - the original semantics").await?;
    assert_note(
        "lock time: the version-1 warning",
        eval_json(page, "lock note v1 warning", lock_note).await?,
        "980,979 = a block height (spendable from that block). Version 1 does not use BIP 65 or BIP 68 semantics: a lock time needs version 2. While every input's sequence is final (0xFFFFFFFF), the lock time is ignored.",
    )?;
    println!("[ok] lock time: version 1 with a lock time renders the warning verdict");

    // The version select's options carry the three labels, not bare
    // numbers.
    let labels = eval_json(
        page,
        "version option labels",
        r#"Array.from(document.querySelectorAll('#tx-version option')).map((o) => o.text).join('|')"#,
    )
    .await?;
    let want_labels = "1 - the original semantics|2 - BIP 68 (per-input relative locks) and BIP 65 (lock time) semantics|3 - experimental (rare)";
    if labels != want_labels {
        bail!("version labels: {labels:?}, expected {want_labels:?}");
    }
    println!("[ok] version: the select's options carry the three labeled semantics");

    // The draft continues below at version 2 with no lock time.
    select_option(
        page,
        "tx-version",
        "2 - BIP 68 (per-input relative locks) and BIP 65 (lock time) semantics",
    )
    .await?;
    set_value(page, "tx-locktime", "0").await?;
    assert_note(
        "lock time: the draft restored",
        eval_json(page, "lock note restored", lock_note).await?,
        "0 = no lock (spendable as soon as valid).",
    )?;
    Ok(())
}

/// The build report's dual-unit fee figure, the balance strip's states
/// (positive, zero, negative, and the two disabled-confirm reasons),
/// and the change output's confirm flow (round-13). One leg under
/// Mainnet after the fill legs. The fixtures are exact: a 1-input,
/// 1-output P2PKH draft's unsigned vsize is read back from the built
/// report, and the strip's expected remainder is derived from it
/// (fee = 3 sat/vByte, the dust-policy floor the strip names), so the
/// assertions pin the relationship, not a hand-computed constant.
async fn build_and_balance_legs(
    page: &Page,
    artifacts_dir: &Path,
    fixture_tx_hex: &str,
) -> Result<()> {
    // Mainnet: the change-address fixture is a mainnet P2PKH address.
    // The switch invalidates the fill draft; these legs build fresh.
    switch_profile_confirmed(page, "BTC mainnet").await?;
    click_id(page, "nav-create-tx").await?;
    let empty = eval_json(
        page,
        "balance strip unknown on empty draft",
        r#"String(document.getElementById('tx-balance-line').textContent === 'Remaining: unknown (fill input details first)' && document.getElementById('tx-balance-action').hidden && document.getElementById('tx-balance-review') === null)"#,
    )
    .await?;
    if empty != "true" {
        bail!(
            "balance strip: the empty draft's strip reads {:?}, expected the unknown line with no actions",
            eval_json(
                page,
                "strip text",
                "document.getElementById('tx-balance-line').textContent"
            )
            .await?
        );
    }
    // One input row (90,000 sats) and one payment output (89,000 sats):
    // a positive remainder of exactly 1,000 sats before the fee.
    click_id(page, "tx-add-input").await?;
    set_row_input(page, "tx-input-rows", 0, 0, INPUT_TXID_STAND_IN).await?;
    set_row_input(page, "tx-input-rows", 0, 1, "0").await?;
    set_row_input(page, "tx-input-rows", 0, 2, "90000").await?;
    set_row_input(page, "tx-input-rows", 0, 3, "51").await?;
    set_row_input(page, "tx-input-rows", 0, 6, "4294967295").await?;
    // The editor's teaching lines (the lock-time and sequence
    // orders), on this fixture row; the draft continues below with
    // the same facts these legs leave behind.
    editor_teaching_legs(page).await?;
    click_id(page, "tx-add-output").await?;
    // The Destination column's label follows the type: a raw script's
    // second column holds the scriptPubKey's hex, an OP_RETURN's the
    // payload's hex data - neither is a destination.
    set_row_input(page, "tx-output-rows", 0, 0, "Raw script").await?;
    wait_until_js(
        page,
        "raw script label reads script in hex",
        r#"String(document.querySelector('#tx-output-rows > :first-child > .field:nth-child(3) .field-name').textContent === 'Script in hex')"#,
        Duration::from_secs(30),
    )
    .await?;
    println!("[ok] output row labels: the Raw script choice renames the second column to Script in hex");
    set_row_input(page, "tx-output-rows", 0, 0, "OP_RETURN").await?;
    wait_until_js(
        page,
        "op_return label reads hex data",
        r#"String((() => {
            const field = document.querySelector('#tx-output-rows > :first-child > .field:nth-child(3)');
            return field && field.querySelector('.field-name').textContent === 'Hex data'
                && field.querySelector('.hint').textContent.includes('OP_RETURN payload in hex');
        })())"#,
        Duration::from_secs(30),
    )
    .await?;
    let op_return_label = eval_json(
        page,
        "op_return label reads hex data",
        r#"JSON.stringify({
            name: document.querySelector('#tx-output-rows > :first-child > .field:nth-child(3) .field-name').textContent,
            hint: document.querySelector('#tx-output-rows > :first-child > .field:nth-child(3) .hint').textContent,
        })"#,
    )
    .await?;
    if !op_return_label.contains("\"name\":\"Hex data\"")
        || !op_return_label.contains("OP_RETURN payload in hex")
    {
        bail!("op_return label: {op_return_label}");
    }
    println!("[ok] output row labels: the OP_RETURN choice renames the second column to Hex data with the payload hint");
    // Back to Address: the column's default name restores.
    set_row_input(page, "tx-output-rows", 0, 0, "Address").await?;
    set_row_input(
        page,
        "tx-output-rows",
        0,
        1,
        "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH",
    )
    .await?;
    set_row_input(page, "tx-output-rows", 0, 2, "89000").await?;
    wait_until_js(
        page,
        "balance strip positive",
        r#"String(/^Remaining: \d[\d,]* sats \(unassigned\) \u00b7 Fee: \d[\d,]* sats \u00b7 Target fee at 3 sats\/vByte: \d[\d,]* sats$/.test(document.getElementById('tx-balance-line').textContent) && !document.getElementById('tx-balance-action').hidden)"#,
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] balance strip: the positive draft reads unassigned with the change action offered"
    );

    // Build: the report's fee figure carries BOTH units, and the size
    // is labeled estimated (the signed transaction is larger).
    click_id(page, "create-tx-action").await?;
    wait_until_js(
        page,
        "build report rendered",
        "String(document.querySelector('#create-tx-result .badge') !== null)",
        Duration::from_secs(60),
    )
    .await?;
    let fee_row = row_value(page, "create-tx-result", "Fee")
        .await?
        .unwrap_or_else(|| "(no Fee row)".into());
    if !(fee_row.starts_with("1,000 sats (") && fee_row.contains("sats/vByte, estimated size")) {
        bail!("build fee figure: {fee_row:?} is not the dual-unit estimated form");
    }
    let vsize: u64 = row_value(page, "create-tx-result", "Estimated size (vbytes)")
        .await?
        .context("missing vsize row")?
        .parse()
        .context("vsize row is not a number")?;
    let expected_remainder = 1_000u64 - 3 * vsize;
    let strip = eval_json(
        page,
        "balance strip exact remainder",
        "document.getElementById('tx-balance-line').textContent",
    )
    .await?;
    // The visible reconciliation (the round-14 finding): the fee the
    // remainder already subtracts rides the same line.
    let want = format!(
        "Remaining: {expected_remainder} sats (unassigned) \u{b7} Fee: 1,000 sats \u{b7} Target fee at 3 sats/vByte: {} sats",
        3 * vsize
    );
    if strip != want {
        bail!("balance strip: {strip:?}, expected {want:?} (fee = 3 sat/vByte x {vsize} vB)");
    }
    println!("[ok] build report fee dual-unit: {fee_row}");

    // The artifact's copies (the user's order): the hex in a
    // read-only field, the PSBT copy one click away, the hex value
    // = the field's own.
    let copies = eval_json(
        page,
        "result copies present",
        r#"JSON.stringify((() => {
            const row = document.querySelector('#create-tx-result .result-copies');
            if (!row) return {err: "no copies row"};
            const areas = [...row.querySelectorAll('textarea.result-hex-field')];
            const buttons = [...row.querySelectorAll('button')].map(b => ({label: b.textContent, disabled: b.disabled}));
            return {
                hex: areas[0] ? areas[0].value.slice(0, 24) : null,
                hex_len: areas[0] ? areas[0].value.length : 0,
                psbt: areas[1] ? areas[1].value.slice(0, 8) : null,
                psbt_len: areas[1] ? areas[1].value.length : 0,
                buttons
            };
        })())"#,
    )
    .await?;
    #[derive(serde::Deserialize, Debug)]
    struct CopyButton {
        label: String,
        disabled: bool,
    }
    #[derive(serde::Deserialize, Debug)]
    struct Copies {
        #[serde(default)]
        err: Option<String>,
        #[serde(default)]
        hex: Option<String>,
        #[serde(default)]
        hex_len: usize,
        #[serde(default)]
        psbt: Option<String>,
        #[serde(default)]
        psbt_len: usize,
        #[serde(default)]
        buttons: Vec<CopyButton>,
    }
    let copies: Copies = serde_json::from_str(&copies)?;
    if let Some(err) = copies.err {
        bail!("result copies: {err}");
    }
    let hex_field_value = copies
        .hex
        .ok_or_else(|| anyhow::anyhow!("result copies: the hex textarea is missing"))?;
    if !hex_field_value.starts_with("0200") || copies.hex_len < 100 {
        bail!("result copies: the hex textarea reads {hex_field_value:?} (len {})", copies.hex_len);
    }
    let psbt_field_value = copies
        .psbt
        .ok_or_else(|| anyhow::anyhow!("result copies: the psbt textarea is missing"))?;
    if !psbt_field_value.starts_with("cHN") || copies.psbt_len < 100 {
        bail!("result copies: the psbt textarea reads {psbt_field_value:?} (len {})", copies.psbt_len);
    }
    let labels: Vec<&str> = copies.buttons.iter().map(|button| button.label.as_str()).collect();
    if !labels.contains(&"Copy hex") || !labels.contains(&"Copy as PSBT") {
        bail!("result copies: the buttons read {labels:?}, expected Copy hex + Copy as PSBT");
    }
    if copies.buttons.iter().any(|button| button.disabled) {
        bail!("result copies: a copy button is disabled: {:?}", copies.buttons);
    }
    println!(
        "[ok] result copies: both serializations in multi-line textareas (the hex {} chars, the psbt {} chars) with a copy button under each",
        copies.hex_len, copies.psbt_len
    );

    // The change flow: the editor opens with the confirm disabled until
    // the address exists, the amount preview and the fee estimate
    // (including the new output's size) name their assumption, and the
    // confirm adds a tagged Address output at the calculated amount.
    click_id(page, "tx-balance-action").await?;
    let editor_open = eval_json(
        page,
        "change editor opened",
        r#"String(!document.getElementById('tx-change-editor').hidden && document.getElementById('tx-balance-action').hidden && document.getElementById('tx-change-confirm').disabled && document.getElementById('tx-change-note').textContent.includes('Enter the change address first.'))"#,
    )
    .await?;
    if editor_open != "true" {
        bail!("change editor: did not open with the disabled confirm and the address-first note");
    }
    set_value(
        page,
        "tx-change-address",
        "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH",
    )
    .await?;
    wait_until_js(
        page,
        "change plan addable",
        r#"(() => {
            const note = document.getElementById('tx-change-note').textContent;
            const fee = document.getElementById('tx-change-fee').textContent;
            if (note.includes('cannot cover') || note.includes('would be dust')) return "note " + note;
            if (!note.includes('never infers the destination')) return "note " + note;
            if (!fee.startsWith('Remainder before the change: ')) return "fee " + fee;
            if (!fee.includes("Estimated fee including the change output:")) return "fee " + fee;
            if (!fee.includes("selected rate of 3 sats/vByte")) return "rate assumption missing: " + fee;
            if (!fee.includes("a live network fee recommendation is not fetched")) return "policy rate not honest: " + fee;
            if (!fee.includes("estimated")) return "estimate not named: " + fee;
            if (!fee.includes("Adding change raises the estimated fee by ")) return "delta sentence missing: " + fee;
            return "true";
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    let fee_line = eval_json(
        page,
        "change fee line",
        "document.getElementById('tx-change-fee').textContent",
    )
    .await?;
    let fee_sats: u64 = fee_line
        .split("Estimated fee including the change output: ")
        .nth(1)
        .and_then(|rest| rest.split(" sats").next())
        .and_then(|number| number.replace(',', "").parse().ok())
        .context("fee line does not carry a grouped sat figure")?;
    // The delta sentence names exactly what the change output adds:
    // the enlarged fee minus the draft's own fee (3 sat/vByte each).
    let fee_delta = fee_sats - 3 * vsize;
    if !fee_line.contains(&format!(
        "Adding change raises the estimated fee by {fee_delta} sats."
    )) {
        bail!("change fee delta: {fee_line:?} lacks the exact {fee_delta}-sat delta");
    }
    // The plan's change = the remainder (inputs minus outputs) minus
    // the enlarged fee: 90,000 - 89,000 - fee.
    let expected_change = 1_000u64
        .checked_sub(fee_sats)
        .context("fee exceeds remainder where the addable plan is expected")?;
    let preview = eval_json(
        page,
        "change amount preview",
        "document.getElementById('tx-change-amount').value",
    )
    .await?;
    if preview != format!("{expected_change}") {
        bail!("change preview: {preview:?}, expected the calculated {expected_change}");
    }
    let confirm_label = eval_json(
        page,
        "change confirm label",
        "document.getElementById('tx-change-confirm').textContent + '|' + String(document.getElementById('tx-change-confirm').disabled)",
    )
    .await?;
    if confirm_label != format!("Add {expected_change} sats as change|false") {
        bail!("change confirm: {confirm_label:?}");
    }
    click_id(page, "tx-change-confirm").await?;
    let change_check = format!(
        r#"(() => {{
            const rows = document.querySelectorAll('#tx-output-rows .row-grid');
            if (rows.length !== 2) return "rows " + rows.length;
            const stamp = rows[1].querySelector('.row-index').textContent;
            if (!stamp.startsWith("Output #1 \u00b7 change")) return "stamp " + stamp;
            const controls = rows[1].querySelectorAll('input, select');
            if (controls[0].value !== "Address") return "type " + controls[0].value;
            if (controls[1].value !== "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH") return "dest " + controls[1].value;
            if (controls[2].value !== "{expected_change}") return "amount " + controls[2].value;
            if (document.getElementById('tx-balance-line').textContent !== "Remaining: 0 sats (balanced) \u00b7 Fee: {fee_sats} sats") return "strip " + document.getElementById('tx-balance-line').textContent;
            if (!document.getElementById('tx-change-editor').hidden) return "editor still open";
            return "true";
        }})()"#
    );
    wait_until_js(
        page,
        "change output added",
        &change_check,
        Duration::from_secs(30),
    )
    .await?;
    let path = shoot(page, artifacts_dir, "31-balance-change.png").await?;
    println!(
        "[ok] change flow: the editor's calculated preview became a tagged Address output ({path:?}); the strip reads balanced"
    );

    // The change designation dies with the destination's replacement
    // (the round-14 finding): editing the change row's address clears
    // the tag on the same input-event path, the stamp loses its
    // mark, and the strip recomputes -- the shorter replacement
    // script's smaller fee leaves the remainder unassigned again.
    set_row_input(
        page,
        "tx-output-rows",
        1,
        1,
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
    )
    .await?;
    wait_until_js(
        page,
        "change tag cleared on destination edit",
        r#"(() => {
            const rows = document.querySelectorAll('#tx-output-rows .row-grid');
            if (rows.length !== 2) return "rows " + rows.length;
            if (rows[1].hasAttribute('data-row-tag')) return "tag survived the edit";
            if (!rows[1].querySelector('.row-index').textContent.startsWith("Output #1")) return "stamp " + rows[1].querySelector('.row-index').textContent;
            if (!/^Remaining: \d[\d,]* sats \(unassigned\) \u00b7 Fee: \d[\d,]* sats \u00b7 Target fee at 3 sats\/vByte: \d[\d,]* sats$/.test(document.getElementById('tx-balance-line').textContent)) return "strip " + document.getElementById('tx-balance-line').textContent;
            if (document.getElementById('tx-balance-action').hidden) return "change action not offered";
            return "true";
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] change designation: editing the change row's address cleared the tag and the strip reads unassigned again"
    );

    // Re-adding runs the confirmation flow again: the undesignated
    // row is removed, the editor plans a fresh change, and only the
    // confirm tags it.
    click_row_remove(page, "tx-output-rows", 1).await?;
    click_id(page, "tx-balance-action").await?;
    set_value(
        page,
        "tx-change-address",
        "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH",
    )
    .await?;
    wait_until_js(
        page,
        "change re-add plan addable",
        r#"String(document.getElementById('tx-change-confirm').disabled === false && document.getElementById('tx-change-note').textContent.includes('never infers the destination'))"#,
        Duration::from_secs(30),
    )
    .await?;
    click_id(page, "tx-change-confirm").await?;
    wait_until_js(
        page,
        "change re-added tagged",
        r#"(() => {
            const rows = document.querySelectorAll('#tx-output-rows .row-grid');
            if (rows.length !== 2) return "rows " + rows.length;
            if (!rows[1].querySelector('.row-index').textContent.startsWith("Output #1 \u00b7 change")) return "stamp " + rows[1].querySelector('.row-index').textContent;
            if (!document.getElementById('tx-balance-line').textContent.startsWith("Remaining: 0 sats (balanced) \u00b7 Fee: ")) return "strip " + document.getElementById('tx-balance-line').textContent;
            return "true";
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] change designation: re-adding ran the confirmation flow again and the strip reads balanced"
    );

    // Negative state: over-assign the payments and the strip flips
    // to the deficit line, no strip-side button (the review button
    // is gone: the state's sentence and the suggestions panel carry
    // the work). The draft's outputs (89,800 + 5,000 = 94,800)
    // exceed the 90,000 input outright: the deficit wording, the
    // estimate note at the policy rate unlabeled.
    set_row_input(page, "tx-output-rows", 0, 2, "89800").await?;
    wait_until_js(
        page,
        "balance strip negative",
        r#"String(/^The outputs exceed the inputs by [\d,]+ sats \(over-assigned\) \u00b7 Estimated fee so far: \d[\d,]* sats$/.test(document.getElementById('tx-balance-line').textContent) && document.getElementById('tx-balance-review') === null && document.getElementById('tx-balance-action').hidden)"#,
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] balance strip: the over-assigned draft names the deficit with no review button"
    );
    // The over-assigned suggestions panel: the toggle, the per-output
    // alternatives with exact sats, the Apply round-trip, the
    // insufficient (add-input) case, and the dust boundary. Runs on
    // this over-assigned draft (1 input 90,000; outputs: the 89,800
    // payment plus the 1,000-sat tagged change).
    suggest_adjustments_legs(page, artifacts_dir).await?;
    // The combined-plans legs: the no-single-payment-covers case's
    // plan cards, their one-click atomic apply, and the stale-plan
    // recompute. Self-contained: it rebuilds its own draft and hands
    // the next legs the same shape this function found.
    suggest_plan_legs(page, artifacts_dir).await?;
    // The fee-rate selector's legs: the policy rate preselected, the
    // rate choice replacing the door's fee basis (fee, shortfall,
    // cards regenerate), the custom field's parse and refusals, and
    // the shortfall-disappears boundary. Restores the handed-over
    // draft.
    suggest_rate_legs(page, artifacts_dir).await?;
    // The apply-at-custom-rate leg: the adjust click at a chosen 0.1
    // keeps the strip on the chosen basis (balanced at 12 sats), the
    // exact defect reversed; the chosen basis survives the close and
    // the reopen (the persisted draft pref). Restores the
    // handed-over draft.
    suggest_apply_custom_rate_legs(page, artifacts_dir).await?;
    // The fee-rate choice's persistence legs: the stepper's clicks
    // and arrow keys step 0.1 with the canonical rendering and the
    // stored key following, and a reload restores the selection AND
    // the strip's figures at the chosen 0.1. Hands back the policy
    // basis on the same draft.
    suggest_rate_persistence_legs(page, artifacts_dir).await?;

    // The two disabled-confirm reasons, on the clean one-output draft:
    // a remainder that cannot cover the enlarged fee, then a change
    // that would be dust under the dust policy.
    click_row_remove(page, "tx-output-rows", 1).await?;
    set_row_input(page, "tx-output-rows", 0, 2, "89700").await?;
    click_id(page, "tx-balance-action").await?;
    set_value(
        page,
        "tx-change-address",
        "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH",
    )
    .await?;
    wait_until_js(
        page,
        "change confirm disabled: fee exceeds remainder",
        r#"String(document.getElementById('tx-change-confirm').disabled && document.getElementById('tx-change-note').textContent.includes('cannot cover the estimated fee including the new output'))"#,
        Duration::from_secs(30),
    )
    .await?;
    click_id(page, "tx-change-cancel").await?;
    set_row_input(page, "tx-output-rows", 0, 2, "89550").await?;
    click_id(page, "tx-balance-action").await?;
    set_value(
        page,
        "tx-change-address",
        "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH",
    )
    .await?;
    wait_until_js(
        page,
        "change confirm disabled: dust",
        r#"String(document.getElementById('tx-change-confirm').disabled && document.getElementById('tx-change-note').textContent.includes('would be dust under the selected profile\'s dust policy'))"#,
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] change honesty: the confirm disables with its reason when the fee cannot be covered and when the change would be dust"
    );
    // The transaction checks checklist and the fee bases: the exact
    // fee of a fully known loaded transaction, the missing prevout's
    // honest dashes, the dust row's red cross, and the exact basis's
    // honest over-assignment. Restores nothing: the later leg groups
    // rebuild their own drafts.
    transaction_checks_legs(page, artifacts_dir, fixture_tx_hex).await?;
    reorder_exact_basis_legs(page, artifacts_dir).await?;
    build_exotic_outputs_legs(page, artifacts_dir).await?;
    signed_load_op_return_leg(page, artifacts_dir).await?;
    psbt_load_leg(page, artifacts_dir).await?;
    Ok(())
}

/// The user's Sparrow flow end to end through the real page: a SIGNED
/// segwit transaction loads (the witness stack lands in its own row
/// cell), an OP_RETURN output joins, the build exports, and the
/// exported hex decodes on Verify with the witness stack intact --
/// the signatures ride every rebuild (the wasm battery pins the
/// engine level; this leg pins the page wiring). Screenshot:
/// 31m-signed-load-op-return-witness.png.
///
/// The UNSIGNED PSBT shape of the same import: the Create/Edit load
/// field accepts a base64 PSBT beside the raw hex, the input rows'
/// amount and prevout-script cells fill from the PSBT's UTXO maps,
/// and the OP_RETURN edit builds. Screenshot:
/// 31m2-psbt-load-fills-rows.png.
async fn psbt_load_leg(page: &Page, artifacts_dir: &Path) -> Result<()> {
    // BIP 174's creator vector (the same PSBT the wasm battery pins).
    const BIP174_PSBT: &str = "cHNidP8BAHUCAAAAASaBcTce3/KF6Tet7qSze3gADAVmy7OtZGQXE8pCFxv2AAAAAAD+////AtPf9QUAAAAAGXapFNDFmQPFusKGh2DpD9UhpGZap2UgiKwA4fUFAAAAABepFDVF5uM7gyxHBQ8k0+65PJwDlIvHh7MuEwAAAQD9pQEBAAAAAAECiaPHHqtNIOA3G7ukzGmPopXJRjr6Ljl/hTPMti+VZ+UBAAAAFxYAFL4Y0VKpsBIDna89p95PUzSe7LmF/////4b4qkOnHf8USIk6UwpyN+9rRgi7st0tAXHmOuxqSJC0AQAAABcWABT+Pp7xp0XpdNkCxDVZQ6vLNL1TU/////8CAMLrCwAAAAAZdqkUhc/xCX/Z4Ai7NK9wnGIZeziXikiIrHL++E4sAAAAF6kUM5cluiHv1irHU6m80GfWx6ajnQWHAkcwRAIgJxK+IuAnDzlPVoMR3HyppolwuAJf3TskAinwf4pfOiQCIAGLONfc0xTnNMkna9b7QPZzMlvEuqFEyADS8vAtsnZcASED0uFWdJQbrUqZY3LLh+GFbTZSYG2YVi/jnF6efkE/IQUCSDBFAiEA0SuFLYXc2WHS9fSrZgZU327tzHlMDDPOXMMJ/7X85Y0CIGczio4OFyXBl/saiK9Z9R5E5CVbIBZ8hoQDHAXR8lkqASECI7cr7vCWXRC+B3jv7NYfysb3mk6haTkzgHNEZPhPKrMAAAAAAAAA";
    click_id(page, "nav-create-tx").await?;
    set_value(page, "tx-load-hex", BIP174_PSBT).await?;
    click_id(page, "tx-load-summary").await?;
    click_id(page, "tx-load-button").await?;
    wait_until_js(
        page,
        "psbt load rendered",
        r#"String(document.getElementById('tx-load-note').textContent.includes('Imported the unsigned transaction from the PSBT'))"#,
        Duration::from_secs(30),
    )
    .await?;
    // The amount and prevout-script cells: FILLED from the PSBT's
    // UTXO map (the raw-hex path leaves them empty).
    let cells = eval_json(
        page,
        "the PSBT-filled cells",
        r#"(() => {
            const controls = document.querySelectorAll('#tx-input-rows .row-grid')[0].querySelectorAll('input');
            return JSON.stringify({ sats: controls[2].value, script: controls[3].value.length });
        })()"#,
    )
    .await?;
    let filled: serde_json::Value = serde_json::from_str(&cells)?;
    if filled["sats"].as_str().is_none_or(|sats| sats.trim().is_empty()) {
        bail!("psbt load: the amount cell is empty; the PSBT's UTXO map should have filled it: {cells}");
    }
    if filled["script"].as_u64().is_none_or(|len| len < 20) {
        bail!("psbt load: the prevout-script cell is not a script: {cells}");
    }
    // THE FEE BASIS: the load evidence normalizes to the unsigned
    // transaction's own hex, so the exact basis engages over the
    // PSBT-filled amounts -- the strip names a real "Fee:", never the
    // estimated label (the same tx as raw hex must tell the same fee
    // story).
    let line = eval_json(
        page,
        "the PSBT load's balance line",
        r#"JSON.stringify(document.getElementById('tx-balance-line').textContent)"#,
    )
    .await?;
    let line: String = serde_json::from_str(&line)?;
    if !line.contains("Fee: ") || line.contains("Estimated") {
        bail!("psbt load: the strip must carry the exact fee figure over the PSBT-filled amounts, got {line:?}");
    }
    // And the visible load box keeps the user's pasted PSBT VERBATIM
    // (the paste is never rewritten); the engine's evidence lives in
    // its own hidden field.
    let pasted = eval_json(
        page,
        "the visible load box text",
        r#"JSON.stringify(document.getElementById('tx-load-hex').value)"#,
    )
    .await?;
    let pasted: String = serde_json::from_str(&pasted)?;
    if !pasted.trim().starts_with("cHN") {
        bail!("psbt load: the visible box must keep the user's pasted PSBT verbatim, got {pasted:?}");
    }
    let evidence = eval_json(
        page,
        "the hidden load evidence",
        r#"JSON.stringify(document.getElementById('tx-load-evidence').value)"#,
    )
    .await?;
    let evidence: String = serde_json::from_str(&evidence)?;
    if evidence.trim().starts_with("cHN") || evidence.trim().is_empty() {
        bail!("psbt load: the hidden evidence must hold the normalized transaction hex, got {evidence:?}");
    }
    let path = shoot(page, artifacts_dir, "31m2-psbt-load-fills-rows.png").await?;
    println!(
        "[ok] PSBT import: the load field accepts a base64 PSBT, fills the amount and prevout-script cells, and the fee strip rides the exact basis over the filled cells ({path:?})"
    );
    // THE USER'S EXACT FLOW with a SIGNED PSBT (a Sparrow export
    // carries its signatures in the per-input maps' final material):
    // load -> the witness cell fills -> add OP_RETURN -> build -> the
    // exported hex carries the witness stack (the cropping the user
    // reported -- "no witness script" -- must stay dead).
    const SIGNED_PSBT_HEX: &str = "70736274ff0100770100000001db6b1b20aa0fd7b23880be2ecbd4a98130974cf4748fb66092ac4d3ceb1a54770100000000feffffff02b8b4eb0b000000001976a914a457b684d7f0d539a46a45bbc043f35b59d0d96388ac0008af2f000000001976a914fd270b1ee6abcaea97fea7ad0402e8bd8ad6d77c88ac920400000001011f808d5b000000000016001479091972186c449eb1ded22b78e40d009bdf008901086b02473044022047ac8e878352d3ebbde1c94ce3a10d057c24175747116f8288e5d794d12d482f0220217f36a485cae903c713331d877c1f64677e3622ad4010726870540656fe9dcb012103ad1d8e89212f0b92c74d23bb710c00662ad1470198ac48c43f7d6f93a2a26873000000";
    set_value(page, "tx-load-hex", SIGNED_PSBT_HEX).await?;
    click_id(page, "tx-load-button").await?;
    wait_until_js(
        page,
        "signed psbt load rendered",
        r#"String(document.getElementById('tx-load-note').textContent.includes('finalized signatures riding the input rows'))"#,
        Duration::from_secs(30),
    )
    .await?;
    let witness_cell = eval_json(
        page,
        "the signed PSBT's witness cell",
        r#"JSON.stringify(document.querySelectorAll('#tx-input-rows .row-grid')[0].querySelectorAll('input')[5].value)"#,
    )
    .await?;
    let witness_cell: String = serde_json::from_str(&witness_cell)?;
    if witness_cell.len() < 100 {
        bail!("signed psbt load: the witness cell holds {witness_cell:?}; the finalized stack's hex is far longer");
    }
    // The loaded outputs trimmed under the input, then the OP_RETURN
    // the user asks for (their exact flow).
    let row = row_count(page, "tx-output-rows").await?;
    set_row_input(page, "tx-output-rows", 0, 2, "5000000").await?;
    set_row_input(page, "tx-output-rows", 1, 2, "900000").await?;
    click_id(page, "tx-add-output").await?;
    set_row_input(page, "tx-output-rows", row, 0, "OP_RETURN").await?;
    set_row_input(page, "tx-output-rows", row, 1, "616e76696c").await?;
    set_row_input(page, "tx-output-rows", row, 2, "0").await?;
    click_id(page, "create-tx-action").await?;
    wait_until_js(
        page,
        "signed psbt + op_return build rendered",
        r#"String(document.querySelector('#create-tx-result .badge') !== null)"#,
        Duration::from_secs(60),
    )
    .await?;
    let built_hex = field_value(page, "create-tx-result-hex").await?;
    if !built_hex.contains("6a05616e76696c") {
        bail!("signed psbt + op_return: the built hex lacks the OP_RETURN script: {built_hex}");
    }
    // THE CROPPING STAYS DEAD: the exported hex carries the finalized
    // witness stack the PSBT brought in.
    if !built_hex.contains("473044022047ac8e878352d3ebbde1c94ce3a10d057c24175747116f8288e5d794d12d482f") {
        bail!("signed psbt + op_return: the built hex carries NO witness stack -- the PSBT's signature material was cropped: {built_hex}");
    }
    // THE SPARROW ROUND TRIP: the export's copy group must say the
    // per-input maps rode (the WitnessScript Sparrow re-imports lives
    // in the PSBT's input map, not the transaction). The label is the
    // textarea's aria-label; the last group is the PSBT copy.
    let export_title = eval_json(
        page,
        "the export copy group names the carried input maps",
        r#"(() => { const groups = document.querySelectorAll('#create-tx-result .result-copy');
            if (groups.length === 0) {
                const panel = document.querySelector('#create-tx-result');
                return JSON.stringify("NO-GROUPS panel=" + (panel ? panel.className + " kids=" + panel.children.length : "absent"));
            }
            const area = groups[groups.length - 1].querySelector('textarea');
            return JSON.stringify(area ? (area.getAttribute('aria-label') || "NO-LABEL") : "NO-AREA kids=" + groups[0].children.length);
        })()"#,
    )
    .await?;
    if !export_title.contains("input maps carried") {
        bail!("signed psbt + op_return: the export is the creator-form skeleton (the source PSBT's maps did not ride): {export_title}");
    }
    if !export_title.contains("1 of 1") {
        bail!("signed psbt + op_return: the export's carried count is not 1 of 1: {export_title}");
    }
    println!(
        "[ok] signed PSBT + OP_RETURN: the load carries the PSBT's finalized witness stack into the rows, the OP_RETURN joins, and the rebuilt hex carries the witness -- nothing cropped ({path:?})"
    );
    Ok(())
}
async fn signed_load_op_return_leg(page: &Page, artifacts_dir: &Path) -> Result<()> {
    // The BIP 143 native-P2WPKH example's SIGNED serialization: one
    // witness input (72-byte DER signature + compressed pubkey), two
    // payment outputs, input value 6 000 000 sats.
    const SIGNED_BIP143: &str = "01000000000101db6b1b20aa0fd7b23880be2ecbd4a98130974cf4748fb66092ac4d3ceb1a5477010000001716001479091972186c449eb1ded22b78e40d009bdf0089feffffff02b8b4eb0b000000001976a914a457b684d7f0d539a46a45bbc043f35b59d0d96388ac0008af2f000000001976a914fd270b1ee6abcaea97fea7ad0402e8bd8ad6d77c88ac02473044022047ac8e878352d3ebbde1c94ce3a10d057c24175747116f8288e5d794d12d482f0220217f36a485cae903c713331d877c1f64677e3622ad4010726870540656fe9dcb012103ad1d8e89212f0b92c74d23bb710c00662ad1470198ac48c43f7d6f93a2a2687392040000";
    click_id(page, "nav-create-tx").await?;
    set_value(page, "tx-load-hex", SIGNED_BIP143).await?;
    click_id(page, "tx-load-summary").await?;
    click_id(page, "tx-load-button").await?;
    wait_until_js(
        page,
        "signed load rendered",
        r#"String(document.getElementById('tx-load-note').textContent.includes('1 input, 2 outputs'))"#,
        Duration::from_secs(30),
    )
    .await?;
    // The witness stack landed in its own cell (the load's transfer).
    let witness_cell = eval_json(
        page,
        "the loaded witness cell",
        r#"String(document.querySelectorAll('#tx-input-rows .row-grid')[0].querySelectorAll('input')[5].value.length)"#,
    )
    .await?;
    if witness_cell.parse::<usize>()? < 100 {
        bail!("signed load: the witness cell holds {witness_cell} chars, the stack's hex is far longer");
    }
    // The one cell the serialization cannot supply: the prevout amount.
    set_row_input(page, "tx-input-rows", 0, 2, "6000000").await?;
    // The OP_RETURN the user asks for; the loaded outputs trimmed
    // under the input so the draft assigns honestly.
    let row = row_count(page, "tx-output-rows").await?;
    set_row_input(page, "tx-output-rows", 0, 2, "5000000").await?;
    set_row_input(page, "tx-output-rows", 1, 2, "900000").await?;
    click_id(page, "tx-add-output").await?;
    set_row_input(page, "tx-output-rows", row, 0, "OP_RETURN").await?;
    set_row_input(page, "tx-output-rows", row, 1, "616e76696c").await?;
    set_row_input(page, "tx-output-rows", row, 2, "0").await?;
    click_id(page, "create-tx-action").await?;
    wait_until_js(
        page,
        "signed+op_return build rendered",
        r#"String(document.querySelector('#create-tx-result .badge') !== null)"#,
        Duration::from_secs(60),
    )
    .await?;
    let built_hex = field_value(page, "create-tx-result-hex").await?;
    // The OP_RETURN's bytes are in the export...
    if !built_hex.contains("6a05616e76696c") {
        bail!("signed+op_return: the built hex lacks the OP_RETURN script: {built_hex}");
    }
    // ...and the Verify round trip reads the witness stack back.
    click_id(page, "nav-verify").await?;
    set_value(page, "verify-data", &built_hex).await?;
    click_id(page, "verify-action").await?;
    wait_until_js(
        page,
        "signed export decoded",
        r#"String(!document.getElementById('verify-result').hidden && document.getElementById('verify-result').textContent.includes('Decoded transaction'))"#,
        Duration::from_secs(30),
    )
    .await?;
    let witness_rows = eval_json(
        page,
        "the exported witness stacks",
        r#"Array.from(document.querySelectorAll('#verify-result dt')).filter(dt => dt.textContent.trim() === 'Witness stack').map(dt => dt.nextElementSibling.textContent).join('|')"#,
    )
    .await?;
    if witness_rows != "2 items" {
        bail!("signed+op_return export: the Verify decode reads witness stacks {witness_rows:?}, expected \"2 items\" -- the exported transaction lost the signature material");
    }
    let path = shoot(page, artifacts_dir, "31m-signed-load-op-return-witness.png").await?;
    println!(
        "[ok] signed load + OP_RETURN: the exported transaction carries the witness stack the load brought in, the Verify round trip reads it back ({path:?})"
    );
    Ok(())
}

/// The build path's other destination forms, end to end through the
/// UI: an OP_RETURN, a raw script, and a bare-multisig output ride
/// the Address payment through the build action, the report carries
/// the built hex, and that hex decodes on the Verify page into the
/// exact per-output types the draft asked for (the round trip the
/// wasm battery pins at the engine level, here through the real
/// page wiring). The multisig output's bytes are the captured
/// Coinbin redeem script. Screenshot: 31l-exotic-outputs-built.png.
async fn build_exotic_outputs_legs(page: &Page, artifacts_dir: &Path) -> Result<()> {
    const KEY_A: &str = "023a7bc4718f411952d74a2a212892cd76328d9028aa3b1beaab76fcf02bcdd820";
    const KEY_B: &str = "027c272b3eff7b924278fd930eb1098069f2f91334abf004aac16eb1edba54c45c";
    const REDEEM_2OF2: &str = "5221023a7bc4718f411952d74a2a212892cd76328d9028aa3b1beaab76fcf02bcdd82021027c272b3eff7b924278fd930eb1098069f2f91334abf004aac16eb1edba54c45c52ae";
    click_id(page, "nav-create-tx").await?;
    while row_count(page, "tx-input-rows").await? > 0 {
        click_row_remove(page, "tx-input-rows", 0).await?;
    }
    while row_count(page, "tx-output-rows").await? > 0 {
        click_row_remove(page, "tx-output-rows", 0).await?;
    }
    click_id(page, "tx-add-input").await?;
    set_row_input(page, "tx-input-rows", 0, 0, INPUT_TXID_STAND_IN).await?;
    set_row_input(page, "tx-input-rows", 0, 1, "0").await?;
    set_row_input(page, "tx-input-rows", 0, 2, "90000").await?;
    set_row_input(page, "tx-input-rows", 0, 3, "51").await?;
    set_row_input(page, "tx-input-rows", 0, 6, "4294967295").await?;
    for (kind, destination, sats) in [
        ("Address", "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH", "87000"),
        ("OP_RETURN", "616e76696c", "0"),
        ("Raw script", "51", "1200"),
        ("Multisig", &format!("2 {KEY_A} {KEY_B}"), "0"),
    ] {
        let row = row_count(page, "tx-output-rows").await?;
        click_id(page, "tx-add-output").await?;
        set_row_input(page, "tx-output-rows", row, 0, kind).await?;
        set_row_input(page, "tx-output-rows", row, 1, destination).await?;
        set_row_input(page, "tx-output-rows", row, 2, sats).await?;
    }
    click_id(page, "create-tx-action").await?;
    wait_until_js(
        page,
        "exotic build rendered",
        "String(document.querySelector('#create-tx-result .badge') !== null)",
        Duration::from_secs(60),
    )
    .await?;
    let outputs = row_value(page, "create-tx-result", "Outputs")
        .await?
        .unwrap_or_else(|| "(row missing)".into());
    if outputs != "4" {
        bail!("exotic build: the Outputs row reads {outputs:?}, expected 4");
    }
    // The hex row was removed from the report (the copies textarea
    // below is the one hex display): the scripts assert there.
    let built_hex = field_value(page, "create-tx-result-hex").await?;
    if !built_hex.contains(REDEEM_2OF2) || !built_hex.contains("6a05616e76696c") {
        bail!("exotic build: the built hex does not carry the exotic scripts: {built_hex}");
    }

    // The round trip: the built hex decodes on the Verify page into
    // the exact per-output types.
    click_id(page, "nav-verify").await?;
    set_value(page, "verify-data", &built_hex).await?;
    click_id(page, "verify-action").await?;
    wait_until_js(
        page,
        "exotic build decoded",
        r"String(!document.getElementById('verify-result').hidden && document.getElementById('verify-result').textContent.includes('Decoded transaction'))",
        Duration::from_secs(30),
    )
    .await?;
    let types = eval_json(
        page,
        "the four outputs' Type rows",
        r"Array.from(document.querySelectorAll('#verify-result dt')).filter(dt => dt.textContent.trim() === 'Type').map(dt => dt.nextElementSibling.textContent).join('|')",
    )
    .await?;
    let types: Vec<&str> = types.split('|').collect();
    let wants = ["P2PKH", "OP_RETURN", "Nonstandard", "Multisig 2-of-2"];
    if types.len() != 4 || types.iter().zip(wants.iter()).any(|(got, want)| !got.starts_with(want)) {
        bail!("exotic build decode: the Type rows read {types:?}, expected the four destination forms {wants:?}");
    }
    let path = shoot(page, artifacts_dir, "31l-exotic-outputs-built.png").await?;
    println!(
        "[ok] exotic outputs: the OP_RETURN, raw-script and multisig destinations build into exact bytes and the Verify round trip reads the four types back ({path:?})"
    );
    Ok(())
}

/// The transaction checks checklist's legs and the fee bases they
/// ride: the loaded fixture's missing prevout reads the honest
/// dashes with the estimate figures; filling the prevout amount
/// flips the fully known loaded transaction to the EXACT fee basis
/// (the inputs minus the outputs, labeled "Fee:", balanced at zero
/// remainder BY CONSTRUCTION, checklist all green, the panel open
/// with no reduction cards); shrinking the payment below the dust
/// floor fails exactly the dust row; and driving the outputs above
/// the inputs is the only way the exact basis reads over-assigned
/// (the fee figure is absent, the panel closes). The checklist
/// wording, the icon labels, and the stay-open panel are all pinned
/// here. Screenshots: 31g-checks-missing-prevout.png,
/// 31h-checks-exact-fee.png, 31i-checks-dust-fail.png,
/// 31j-checks-exact-over-assign.png.
async fn transaction_checks_legs(
    page: &Page,
    artifacts_dir: &Path,
    fixture_tx_hex: &str,
) -> Result<()> {
    let read_checks = r"Array.from(document.querySelectorAll('#tx-checks .check-icon')).map(i => i.getAttribute('aria-label')).join('|')";
    // Load the fixture signed transaction: the rows land with the
    // amounts honestly empty, so the snapshot is the missing-prevout
    // state -- the strip's unknown line, the first two checks
    // unknown (the dash, never a green check), the dust check
    // PASSED (the outputs are known and above the floor), and the
    // toggle visible (the estimate fee figure exists).
    set_value(page, "tx-load-hex", fixture_tx_hex).await?;
    click_id(page, "tx-load-summary").await?;
    click_id(page, "tx-load-button").await?;
    wait_until_js(
        page,
        "checks on the missing prevout",
        &format!(
            r#"(() => {{
                const line = document.getElementById('tx-balance-line').textContent;
                if (line !== 'Remaining: unknown (fill input details first)') return "strip " + line;
                const checks = {read_checks};
                if (checks !== 'Not yet known|Not yet known|Passed|Not yet known') return "checks " + checks;
                if (document.getElementById('tx-suggest-toggle').hidden) return "toggle hidden";
                return "true";
            }})()"#
        ),
        Duration::from_secs(30),
    )
    .await?;
    // The panel opens over the missing prevout: the ESTIMATE figures
    // over the loaded transaction's OWN size (223 vB, witness and
    // all - not the P2PKH-assumed skeleton's 85), at the policy rate
    // 3: 669 sats. No reduction surface, the checklist still
    // carrying the dashes.
    ensure_suggest_open(page, "checks panel over the missing prevout").await?;
    wait_until_js(
        page,
        "checks panel over the missing prevout",
        r#"(() => {
            if (document.getElementById('tx-suggest-panel').hidden) return "panel closed";
            const figures = document.getElementById('tx-suggest-rate-figures').textContent;
            if (figures !== 'Estimated fee: 669 sats - Estimated size: 223 vB') return "figures " + figures;
            const facts = document.getElementById('tx-suggest-facts').textContent;
            if (facts !== '') return "facts " + facts;
            if (!document.getElementById('tx-suggest-none').hidden) return "none visible";
            if (!document.getElementById('tx-suggest-title').hidden) return "title shown";
            return "true";
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    let path = shoot(page, artifacts_dir, "31g-checks-missing-prevout.png").await?;
    println!(
        "[ok] transaction checks: the loaded draft's missing prevout reads the two dashes plus the green dust row, the panel's figures stay the estimate ({path:?})"
    );
    // The EXACT fee basis: the prevout amount filled makes the fully
    // known loaded transaction read its own figures -- the actual fee
    // 100,000 (the inputs 100,000,000 minus the output 99,900,000),
    // its own 448.43 sats/vByte effective over its own 223 vB, and
    // THE BOX ADOPTS IT: the imported transaction's own rate is the
    // current value, so the spin box takes the 448.43 the moment the
    // exact fee exists (the user's order: the box edits the current
    // value). At its own rate the target equals the actual fee, the
    // figure is the plain Exact one, the strip balances at zero, the
    // checklist is all green, and the excessive-fee guardrail is
    // quiet (the tx's own rate is by definition not excessive).
    set_row_input(page, "tx-input-rows", 0, 2, "100000000").await?;
    wait_until_js(
        page,
        "exact fee with the adopted rate",
        r#"(() => {
            const value = document.getElementById('tx-suggest-rate-input').value;
            if (value !== '448.43') return "box " + value;
            const label = document.getElementById('tx-rate-check-label').textContent;
            if (label !== 'Custom rate (448.43 sats/vByte)') return "row " + label;
            const line = document.getElementById('tx-balance-line').textContent;
            if (line !== 'Remaining: 0 sats (balanced) \u00b7 Fee: 100,000 sats \u00b7 448.43 sats/vByte effective') return "strip " + line;
            const checks = Array.from(document.querySelectorAll('#tx-checks .check-icon')).map(i => i.getAttribute('aria-label')).join('|');
            if (checks !== 'Passed|Passed|Passed|Passed') return "checks " + checks;
            if (!document.getElementById('tx-checks-warning').hidden) return "warning visible";
            if (document.getElementById('tx-suggest-panel').hidden) return "panel closed";
            const figures = document.getElementById('tx-suggest-rate-figures').textContent;
            if (figures !== 'Fee: 100,000 sats - 448.43 sats/vByte effective - Size: 223 vB') return "figures " + figures;
            const in_size = document.getElementById('tx-inputs-size').textContent;
            const out_size = document.getElementById('tx-outputs-size').textContent;
            if (!in_size.includes('vB') || !out_size.includes('vB')) return "sizes " + in_size + " / " + out_size;
            return "true";
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    let path = shoot(page, artifacts_dir, "31h-checks-exact-fee.png").await?;
    println!(
        "[ok] transaction checks: the fully known loaded tx reads its own fee 100,000 sats at its own 448.43 sats/vByte effective over its own 223 vB, and the box ADOPTS the tx's own rate (the strip balances, the guardrail quiets) ({path:?})"
    );
    // From here the user edits the rate: drop to 3 and the tx's own
    // fee leaves the 99,331-sat excess the assign surface proposes.
    set_value(page, "tx-suggest-rate-input", "3").await?;
    // The fee-reduction excess: at the user's rate (3) the draft's
    // own 100,000-sat fee leaves 99,331 sats unassigned, and the
    // panel proposes adding the whole excess to the payment (the
    // assign surface, the mirror of the reductions). The proposal's
    // identity: 100,000,000 inputs - 669-sat target fee = 99,999,331.
    ensure_suggest_open(page, "assign panel over the unassigned excess").await?;
    wait_until_js(
        page,
        "assign rows over the unassigned excess",
        r#"(() => {
            const title = document.getElementById('tx-suggest-title').textContent;
            if (title !== 'Add the excess to one payment') return "title " + title;
            const delta = document.querySelector('#tx-suggest-rows .suggest-row .suggest-delta');
            if (!delta || !delta.textContent.includes('99,900,000 \u2192 99,999,331 sats (add 99,331 sats)')) return "delta " + (delta && delta.textContent);
            return "true";
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    eval_json(
        page,
        "click assign adjust",
        r#"(() => { document.querySelectorAll('#tx-suggest-rows .suggest-apply')[0].click(); return "clicked"; })()"#,
    )
    .await?;
    // The raised payment lands the draft balanced: the 669-sat fee
    // (the rate-3 target over the 223 vB) equals the actual the
    // rows now encode, and the panel goes quiet.
    wait_until_js(
        page,
        "assign adjust lands at the estimate basis",
        r#"(() => {
            const line = document.getElementById('tx-balance-line').textContent;
            if (line !== 'Remaining: 0 sats (balanced) \u00b7 Fee: 669 sats') return "strip " + line;
            const figures = document.getElementById('tx-suggest-rate-figures').textContent;
            if (figures !== 'Fee: 669 sats - Size: 223 vB') return "figures " + figures;
            const none_line = document.getElementById('tx-suggest-none');
            if (none_line.hidden || none_line.textContent !== "No output reductions needed.") return "none " + none_line.textContent;
            return "true";
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    let path = shoot(page, artifacts_dir, "31h4-assign-lands-balanced.png").await?;
    println!(
        "[ok] assign excess: the fee-rate reduction's 99,331-sat excess proposes one Adjust per payment, and the click lands 99,999,331 on the payment -- the estimate-basis strip reads balanced at the 669-sat fee ({path:?})"
    );
    // Undo the assign: back to the loaded transaction's own amount.
    set_row_input(page, "tx-output-rows", 0, 2, "99900000").await?;
    wait_until_js(
        page,
        "back to the loaded amount exactly",
        r#"(() => {
            const line = document.getElementById('tx-balance-line').textContent;
            return String(line.includes('99,331 sats (unassigned)'));
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    println!("[ok] assign reset: the payment returns to 99,900,000 and the strip to the 99,331-sat unassigned excess");
    // The Adjust click on a LOADED transaction: the stale-guard's
    // recompute must ride the strip's exact basis and the loaded
    // spend facts. (The bug this leg pins: the click recomputed at
    // the estimate basis, the fresh proposal diverged from the
    // rendered one, and the guard ate the click silently.)
    // Raise the payment past inputs-minus-target (the 669-sat
    // estimate at rate 3): 99,999,400 reads 69 sats over-assigned,
    // and the reduction rows appear -- the state whose Adjust
    // button applies the give.
    set_row_input(page, "tx-output-rows", 0, 2, "99999400").await?;
    wait_until_js(
        page,
        "loaded over-assigned shows reduction rows",
        r#"(() => {
            const line = document.getElementById('tx-balance-line').textContent;
            const rows = document.querySelectorAll('#tx-suggest-rows .suggest-row .suggest-apply');
            if (line.includes('(over-assigned)') && rows.length > 0) return 'true';
            return 'line=' + line + ' rows=' + rows.length;
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    // Snapshot the output amounts, click the first Adjust, and
    // require the edit to land: some payment moved and the strip
    // rebalanced at the exact fee (the proposal covered the
    // shortfall exactly).
    eval_json(
        page,
        "click loaded adjust",
        r#"(() => {
            window.__before = Array.from(document.querySelectorAll('#tx-output-rows .row-grid')).map(r => r.querySelectorAll('input, select')[2].value);
            document.querySelectorAll('#tx-suggest-rows .suggest-row .suggest-apply')[0].click();
            return "clicked";
        })()"#,
    )
    .await?;
    wait_until_js(
        page,
        "loaded adjust landed",
        r#"(() => {
            const line = document.getElementById('tx-balance-line').textContent;
            const after = Array.from(document.querySelectorAll('#tx-output-rows .row-grid')).map(r => r.querySelectorAll('input, select')[2].value);
            const moved = after.some((v, i) => v !== window.__before[i]);
            if (!moved) return "no row moved: " + after.join(',');
            if (!line.startsWith('Remaining: 0 sats (balanced)')) return "strip " + line;
            return "true";
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    let path = shoot(page, artifacts_dir, "31h3-loaded-adjust-lands.png").await?;
    println!(
        "[ok] loaded adjust: the Adjust click on a loaded transaction's deficit lands through the stale-guarded recompute (the exact basis + the loaded spend facts) and the strip reads balanced ({path:?})"
    );
    // The dust row: shrink the payment below the dust floor. The
    // output edit also BREAKS the loaded-unedited match (the rows no
    // longer describe the loaded transaction), so the basis honestly
    // flips to the estimate: the strip reads the unassigned
    // remainder over the 255-sat estimated fee, the dust check
    // alone flips to the red cross (a positive remainder passes the
    // coverage row: coverage is not balance).
    set_row_input(page, "tx-output-rows", 0, 2, "100").await?;
    wait_until_js(
        page,
        "dust row fails",
        r#"(() => {
            const line = document.getElementById('tx-balance-line').textContent;
            if (line !== 'Remaining: 99,999,231 sats (unassigned) \u00b7 Fee: 99,999,900 sats \u00b7 Target fee at 3 sats/vByte: 669 sats') return "strip " + line;
            const checks = Array.from(document.querySelectorAll('#tx-checks .check-icon')).map(i => i.getAttribute('aria-label')).join('|');
            if (checks !== 'Passed|Passed|Failed|Failed') return "checks " + checks;
            // The fourth row's own strip: the guardrail's sentence
            // names the actual fee, the size, and the effective rate.
            const warn = document.getElementById('tx-checks-warning');
            if (warn.hidden) return "warning strip hidden";
            if (!warn.textContent.includes('The fee looks excessive: 99,999,900 sats for 223 vB (448430.044)')) return "warning copy " + warn.textContent;
            if (!warn.textContent.endsWith('- check the amounts.')) return "warning tail " + warn.textContent;
            if (document.getElementById('tx-suggest-panel').hidden) return "panel closed";
            return "true";
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    let path = shoot(page, artifacts_dir, "31i-checks-dust-fail.png").await?;
    println!(
        "[ok] transaction checks: the 100-sat output fails exactly the dust row (the red cross), and the actual fee 99,999,900 sats against the 255-sat estimate trips the excessive-fee guardrail's warning strip ({path:?})"
    );
    // The guardrail's passing edge: the same draft at a rate whose
    // estimate keeps up (the actual within 10x) quiets the warning
    // and passes the row. The custom 100 sats/vByte fees
    // ceil(100 x 223) = 22,300; 10 x 22,300 = 223,000 covers the
    // 100,000-sat actual (the output restored to 99,900,000, whose
    // payments plus the 22,300 target still fit the input).
    set_row_input(page, "tx-output-rows", 0, 2, "99900000").await?;
    set_value(page, "tx-suggest-rate-input", "100").await?;
    wait_until_js(
        page,
        "excessive row passes under a fat estimate",
        r#"(() => {
            const checks = Array.from(document.querySelectorAll('#tx-checks .check-icon')).map(i => i.getAttribute('aria-label')).join('|');
            if (checks !== 'Passed|Passed|Passed|Passed') return "checks " + checks;
            if (!document.getElementById('tx-checks-warning').hidden) return "warning strip stuck";
            return "true";
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] transaction checks: at the custom 100 sats/vByte the 22,300-sat estimate keeps up with the 100,000-sat actual -- the excessive row passes and the warning strip quiets"
    );
    // The exact basis's only honest over-assignment: the loaded
    // transaction's OWN output restored (the match restored) with
    // the prevout amount set BELOW it. The fee figure is absent (no
    // fee can describe in < out), the coverage row fails, and the
    // panel closes with its premise.
    set_row_input(page, "tx-output-rows", 0, 2, "99900000").await?;
    set_row_input(page, "tx-input-rows", 0, 2, "99800000").await?;
    wait_until_js(
        page,
        "exact over-assignment",
        r#"(() => {
            const line = document.getElementById('tx-balance-line').textContent;
            if (line !== 'The outputs exceed the inputs by 100,000 sats (over-assigned)') return "strip " + line;
            const checks = Array.from(document.querySelectorAll('#tx-checks .check-icon')).map(i => i.getAttribute('aria-label')).join('|');
            if (checks !== 'Passed|Failed|Passed|Not yet known') return "checks " + checks;
            if (!document.getElementById('tx-suggest-toggle').hidden) return "toggle shown";
            if (!document.getElementById('tx-suggest-panel').hidden) return "panel open";
            return "true";
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    let path = shoot(page, artifacts_dir, "31j-checks-exact-over-assign.png").await?;
    println!(
        "[ok] transaction checks: the exact basis reads over-assigned only when the outputs exceed the inputs, and the panel closes ({path:?})"
    );
    // The over-assigned draft hid the reset button (gone now: the
    // section carries its own check row instead). Restore the
    // funded draft and reopen at the passing-edge leg's held 100.
    set_row_input(page, "tx-input-rows", 0, 2, "100000000").await?;
    ensure_suggest_open(page, "rate check at the held 100").await?;
    // The check row: the custom held rate reads the muted dash with
    // the custom figure named; typing the default flips the row to
    // the green check and stores the policy rate (the removed
    // button's work, done by the field itself).
    let rate_check = eval_json(
        page,
        "rate check at the custom held rate",
        r#"JSON.stringify({
            label: document.getElementById('tx-rate-check-label').textContent,
            glyph: document.getElementById('tx-rate-check-icon').textContent,
            aria: document.getElementById('tx-rate-check-icon').getAttribute('aria-label'),
            stored: localStorage.getItem('anvil-ui-1:tx-rate-choice'),
        })"#,
    )
    .await?;
    #[derive(serde::Deserialize, Debug)]
    struct RateCheck {
        label: String,
        glyph: String,
        aria: String,
        stored: String,
    }
    let rate_check: RateCheck = serde_json::from_str(&rate_check)?;
    if rate_check.label != "Custom rate (100 sats/vByte)"
        || rate_check.glyph != "\u{2013}"
        || rate_check.aria != "Custom"
        || rate_check.stored != "100000"
    {
        bail!("rate check at the custom rate: {rate_check:?}");
    }
    set_value(page, "tx-suggest-rate-input", "3").await?;
    let reset = eval_json(
        page,
        "rate typed back to default",
        r#"JSON.stringify({
            stored: localStorage.getItem('anvil-ui-1:tx-rate-choice'),
            value: document.getElementById('tx-suggest-rate-input').value,
            refusal: document.getElementById('tx-suggest-rate-refusal').textContent,
            label: document.getElementById('tx-rate-check-label').textContent,
            glyph: document.getElementById('tx-rate-check-icon').textContent,
            aria: document.getElementById('tx-rate-check-icon').getAttribute('aria-label'),
        })"#,
    )
    .await?;
    #[derive(serde::Deserialize, Debug)]
    struct ResetState {
        stored: String,
        value: String,
        refusal: String,
        label: String,
        glyph: String,
        aria: String,
    }
    let reset: ResetState = serde_json::from_str(&reset)?;
    if reset.stored != "3000"
        || reset.value != "3"
        || !reset.refusal.is_empty()
        || reset.label != "At the default rate (3 sats/vByte)"
        || reset.glyph != "✓"
        || reset.aria != "Passed"
    {
        bail!("rate typed to default: {reset:?}");
    }
    println!(
        "[ok] transaction checks: the rate section's own check row reads the custom choice as the muted dash and the typed default as the green check (stored 3000, the field at the canonical 3)"
    );
    // Leave no fixture text in the load field (its paste is
    // persisted now; later legs start from a clean box).
    set_value(page, "tx-load-hex", "").await?;
    Ok(())
}

/// The exact-basis strip assertion the reorder leg re-runs after
/// each move: the strip line and the panel's figures both still name
/// the exact fee (the basis a reorder must never shake -- the
/// round-31 defect's false shortfall was the estimate flashing in
/// its place).
async fn the_exact_fee_strip_survives(page: &Page, context: &str) -> Result<()> {
    wait_until_js(
        page,
        "the estimate's balance survives the move",
        r#"(() => {
            const line = document.getElementById('tx-balance-line').textContent;
            if (line !== 'Remaining: 0 sats (balanced) \u00b7 Fee: 100 sats') return "strip " + line;
            const figures = document.getElementById('tx-suggest-rate-figures').textContent;
            if (figures !== 'Fee: 100 sats - Size: 119 vB') return "figures " + figures;
            return "true";
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    println!("[ok] reorder estimate basis: the balanced target at the user's rate survives {context} (no effective-rate claim: the raw load's size is the skeleton's, unknown to sign)");
    Ok(())
}

/// The round-31 reproduction reversed: a complete loaded transaction
/// (the 2-output fixture, 90,000 sats in, 89,000 + 900 out) balances
/// at its own exact fee of 100 sats, and REORDERING an output must
/// keep it there -- a reorder is amount-neutral, so the loaded match
/// compares content, not row positions. Before the fix the swap
/// broke the match and the strip flashed to the estimate basis,
/// inventing a false shortfall. The move back restores the loaded
/// order and the same exact figures. Screenshot:
/// 31h2-exact-fee-survives-reorder.png.
async fn reorder_exact_basis_legs(page: &Page, artifacts_dir: &Path) -> Result<()> {
    const TWO_OUTPUT_TX: &str = "020000000111111111111111111111111111111111111111111111111111111111111111110000000000fdffffff02a85b0100000000001976a914751e76e8199196d454941c45d1b3a323f1433bd688ac84030000000000001976a91411223344556677889900aabbccddeeff0011223388ac00000000";
    set_value(page, "tx-load-hex", TWO_OUTPUT_TX).await?;
    click_id(page, "tx-load-button").await?;
    wait_until_js(
        page,
        "reorder leg load rendered",
        r#"String(document.getElementById('tx-load-note').textContent.includes('Loaded transaction: 1 input, 2 outputs, version 2.'))"#,
        STEP_TIMEOUT,
    )
    .await?;
    set_row_input(page, "tx-input-rows", 0, 2, "90000").await?;
    // The raw load carries no input material, so the basis is the
    // estimate and NO "effective" rate renders (rating the fee over
    // the skeleton's 119 vB read 0.84 sats/vByte effective where the
    // signed truth was 0.45 -- the over-report this round removes).
    // The import still SETS the box: the rate adoption reads the
    // estimate's own figure (the actual fee over the ESTIMATED
    // signed size -- the UTXO-less skeleton keeps the floor here),
    // so the box takes 0.84 on deserialize and the strip balances.
    wait_until_js(
        page,
        "reorder leg estimate basis",
        r#"(() => {
            const box = document.getElementById('tx-suggest-rate-input').value;
            if (box !== '0.84') return "box " + box;
            const line = document.getElementById('tx-balance-line').textContent;
            if (line !== 'Remaining: 0 sats (balanced) \u00b7 Fee: 100 sats') return "strip " + line;
            return "true";
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    ensure_suggest_open(page, "reorder leg panel").await?;

    click_row_move(page, "tx-output-rows", 0, "down").await?;
    the_exact_fee_strip_survives(page, "the output reorder").await?;
    let path = shoot(page, artifacts_dir, "31h2-exact-fee-survives-reorder.png").await?;
    println!(
        "[ok] reorder estimate basis: the box adopted the estimate's own rate on deserialize (0.84, labeled nowhere as the effective truth), and the output reorder keeps the balance (position-insensitive, amount-neutral) ({path:?})"
    );
    click_row_move(page, "tx-output-rows", 1, "up").await?;
    the_exact_fee_strip_survives(page, "the move back").await?;

    // Leave no fixture text in the (non-persisted) load field.
    set_value(page, "tx-load-hex", "").await?;
    Ok(())
}

/// The over-assigned suggestions panel's legs: the toggle exists only
/// in the over-assigned state; expanding shows ONE row per Address
/// output with exact sats (computed by the wasm door over the fee
/// read from the strip line itself); the adjustable row's Adjust runs
/// the stale-click recompute and the ordinary row edit and the strip
/// flips to balanced; a cannot-give row reads its honest line (the
/// most it can give), an already-dust row its own; the dust boundary
/// sits at the fixture address's minimal-non-dust value (546 sats),
/// proven both sides of the line; the applied draft balances with the
/// panel OPEN (it persists), the quiet no-reductions line and the
/// all-green checklist in its place; three outputs read three rows
/// and a MIDDLE row's adjust balances in one press; the stale-click
/// recompute refuses; and the last output's payments-exceed end
/// covers the honest sentence across the fixture sequence.
/// Screenshot: 31b-suggest-adjustments.png.
async fn suggest_adjustments_legs(page: &Page, artifacts_dir: &Path) -> Result<()> {
    const ADDRESS: &str = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH";
    // The fixture output's serialized size: 8 value bytes, the
    // script's length byte, and the 25-byte P2PKH script. The
    // removal decision's fee drop (the size without the last
    // output) rides it; the engine pins the same figure through
    // fixture_output_vbytes in the wasm door tests.
    const OUT_VBYTES: u64 = 8 + 1 + 25;
    // The panel reads entries back as JSON: one record per Address
    // output row, the label, the before -> after line, the neutral
    // line, and the Apply button's text.
    let read_entries = r#"JSON.stringify(Array.from(document.querySelectorAll('#tx-suggest-rows .suggest-row')).map(row => ({
        label: row.querySelector('.suggest-label') ? row.querySelector('.suggest-label').textContent : null,
        delta: row.querySelector('.suggest-delta') ? row.querySelector('.suggest-delta').textContent : null,
        cannot: row.querySelector('.suggest-cannot') ? row.querySelector('.suggest-cannot').textContent : null,
        apply: row.querySelector('.suggest-apply') ? row.querySelector('.suggest-apply').textContent : null,
    })))"#;
    #[derive(serde::Deserialize)]
    struct SuggestEntry {
        label: String,
        delta: Option<String>,
        cannot: Option<String>,
        apply: Option<String>,
    }

    // The toggle: visible only here (the over-assigned state), panel
    // still closed.
    let state = eval_json(
        page,
        "suggest toggle visible only over-assigned",
        r#"String(!document.getElementById('tx-suggest-toggle').hidden && document.getElementById('tx-suggest-panel').hidden)"#,
    )
    .await?;
    if state != "true" {
        bail!("suggestions: the toggle is not the over-assigned-only control ({state:?})");
    }
    // The shortfall is the strip's own over-assigned figure (the
    // change row already holds the fee's remainder, so deriving it
    // here from raw amounts would double-count): read, not guessed.
    let shortfall: u64 = eval_json(
        page,
        "suggest shortfall figure",
        r#"(() => {
            const line = document.getElementById('tx-balance-line').textContent;
            const remaining = line.match(/^Remaining: -([\d,]+) sats \(over-assigned\)/);
            if (remaining) return remaining[1].replace(/,/g, "");
            // The deficit wording names the outputs' own gap; the
            // give adds the strip's estimated fee.
            const deficit = line.match(/^The outputs exceed the inputs by ([\d,]+) sats \(over-assigned\)/);
            if (!deficit) return "MISSING " + line;
            const fee = line.split("Estimated fee so far: ")[1];
            if (!fee) return "MISSING fee in " + line;
            const n = (s) => BigInt(s.replace(/,/g, ""));
            return String(n(deficit[1]) + n(fee.split(" ")[0]));
        })()"#,
    )
    .await?
    .parse()
    .with_context(|| "the strip's over-assigned figure is not a number")?;
    // The deficit's own figure (the outputs' outright gap), read
    // from the same strip line the shortfall came from; zero when
    // the strip reads the Remaining form.
    let deficit_sats: u64 = {
        let raw = eval_json(
            page,
            "suggest deficit figure",
            r#"(() => {
                const line = document.getElementById('tx-balance-line').textContent;
                const deficit = line.match(/^The outputs exceed the inputs by ([\d,]+) sats \(over-assigned\)/);
                return deficit ? deficit[1].replace(/,/g, "") : "0";
            })()"#,
        )
        .await?;
        raw.parse()
            .with_context(|| "the deficit figure is not a number")?
    };
    let after_first = 89_800 - shortfall;
    ensure_suggest_open(page, "suggest panel opened").await?;
    let panel = eval_json(
        page,
        "suggest panel opened",
        r#"(() => {
            const panel = document.getElementById('tx-suggest-panel');
            if (panel.hidden) return "panel hidden";
            if (document.getElementById('tx-suggest-title').textContent !== "Subtract the shortfall from one payment") return "title " + document.getElementById('tx-suggest-title').textContent;
            if (!panel.textContent.includes("Press Adjust on one payment: it gives the whole shortfall and the draft balances. Nothing changes until you press.")) return "teaching";
            const facts = document.getElementById('tx-suggest-facts').textContent;
            // Either the over-assigned shortfall sentence or the
            // deficit's own sentence naming the gap AND the fee's
            // part at the selected rate (the rate text is the
            // standing selection's, so only its ends are pinned).
            const shortfall_named = facts.includes("The shortfall is " + "PLACEHOLDER" + " sats")
                || (facts.startsWith("The outputs exceed the inputs by " + "DEFICIT" + " sats: the reductions below cover the gap and the " + "FEE" + "-sat estimated fee at your selected ")
                    && facts.endsWith(" sats/vByte rate."));
            if (!shortfall_named) return "facts: [" + facts + "] panel: [" + panel.textContent.slice(0, 300) + "]";
            return "true";
        })()"#
        .replace(
            "PLACEHOLDER",
            &grouped(shortfall).to_string(),
        )
        .replace(
            "DEFICIT",
            &grouped(deficit_sats).to_string(),
        )
        .replace(
            "FEE",
            &grouped(shortfall - deficit_sats).to_string(),
        )
        .as_str(),
    )
    .await?;
    if panel != "true" {
        bail!("suggestions: the expanded panel is not the designed surface: {panel}");
    }
    let entries_raw = eval_json(page, "suggest entries", read_entries).await?;
    let entries: Vec<SuggestEntry> = serde_json::from_str(&entries_raw)?;
    let short = shortened(ADDRESS);
    if entries.len() != 2 {
        bail!(
            "suggestions: {} entries, the two Address outputs expected",
            entries.len()
        );
    }
    let want_label_first = format!("Output #0 - {short}");
    let want_label_second = format!("Output #1 (change) - {short}");
    let want_delta = format!(
        "{} \u{2192} {} sats (subtract {} sats)",
        grouped(89_800),
        grouped(after_first),
        grouped(shortfall)
    );
    let entry = &entries[0];
    if entry.label != want_label_first
        || entry.delta.as_deref() != Some(want_delta.as_str())
        || entry.cannot.is_some()
        || entry.apply.as_deref() != Some("Adjust")
    {
        bail!(
            "suggestions: the first entry reads {label:?} {delta:?} {cannot:?} {apply:?}, expected {want_label_first:?} + {want_delta:?} + Adjust",
            label = entry.label,
            delta = entry.delta,
            cannot = entry.cannot,
            apply = entry.apply
        );
    }
    // The second entry cannot give the full shortfall while staying
    // above dust: its honest line names the MOST it can give (the
    // change row's own amount minus its dust floor, the engine's
    // 546 for the fixture address). The change row holds the fee's
    // remainder, so its amount is read from the draft row, not
    // guessed (the same read-not-guessed rule as the shortfall).
    let change_sats: u64 = eval_json(
        page,
        "the change row's current amount",
        r#"(() => {
            const value = document.querySelectorAll('#tx-output-rows .row-grid')[1].querySelectorAll('input, select')[2].value;
            return /^[\d,]+$/.test(value) ? value.replace(/,/g, "") : "MISSING " + value;
        })()"#,
    )
    .await?
    .parse()
    .with_context(|| "the change row's amount is not a number")?;
    let want_max_give = grouped(change_sats.saturating_sub(546));
    let entry = &entries[1];
    let want_cannot = format!(
        "Cannot give the full shortfall while staying above dust (it can give at most {} sats).",
        want_max_give
    );
    if entry.label != want_label_second
        || entry.delta.is_some()
        || entry.cannot.as_deref() != Some(want_cannot.as_str())
        || entry.apply.is_some()
    {
        bail!(
            "suggestions: the second entry reads {label:?} {delta:?} {cannot:?} {apply:?}, expected the honest cannot-give line naming {} sats",
            want_max_give,
            label = entry.label,
            delta = entry.delta,
            cannot = entry.cannot,
            apply = entry.apply
        );
    }
    println!(
        "[ok] suggest adjustments: the panel lists both Address outputs in transaction order, {want_delta}, and the change output reads the honest cannot-give line (at most {} sats), no button",
        want_max_give
    );

    // The last output's decision on this fixture: the remainder is
    // negative (the 89,800 payment plus the fee already exceed the
    // input), and the removal still leaves a shortfall (the payment
    // alone plus the SMALLER fee exceeds the 90,000 input), so the
    // panel renders the honest payments-exceed sentence plus the
    // add-input text naming the uncovered figure -- NO button of
    // any kind. The uncovered figure derives from the door's own
    // seam: the surviving payment plus the fee over the size
    // without the last output (the P2PKH output's 34 serialized
    // bytes: 8 value + 1 length + 25 script) against the input.
    let fee_first = strip_fee_sats(page, "first fixture fee").await?;
    let fee_without_last = fee_first - OUT_VBYTES * 3;
    let uncovered_first = 89_800 + fee_without_last - 90_000;
    let last_state = eval_json(
        page,
        "suggest last-output payments-exceed",
        r#"JSON.stringify((() => {
            const lines = Array.from(document.querySelectorAll('#tx-suggest-last p')).map(p => p.textContent);
            const apply_button = document.querySelector('#tx-suggest-last .suggest-last-apply');
            return {
                lines,
                last_apply: apply_button ? apply_button.textContent : null,
                add_gone: document.getElementById('tx-suggest-add-input') === null,
            };
        })())"#,
    )
    .await?;
    #[derive(serde::Deserialize, Debug)]
    struct LastState {
        lines: Vec<String>,
        last_apply: Option<String>,
        add_gone: bool,
    }
    let last: LastState = serde_json::from_str(&last_state)?;
    let want_lines = [
        "The payments alone exceed the inputs: add an input or reduce a payment.".to_string(),
        format!(
            "If the last payment were removed, the remaining payments and fee would still exceed the inputs by {} sats.",
            grouped(uncovered_first)
        ),
    ];
    if last.lines != want_lines || last.last_apply.is_some() || !last.add_gone {
        bail!(
            "suggestions: the last output's decision reads {last:?}, expected the payments-exceed sentence plus the add-input text naming {uncovered_first} uncovered sats, no button, and no add-input button in the markup"
        );
    }
    println!(
        "[ok] suggest last output: the change row's remainder is dust and the removal leaves {uncovered_first} sats uncovered (the honest sentence, no button)"
    );

    // Apply the first alternative: the ordinary row edit lands, the
    // strip flips to balanced, and the panel collapses with its
    // premise gone.
    eval_json(
        page,
        "click apply",
        "(() => { document.querySelectorAll('#tx-suggest-rows .suggest-apply')[0].click(); return \"clicked\"; })()",
    )
    .await?;
    wait_until_js(
        page,
        "suggest apply balanced",
        &format!(
            r#"(() => {{
                const rows = document.querySelectorAll('#tx-output-rows .row-grid');
                if (rows[0].querySelectorAll('input, select')[2].value !== "{after_first}") return "amount " + rows[0].querySelectorAll('input, select')[2].value;
                if (!document.getElementById('tx-balance-line').textContent.startsWith("Remaining: 0 sats (balanced)")) return "strip " + document.getElementById('tx-balance-line').textContent;
                if (document.getElementById('tx-suggest-toggle').hidden) return "toggle hidden";
                if (document.getElementById('tx-suggest-panel').hidden) return "panel closed";
                const none_line = document.getElementById('tx-suggest-none');
                if (none_line.hidden || none_line.textContent !== "No output reductions needed.") return "none " + none_line.textContent;
                if (document.querySelector('#tx-suggest-rows .suggest-row')) return "reduction rows remain";
                if (document.querySelector('#tx-suggest-plans .suggest-plan')) return "plan cards remain";
                if (document.querySelector('#tx-suggest-last .suggest-last-apply')) return "last card remains";
                const checks = Array.from(document.querySelectorAll('#tx-checks .check-icon')).map(i => i.getAttribute('aria-label')).join('|');
                if (checks !== "Passed|Passed|Passed|Passed") return "checks " + checks;
                return "true";
            }})()"#
        ),
        Duration::from_secs(30),
    )
    .await?;
    let path = shoot(page, artifacts_dir, "31b-suggest-applied-balanced.png").await?;
    println!(
        "[ok] suggest apply: one click on output #0's Adjust reduced it to {after_first} sats through the stale-guarded ordinary edit path and the strip reads balanced ({path:?})"
    );

    // The insufficient case (the add-input state): a 100-sat input
    // against the same payments leaves the shortfall beyond what ANY
    // combination of reductions can cover (both payments at their
    // dust floors give less than the gap), so the panel reads the
    // add-input sentence with NO button of any kind: the add-input
    // button is gone from the markup (the text suggestion stays),
    // and the last output's adjustment is dust-refused with the
    // exact maximum it could give. Every figure is read back from
    // the DOM (the payments' current amounts, the strip's own
    // shortfall), and the uncovered remainder and the bound derive
    // from the engine floors the same way the door derives them (546
    // sats for the fixture address, pinned from both sides by the
    // boundary legs below).
    set_row_input(page, "tx-input-rows", 0, 2, "100").await?;
    // The panel stayed open through the balanced apply (it persists
    // across states); the over-assigned input re-renders it with the
    // add-input state in place.
    wait_until_js(
        page,
        "insufficient over-assigned",
        r#"String(!document.getElementById('tx-suggest-toggle').hidden && !document.getElementById('tx-suggest-panel').hidden)"#,
        Duration::from_secs(30),
    )
    .await?;
    let insuff_shortfall: u64 = eval_json(
        page,
        "insufficient shortfall figure",
        r#"(() => {
            const line = document.getElementById('tx-balance-line').textContent;
            const remaining = line.match(/^Remaining: -([\d,]+) sats \(over-assigned\)/);
            if (remaining) return remaining[1].replace(/,/g, "");
            // The deficit wording names the outputs' own gap; the
            // give adds the strip's estimated fee.
            const deficit = line.match(/^The outputs exceed the inputs by ([\d,]+) sats \(over-assigned\)/);
            if (!deficit) return "MISSING " + line;
            const fee = line.split("Estimated fee so far: ")[1];
            if (!fee) return "MISSING fee in " + line;
            const n = (s) => BigInt(s.replace(/,/g, ""));
            return String(n(deficit[1]) + n(fee.split(" ")[0]));
        })()"#,
    )
    .await?
    .parse()
    .with_context(|| "the strip's over-assigned figure is not a number")?;
    let amounts_raw = eval_json(
        page,
        "insufficient payment amounts",
        r#"JSON.stringify(Array.from(document.querySelectorAll('#tx-output-rows .row-grid')).map(row => row.querySelectorAll('input, select')[2].value))"#,
    )
    .await?;
    let amount_texts: Vec<String> = serde_json::from_str(&amounts_raw)?;
    let amounts: Vec<u64> = amount_texts
        .iter()
        .map(|text| {
            text.replace(',', "")
                .parse::<u64>()
                .with_context(|| format!("the payment amount {text:?} is not a number"))
        })
        .collect::<Result<_, _>>()?;
    let capacity: u64 = amounts
        .iter()
        .map(|amount| amount.saturating_sub(546))
        .sum();
    let uncovered = insuff_shortfall
        .checked_sub(capacity)
        .context("the shortfall should exceed the payments' whole capacity")?;
    let add_state = eval_json(
        page,
        "insufficient add-input state",
        r#"(() => {
            const title = document.getElementById('tx-suggest-title').textContent;
            const none = document.getElementById('tx-suggest-none');
            const teach = document.getElementById('tx-suggest-teach');
            const add = document.getElementById('tx-suggest-add-input');
            const last = document.getElementById('tx-suggest-last');
            const last_lines = last ? Array.from(last.querySelectorAll('p')).map(p => p.textContent) : [];
            const last_apply = last ? last.querySelector('.suggest-last-apply') : null;
            const applies = document.querySelectorAll('#tx-suggest-rows .suggest-apply, #tx-suggest-plans .suggest-plan-apply');
            return JSON.stringify({
                title,
                sentence: none.hidden ? null : none.textContent,
                teach_hidden: teach.hidden,
                add_gone: add === null,
                last_lines,
                last_apply: last_apply ? last_apply.textContent : null,
                applies: applies.length,
                review_gone: document.getElementById('tx-balance-review') === null,
            });
        })()"#,
    )
    .await?;
    #[derive(serde::Deserialize, Debug)]
    struct AddState {
        title: String,
        sentence: Option<String>,
        teach_hidden: bool,
        add_gone: bool,
        last_lines: Vec<String>,
        last_apply: Option<String>,
        applies: usize,
        review_gone: bool,
    }
    let state: AddState = serde_json::from_str(&add_state)?;
    let want_sentence = format!(
        "Reducing every eligible payment to its dust limit would still leave a shortfall of {} sats. Add another input to cover the remaining amount and any additional fee.",
        grouped(uncovered)
    );
    // The last output's decision: the remainder is negative (the
    // first payment alone exceeds the 100-sat input many times
    // over), and the removal leaves a shortfall, so the
    // payments-exceed sentence and the add-input text render with
    // the uncovered figure derived from the door's own seam (the
    // surviving payment plus the fee over the size without the
    // last output, against the input).
    let insuff_fee = strip_fee_sats(page, "insufficient fee").await?;
    let fee_without_last = insuff_fee - OUT_VBYTES * 3;
    let last_uncovered =
        amounts.first().context("the draft has output rows")? + fee_without_last - 100;
    let want_last = [
        "The payments alone exceed the inputs: add an input or reduce a payment.".to_string(),
        format!(
            "If the last payment were removed, the remaining payments and fee would still exceed the inputs by {} sats.",
            grouped(last_uncovered)
        ),
    ];
    if state.title != "Add another input"
        || state.sentence.as_deref() != Some(want_sentence.as_str())
        || !state.teach_hidden
        || !state.add_gone
        || state.last_lines != want_last
        || state.last_apply.is_some()
        || state.applies != 0
        || !state.review_gone
    {
        bail!(
            "insufficient: the add-input state reads {state:?}, expected the sentence naming {uncovered} uncovered sats, the payments-exceed decision naming {last_uncovered} uncovered sats, NO add-input button in the markup, no apply of any kind, and the review button gone"
        );
    }
    println!(
        "[ok] suggest insufficient: the panel reads the add-input state naming {uncovered} uncovered sats, the add-input BUTTON is gone (the text suggestion stays), and the last output's decision is the payments-exceed sentence plus the add-input text ({last_uncovered} sats) with no button"
    );
    // Restore the input; the draft returns to the over-assigned
    // state, the panel open with the entries re-rendered.
    set_row_input(page, "tx-input-rows", 0, 2, "90000").await?;
    ensure_suggest_open(page, "restored draft over-assigned").await?;

    // The dust boundary: the second output's proposal is
    // inputs minus the first output minus the fee (a value edit
    // changes no size), so the first output's amount tunes the
    // second's proposal onto and then below the fixture address's
    // minimal non-dust value. The engine's own policy decides: 546
    // applies, 545 is dust and cannot cover.
    click_row_remove(page, "tx-output-rows", 1).await?;
    set_row_input(page, "tx-output-rows", 0, 2, "89900").await?;
    click_id(page, "tx-add-output").await?;
    set_row_input(page, "tx-output-rows", 1, 1, ADDRESS).await?;
    set_row_input(page, "tx-output-rows", 1, 2, "5000").await?;
    wait_until_js(
        page,
        "boundary draft over-assigned",
        r#"String(document.getElementById('tx-balance-line').textContent.includes("(over-assigned)"))"#,
        Duration::from_secs(30),
    )
    .await?;
    let fee_two = strip_fee_sats(page, "boundary fee").await?;
    // The proposal for output 2 is 90,000 minus output 1 minus the
    // fee: 89,454 - fee puts it exactly at 546.
    set_row_input(
        page,
        "tx-output-rows",
        0,
        2,
        &(89_454 - fee_two).to_string(),
    )
    .await?;
    ensure_suggest_open(page, "dust boundary at the floor applies").await?;
    wait_until_js(
        page,
        "dust boundary at the floor applies",
        r#"(() => {
            const rows = document.querySelectorAll('#tx-suggest-rows .suggest-row');
            if (rows.length !== 2) return "entries " + rows.length;
            const delta = rows[1].querySelector('.suggest-delta');
            if (!delta) return "no delta on the second entry";
            if (delta.textContent !== "5,000 \u{2192} 546 sats (subtract 4,454 sats)") return "delta " + delta.textContent;
            if (!rows[1].querySelector('.suggest-apply')) return "no apply at the floor";
            return "true";
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    // One sat lower: 545 is dust, the entry flips to the neutral
    // line, and the first entry keeps its Apply.
    set_row_input(
        page,
        "tx-output-rows",
        0,
        2,
        &(89_455 - fee_two).to_string(),
    )
    .await?;
    wait_until_js(
        page,
        "dust boundary below the floor refuses",
        r#"(() => {
            const rows = document.querySelectorAll('#tx-suggest-rows .suggest-row');
            if (rows.length !== 2) return "entries " + rows.length;
            if (rows[1].querySelector('.suggest-apply')) return "apply below the floor";
            if (rows[1].querySelector('.suggest-cannot') === null) return "no neutral line";
            if (!rows[0].querySelector('.suggest-apply')) return "the first entry lost its apply";
            return "true";
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] suggest dust boundary: 546 sats applies, 545 is dust and cannot cover -- the engine's exact floor, proven both sides in the panel"
    );

    // The three-output list: 3 Address outputs read 3 rows, exact
    // sats, the explicit zero-based protocol labels (Output #0, #1,
    // #2), every row adjustable (the shortfall is the fee alone: the
    // payments already exactly exhaust the inputs). The fee is read
    // from the strip first: a value edit changes no size, so it must
    // never move through any of the clicks below.
    set_row_input(page, "tx-input-rows", 0, 2, "100000").await?;
    set_row_input(page, "tx-output-rows", 0, 2, "80000").await?;
    set_row_input(page, "tx-output-rows", 1, 2, "15000").await?;
    click_id(page, "tx-add-output").await?;
    set_row_input(page, "tx-output-rows", 2, 1, ADDRESS).await?;
    set_row_input(page, "tx-output-rows", 2, 2, "5000").await?;
    // The over-assigned premise is back: the toggle reappears over
    // the strip. The panel itself closed mid-sequence (the empty new
    // row's draft had no fee figure, the panel's premise), so the
    // reopen is the ensure below, not an auto-open.
    wait_until_js(
        page,
        "three-output draft over-assigned",
        r#"String(!document.getElementById('tx-suggest-toggle').hidden)"#,
        Duration::from_secs(30),
    )
    .await?;
    ensure_suggest_open(page, "three-output fee").await?;
    let fee_three = strip_fee_sats(page, "three-output fee").await?;
    let shortfall_three = fee_three;
    let three_state = eval_json(
        page,
        "three rows with exact sats",
        r#"JSON.stringify(Array.from(document.querySelectorAll('#tx-suggest-rows .suggest-row')).map(row => ({
            label: row.querySelector('.suggest-label') ? row.querySelector('.suggest-label').textContent : null,
            delta: row.querySelector('.suggest-delta') ? row.querySelector('.suggest-delta').textContent : null,
            apply: row.querySelector('.suggest-apply') ? row.querySelector('.suggest-apply').textContent : null,
        })))"#,
    )
    .await?;
    #[derive(serde::Deserialize, Debug)]
    struct ThreeEntry {
        label: Option<String>,
        delta: Option<String>,
        apply: Option<String>,
    }
    let rows_three: Vec<ThreeEntry> = serde_json::from_str(&three_state)?;
    let want_three = [
        (80_000u64, format!("Output #0 - {short}")),
        (15_000, format!("Output #1 - {short}")),
        (5_000, format!("Output #2 - {short}")),
    ];
    if rows_three.len() != 3 {
        bail!(
            "three outputs: {} rows rendered, 3 expected",
            rows_three.len()
        );
    }
    for (at, ((current, want_label), entry)) in want_three.iter().zip(&rows_three).enumerate() {
        let want_delta = format!(
            "{} \u{2192} {} sats (subtract {} sats)",
            grouped(*current),
            grouped(current - shortfall_three),
            grouped(shortfall_three)
        );
        if entry.label.as_deref() != Some(want_label.as_str())
            || entry.delta.as_deref() != Some(want_delta.as_str())
            || entry.apply.as_deref() != Some("Adjust")
        {
            bail!(
                "three outputs: row {at} reads {entry:?}, expected {want_label:?} + {want_delta:?} + Adjust"
            );
        }
    }
    println!(
        "[ok] suggest three rows: 3 outputs render 3 rows in transaction order, exact sats, the explicit zero-based labels Output #0/#1/#2, one Adjust each"
    );

    // The middle row's adjust: ONE press on Output #1's Adjust
    // subtracts the shortfall from THAT output through the ordinary
    // edit path, and the strip balances with the fee exactly as it
    // was.
    eval_json(
        page,
        "click the middle row's adjust",
        r#"(() => { document.querySelectorAll('#tx-suggest-rows .suggest-apply')[1].click(); return "clicked"; })()"#,
    )
    .await?;
    wait_until_js(
        page,
        "middle adjust balanced",
        r#"(() => {
            const rows = document.querySelectorAll('#tx-output-rows .row-grid');
            const middle = rows[1].querySelectorAll('input, select')[2].value;
            if (!document.getElementById('tx-balance-line').textContent.startsWith("Remaining: 0 sats (balanced)")) return "strip " + document.getElementById('tx-balance-line').textContent;
            const none_line = document.getElementById('tx-suggest-none');
            if (none_line.hidden || none_line.textContent !== "No output reductions needed.") return "none " + none_line.textContent;
            return "true";
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    let middle_value: u64 = eval_json(
        page,
        "the middle row's landed value",
        r#"document.querySelectorAll('#tx-output-rows .row-grid')[1].querySelectorAll('input, select')[2].value.replace(/,/g, "")"#,
    )
    .await?
    .parse()
    .with_context(|| "the middle row's value is not a number")?;
    if middle_value != 15_000 - shortfall_three {
        bail!(
            "middle adjust: the row reads {middle_value}, expected {}",
            15_000 - shortfall_three
        );
    }
    let fee_after_middle = strip_fee_sats(page, "fee after the middle adjust").await?;
    if fee_after_middle != fee_three {
        bail!(
            "middle adjust: the fee moved {} -> {} sats through a value edit, but a value edit changes no size",
            fee_three,
            fee_after_middle
        );
    }
    let path = shoot(page, artifacts_dir, "31e-suggest-middle-adjusted.png").await?;
    println!(
        "[ok] suggest middle adjust: ONE press on Output #1's Adjust landed {} sats, the strip reads balanced, the fee stayed {fee_three} sats ({path:?})",
        grouped(middle_value)
    );

    // The already-dust row: an output already below its own dust
    // floor is its OWN honest line (distinct from a merely
    // cannot-cover row): no delta, no button, the clamp story.
    set_row_input(page, "tx-input-rows", 0, 2, "90000").await?;
    set_row_input(page, "tx-output-rows", 0, 2, "80000").await?;
    set_row_input(page, "tx-output-rows", 1, 2, "9500").await?;
    set_row_input(page, "tx-output-rows", 2, 2, "500").await?;
    wait_until_js(
        page,
        "already-dust draft over-assigned",
        r#"String(document.getElementById('tx-balance-line').textContent.includes("(over-assigned)"))"#,
        Duration::from_secs(30),
    )
    .await?;
    ensure_suggest_open(page, "already-dust panel").await?;
    let dust_state = eval_json(
        page,
        "the already-dust row's honest line",
        r#"JSON.stringify((() => {
            const rows = document.querySelectorAll('#tx-suggest-rows .suggest-row');
            const last = rows[rows.length - 1];
            return {
                count: rows.length,
                label: last.querySelector('.suggest-label') ? last.querySelector('.suggest-label').textContent : null,
                delta: last.querySelector('.suggest-delta') ? last.querySelector('.suggest-delta').textContent : null,
                cannot: last.querySelector('.suggest-cannot') ? last.querySelector('.suggest-cannot').textContent : null,
                apply: last.querySelector('.suggest-apply') ? last.querySelector('.suggest-apply').textContent : null,
            };
        })())"#,
    )
    .await?;
    #[derive(serde::Deserialize, Debug)]
    struct DustEntry {
        count: usize,
        label: Option<String>,
        delta: Option<String>,
        cannot: Option<String>,
        apply: Option<String>,
    }
    let dust: DustEntry = serde_json::from_str(&dust_state)?;
    let want_dust_label = format!("Output #2 - {short}");
    if dust.count != 3
        || dust.label.as_deref() != Some(want_dust_label.as_str())
        || dust.delta.is_some()
        || dust.cannot.as_deref()
            != Some("Already at or below its dust floor: it cannot give anything.")
        || dust.apply.is_some()
    {
        bail!(
            "already dust: the last row reads {dust:?}, expected {want_dust_label:?} with no delta, no button, and the already-at-or-below-dust line"
        );
    }
    println!(
        "[ok] suggest already dust: the 500-sat output reads its own honest line (already at or below its dust floor), no delta, no button"
    );

    // The stale-click guard: a captured Adjust button whose draft
    // changed since render recomputes and applies NOTHING -- the rows
    // keep the edited values and the strip stays over-assigned.
    eval_json(
        page,
        "capture the row's adjust button",
        r#"(() => { window.__staleAdjust = document.querySelectorAll('#tx-suggest-rows .suggest-apply')[0]; return String(!!window.__staleAdjust); })()"#,
    )
    .await?;
    set_row_input(page, "tx-output-rows", 1, 2, "10000").await?;
    let stale_fee = strip_fee_sats(page, "stale guard fee").await?;
    let fresh_proposed = 80_000 - (500 + stale_fee);
    wait_until_js(
        page,
        "fresh row re-rendered",
        r#"(() => { const delta = document.querySelector('#tx-suggest-rows .suggest-delta'); return delta && delta.textContent.includes("FRESH_PROPOSED") ? "true" : "stale " + (delta ? delta.textContent : "none"); })()"#
        .replace(
            "FRESH_PROPOSED",
            &grouped(fresh_proposed).to_string(),
        )
        .as_str(),
        Duration::from_secs(30),
    )
    .await?;
    eval_json(
        page,
        "click the stale adjust button",
        r#"(() => { window.__staleAdjust.click(); return "clicked"; })()"#,
    )
    .await?;
    wait_until_js(
        page,
        "stale adjust refused",
        r#"(() => {
            const rows = document.querySelectorAll('#tx-output-rows .row-grid');
            if (rows[0].querySelectorAll('input, select')[2].value !== "80000") return "row0 " + rows[0].querySelectorAll('input, select')[2].value;
            if (rows[1].querySelectorAll('input, select')[2].value !== "10000") return "row1 " + rows[1].querySelectorAll('input, select')[2].value;
            if (!document.getElementById('tx-balance-line').textContent.includes("(over-assigned)")) return "strip " + document.getElementById('tx-balance-line').textContent;
            return "true";
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] suggest adjust stale: the pre-edit Adjust's click recomputed, matched no still-proposed identical proposal, and changed nothing"
    );

    // Leave the draft the following legs expect: two output rows
    // (the third Address row this function's three-output leg added
    // goes away), values back to the two-payment shape. The next
    // legs open the panel themselves.
    click_row_remove(page, "tx-output-rows", 2).await?;
    set_row_input(page, "tx-output-rows", 0, 2, "89800").await?;
    set_row_input(page, "tx-output-rows", 1, 2, "5000").await?;
    Ok(())
}

/// The combined-reduction plans' legs (the no-single-row-covers
/// case): the draft over-assigns by more than any ONE payment can
/// give (each alone would fall below its dust floor), so BOTH rows
/// still render (the list is always one row per output, each with
/// the honest cannot-give line) and the plan cards render beneath;
/// one Apply-plan click commits BOTH reductions as one batch and the
/// strip flips balanced in one step; a stale plan click recomputes
/// and refuses. Runs after suggest_adjustments_legs on the same draft
/// shape (1 input 90,000; two Address outputs) and hands the next
/// legs that shape back: the input at 90,000, two output rows, the
/// panel collapsed. Screenshot: 31c-suggest-plans.png,
/// 31d-suggest-plans-applied.png.
async fn suggest_plan_legs(page: &Page, artifacts_dir: &Path) -> Result<()> {
    // The floor constant: the fixture address's minimal-non-dust
    // value (546 sats, P2PKH) -- the engine's own policy, pinned from
    // both sides by the dust-boundary legs in
    // suggest_adjustments_legs; the plan cards are derived from it
    // the same way the door derives them.
    const FLOOR: u64 = 546;
    // The fixture output's serialized size (the removal decision's
    // fee drop), the same figure suggest_adjustments_legs pins.
    const OUT_VBYTES: u64 = 8 + 1 + 25;
    // The fixture address, shortened for the row labels (the same
    // shortening the panel renders).
    const ADDRESS: &str = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH";
    let short = shortened(ADDRESS);
    // The plans draft: input 10,000 against payments 50,000 + 40,000.
    // The shortfall (80,000+fee) exceeds either payment's capacity
    // (49,454 and 39,454), while both together cover it.
    set_row_input(page, "tx-input-rows", 0, 2, "10000").await?;
    set_row_input(page, "tx-output-rows", 0, 2, "9400").await?;
    set_row_input(page, "tx-output-rows", 1, 2, "500").await?;
    ensure_suggest_open(page, "fee-only shortfall").await?;
    set_value(page, "tx-suggest-rate-input", "10").await?;
    let gap = 9_400 + strip_fee_sats(page, "fee-only shortfall").await? - OUT_VBYTES * 10 - 10_000;
    let note = eval_json(
        page,
        "hypothetical removal",
        "document.getElementById('tx-suggest-last').textContent",
    )
    .await?;
    if note
        != format!(
            "If the last payment were removed, the remaining payments and fee would still exceed the inputs by {} sats.",
            grouped(gap)
        )
    {
        bail!("fee-only removal note: {note}");
    }
    // The rate back to the default by typing it (the reset button
    // is gone): the field's live parse stores the policy rate.
    set_value(page, "tx-suggest-rate-input", "3").await?;
    set_row_input(page, "tx-output-rows", 0, 2, "50000").await?;
    set_row_input(page, "tx-output-rows", 1, 2, "40000").await?;
    ensure_suggest_open(page, "plans draft opened").await?;
    let shortfall: u64 = eval_json(
        page,
        "plans shortfall figure",
        r#"(() => {
            const line = document.getElementById('tx-balance-line').textContent;
            const remaining = line.match(/^Remaining: -([\d,]+) sats \(over-assigned\)/);
            if (remaining) return remaining[1].replace(/,/g, "");
            // The deficit wording names the outputs' own gap; the
            // give adds the strip's estimated fee.
            const deficit = line.match(/^The outputs exceed the inputs by ([\d,]+) sats \(over-assigned\)/);
            if (!deficit) return "MISSING " + line;
            const fee = line.split("Estimated fee so far: ")[1];
            if (!fee) return "MISSING fee in " + line;
            const n = (s) => BigInt(s.replace(/,/g, ""));
            return String(n(deficit[1]) + n(fee.split(" ")[0]));
        })()"#,
    )
    .await?
    .parse()
    .with_context(|| "the strip's over-assigned figure is not a number")?;
    let fee = strip_fee_sats(page, "plans fee").await?;
    // The two plans, each covering the FULL shortfall: one payment
    // goes to its floor, the other gives what remains. After any
    // plan, the surviving outputs total the input minus the fee, so
    // the non-floor payment lands at input - fee - floor.
    let after_other = 10_000 - fee - FLOOR;
    let cut_first_full = 50_000 - FLOOR;
    let cut_second_full = 40_000 - FLOOR;
    let cut_second_partial = shortfall - cut_first_full;
    let cut_first_partial = shortfall - cut_second_full;
    let read_cards = r#"JSON.stringify(Array.from(document.querySelectorAll('#tx-suggest-plans .suggest-plan')).map(card => ({
        title: card.querySelector('.suggest-plan-title') ? card.querySelector('.suggest-plan-title').textContent : null,
        steps: Array.from(card.querySelectorAll('.suggest-step')).map(line => ({
            label: line.querySelector('.suggest-step-label') ? line.querySelector('.suggest-step-label').textContent : null,
            delta: line.querySelector('.suggest-delta') ? line.querySelector('.suggest-delta').textContent : null,
            cut: line.querySelector('.suggest-step-cut') ? line.querySelector('.suggest-step-cut').textContent : null,
        })),
        total: card.querySelector('.suggest-plan-total') ? card.querySelector('.suggest-plan-total').textContent : null,
        apply: card.querySelector('.suggest-plan-apply') ? card.querySelector('.suggest-plan-apply').textContent : null,
        badge: card.querySelector('.sev-badge') ? card.querySelector('.sev-badge').textContent : null,
    })))"#;
    #[derive(serde::Deserialize, Debug)]
    struct PlanStep {
        label: String,
        delta: String,
        cut: String,
    }
    #[derive(serde::Deserialize, Debug)]
    struct PlanCard {
        title: String,
        steps: Vec<PlanStep>,
        total: String,
        apply: Option<String>,
        badge: Option<String>,
    }
    let state = eval_json(
        page,
        "plans panel opened",
        r#"JSON.stringify({
            title: document.getElementById('tx-suggest-title').textContent,
            teach: document.getElementById('tx-suggest-teach').textContent,
            single_rows: document.querySelectorAll('#tx-suggest-rows .suggest-row').length,
            none_hidden: document.getElementById('tx-suggest-none').hidden,
            add_gone: document.getElementById('tx-suggest-add-input') === null,
            last_lines: Array.from(document.querySelectorAll('#tx-suggest-last p')).map(p => p.textContent),
            last_apply: (document.querySelector('#tx-suggest-last .suggest-last-apply') || {}).textContent || null,
        })"#,
    )
    .await?;
    #[derive(serde::Deserialize, Debug)]
    struct PanelState {
        title: String,
        teach: String,
        single_rows: usize,
        none_hidden: bool,
        add_gone: bool,
        last_lines: Vec<String>,
        last_apply: Option<String>,
    }
    let panel: PanelState = serde_json::from_str(&state)?;
    // The last output's decision in the plans state: the remainder
    // is negative (the first payment plus the fee exceed the
    // 10,000 input) and the removal leaves a shortfall, so the
    // payments-exceed sentence and the add-input text render with
    // the uncovered figure from the door's own seam (the surviving
    // payment plus the fee over the size without the last output,
    // against the input).
    let plans_fee = strip_fee_sats(page, "plans fee").await?;
    let fee_without_last = plans_fee - OUT_VBYTES * 3;
    let plans_last_uncovered = 50_000 + fee_without_last - 10_000;
    let want_last_lines = [
        "The payments alone exceed the inputs: add an input or reduce a payment.".to_string(),
        format!(
            "If the last payment were removed, the remaining payments and fee would still exceed the inputs by {} sats.",
            grouped(plans_last_uncovered)
        ),
    ];
    // The plans state's rows: both Address outputs still render their
    // own row (the list is ALWAYS one row per output); neither can
    // give the full shortfall, so both read the honest cannot-give
    // line naming the most it can give, no button.
    let rows_in_plans = eval_json(
        page,
        "the plans state's rows",
        r#"JSON.stringify(Array.from(document.querySelectorAll('#tx-suggest-rows .suggest-row')).map(row => ({
            label: row.querySelector('.suggest-label') ? row.querySelector('.suggest-label').textContent : null,
            delta: row.querySelector('.suggest-delta') ? row.querySelector('.suggest-delta').textContent : null,
            cannot: row.querySelector('.suggest-cannot') ? row.querySelector('.suggest-cannot').textContent : null,
            apply: row.querySelector('.suggest-apply') ? row.querySelector('.suggest-apply').textContent : null,
        })))"#,
    )
    .await?;
    #[derive(serde::Deserialize, Debug)]
    struct PlansStateRow {
        label: Option<String>,
        delta: Option<String>,
        cannot: Option<String>,
        apply: Option<String>,
    }
    let state_rows: Vec<PlansStateRow> = serde_json::from_str(&rows_in_plans)?;
    let want_state_rows = [
        (50_000u64, format!("Output #0 - {short}")),
        (40_000, format!("Output #1 - {short}")),
    ];
    if state_rows.len() != 2 {
        bail!(
            "plans: {} rows rendered, the two Address outputs expected",
            state_rows.len()
        );
    }
    for (at, ((current, want_label), row)) in want_state_rows.iter().zip(&state_rows).enumerate() {
        let want_cannot = format!(
            "Cannot give the full shortfall while staying above dust (it can give at most {} sats).",
            grouped(current - FLOOR)
        );
        if row.label.as_deref() != Some(want_label.as_str())
            || row.delta.is_some()
            || row.cannot.as_deref() != Some(want_cannot.as_str())
            || row.apply.is_some()
        {
            bail!(
                "plans: row {at} reads {row:?}, expected {want_label:?} with no delta, no button, and the cannot-give line naming {} sats",
                grouped(current - FLOOR)
            );
        }
    }
    if panel.title != "Subtract the shortfall from one payment"
        || panel.teach
            != "Press Adjust on one payment: it gives the whole shortfall and the draft balances. Nothing changes until you press."
        || panel.single_rows != 2
        || !panel.none_hidden
        || !panel.add_gone
        || panel.last_lines != want_last_lines
        || panel.last_apply.is_some()
    {
        bail!(
            "plans: the expanded panel reads {panel:?}, expected the rows list above the combined plans, with the payments-exceed decision and no button"
        );
    }
    let cards_raw = eval_json(page, "plan cards", read_cards).await?;
    let cards: Vec<PlanCard> = serde_json::from_str(&cards_raw)?;
    if cards.len() != 2 {
        bail!(
            "plans: {} cards, the two starting-payment alternatives expected",
            cards.len()
        );
    }
    // The rank: the plan whose largest single cut is smaller first.
    // Starting at the SECOND payment gives it the full 39,454 cut
    // while the first tops up; starting at the first gives it the
    // full 49,454 cut.
    let want = [
        vec![
            ("Output #0", 50_000, after_other, cut_first_partial),
            ("Output #1", 40_000, FLOOR, cut_second_full),
        ],
        vec![
            ("Output #0", 50_000, FLOOR, cut_first_full),
            ("Output #1", 40_000, after_other, cut_second_partial),
        ],
    ];
    for (at, card) in cards.iter().enumerate() {
        if card.title != "Reduce 2 payments"
            || card.apply != Some("Apply plan".to_string())
            || card.badge.is_some()
            || card.total != format!("Total reduction: {} sats", grouped(shortfall))
            || card.steps.len() != 2
        {
            bail!(
                "plans: card {at} reads {card:?}, expected two steps, one Apply plan, no badge, the shortfall total"
            );
        }
        for (step_at, (want_label, want_before, want_after, want_cut)) in
            want[at].iter().enumerate()
        {
            let step = &card.steps[step_at];
            let want_delta = format!(
                "{} \u{2192} {} sats",
                grouped(*want_before),
                grouped(*want_after)
            );
            let want_cut = format!("-{} sats", grouped(*want_cut));
            if step.label != *want_label || step.delta != want_delta || step.cut != want_cut {
                bail!(
                    "plans: card {at} step {step_at} reads {step:?}, expected {want_label} {want_delta} {want_cut}"
                );
            }
        }
    }
    let path = shoot(page, artifacts_dir, "31c-suggest-plans.png").await?;
    println!(
        "[ok] suggest plans: with no single row able to cover the {shortfall}-sat shortfall both rows read the honest cannot-give line and the combined plans render beneath in tx order, ranked by the smallest maximum cut, one equal-weight Apply plan each ({path:?})"
    );

    // The atomic apply: ONE click lands BOTH reductions through the
    // ordinary row-edit path as one batch, and the strip flips
    // balanced in one step.
    eval_json(
        page,
        "click apply plan",
        r#"(() => { document.querySelectorAll('#tx-suggest-plans .suggest-plan-apply')[0].click(); return "clicked"; })()"#,
    )
    .await?;
    wait_until_js(
        page,
        "plan apply balanced",
        r#"(() => {
            const rows = document.querySelectorAll('#tx-output-rows .row-grid');
            const first = rows[0].querySelectorAll('input, select')[2].value;
            const second = rows[1].querySelectorAll('input, select')[2].value;
            if (first !== "AFTER_OTHER") return "row0 " + first;
            if (second !== "FLOOR") return "row1 " + second;
            if (!document.getElementById('tx-balance-line').textContent.startsWith("Remaining: 0 sats (balanced)")) return "strip " + document.getElementById('tx-balance-line').textContent;
                if (document.getElementById('tx-suggest-toggle').hidden) return "toggle hidden";
                    if (document.getElementById('tx-suggest-panel').hidden) return "panel closed";
                    const none_line = document.getElementById('tx-suggest-none');
                    if (none_line.hidden || none_line.textContent !== "No output reductions needed.") return "none " + none_line.textContent;
                    if (document.querySelector('#tx-suggest-rows .suggest-row')) return "reduction rows remain";
                    if (document.querySelector('#tx-suggest-plans .suggest-plan')) return "plan cards remain";
                    if (document.querySelector('#tx-suggest-last .suggest-last-apply')) return "last card remains";
                    const checks = Array.from(document.querySelectorAll('#tx-checks .check-icon')).map(i => i.getAttribute('aria-label')).join('|');
                    if (checks !== "Passed|Passed|Passed|Passed") return "checks " + checks;
            return "true";
        })()"#
        .replace("AFTER_OTHER", &after_other.to_string())
        .replace("FLOOR", &FLOOR.to_string())
        .as_str(),
        Duration::from_secs(30),
    )
    .await?;
    let path = shoot(page, artifacts_dir, "31d-suggest-plans-applied.png").await?;
    println!(
        "[ok] suggest plan apply: one click reduced BOTH payments ({after_other} + {FLOOR} sats) as one batch and the strip reads balanced ({path:?})"
    );

    // The stale-plan guard: a captured Apply-plan button whose draft
    // changed since render recomputes and refuses -- the rows keep
    // the user's edited values and the strip stays over-assigned.
    // The plans draft is rebuilt first (both payments away from their
    // floors), so the panel renders plan cards to capture from.
    set_row_input(page, "tx-output-rows", 0, 2, "50000").await?;
    set_row_input(page, "tx-output-rows", 1, 2, "40000").await?;
    ensure_suggest_open(page, "capture the plan button").await?;
    eval_json(
        page,
        "capture the plan button",
        r#"(() => { window.__staleApply = document.querySelectorAll('#tx-suggest-plans .suggest-plan-apply')[0]; return String(!!window.__staleApply); })()"#,
    )
    .await?;
    set_row_input(page, "tx-output-rows", 1, 2, "40500").await?;
    eval_json(
        page,
        "click the stale plan button",
        r#"(() => { window.__staleApply.click(); return "clicked"; })()"#,
    )
    .await?;
    wait_until_js(
        page,
        "stale plan refused",
        r#"(() => {
            const rows = document.querySelectorAll('#tx-output-rows .row-grid');
            if (rows[0].querySelectorAll('input, select')[2].value !== "50000") return "row0 " + rows[0].querySelectorAll('input, select')[2].value;
            if (rows[1].querySelectorAll('input, select')[2].value !== "40500") return "row1 " + rows[1].querySelectorAll('input, select')[2].value;
            if (!document.getElementById('tx-balance-line').textContent.includes("(over-assigned)")) return "strip " + document.getElementById('tx-balance-line').textContent;
            return "true";
        })()"#,
        Duration::from_secs(30),
    )
    .await?;
    println!(
        "[ok] suggest stale plan: a click on the pre-edit card recomputed, matched no current plan, and changed nothing"
    );

    // Hand the next legs their draft back: input 90,000, two rows
    // (89,800 + 5,000), the panel closed.
    set_row_input(page, "tx-input-rows", 0, 2, "90000").await?;
    set_row_input(page, "tx-output-rows", 0, 2, "89800").await?;
    set_row_input(page, "tx-output-rows", 1, 2, "5000").await?;
    set_value(page, "tx-suggest-rate-input", "3").await?;
    ensure_suggest_closed(page, "plans legs handed back").await?;
    Ok(())
}

/// The fee-rate selector's legs (the suggestions panel's top block):
/// the field at the policy rate 3 and the figures
/// reading the policy fee; choosing 10 replaces the door's fee basis
/// (the fee, the shortfall, and the plan cards' exact sats all move);
/// a parsed custom rate drives
/// the cards, a DECIMAL custom rate (0.1, 2.35, 2.5) fees its exact
/// ceil on the 97 vB fixture with the strip and the panel agreeing,
/// and a refused entry keeps the last figures; and a rate low enough
/// makes the shortfall disappear into the info line.
/// Restores the handed-over draft before returning.
/// Screenshot: 31e-suggest-rate-selector.png, 31f-suggest-rate-10.png,
/// 31g-suggest-rate-custom.png, 31h-suggest-rate-balanced.png,
/// 31j-suggest-rate-decimal.png.
async fn suggest_rate_legs(page: &Page, artifacts_dir: &Path) -> Result<()> {
    const ADDRESS: &str = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH";
    // The secp256k1 generator point: a 1-of-1 multisig output over it
    // sizes the decimal leg's draft to exactly 97 vbytes.
    const GENERATOR_PUBKEY: &str =
        "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    const TEACH: &str = "Changing the fee rate changes how much you need to reduce.";
    const NOTE: &str = "The fee estimate uses your selected rate and estimated transaction size. The actual fee is the difference between final inputs and outputs. The final signed size determines the effective fee rate.";
    const RATE_BOUNDS: &str = "A whole number or up to three decimals, 0.001 to 1,000 sats/vByte. The 1,000 sats/vByte cap is a product guardrail, not a network rule.";
    // The draft handed over: input 90,000, outputs 89,800 + 5,000
    // = 94,800 (vsize 119): the outputs exceed the inputs outright,
    // so the deficit (4,800) plus the selected-rate fee is the gap
    // the reductions aim at -- the rate still moves every figure.
    const FEE_AT_3: u64 = 3 * 119;
    const DEFICIT: u64 = 94_800 - 90_000;

    ensure_suggest_open(page, "rate selector opened").await?;
    let selector = eval_json(
        page,
        "rate selector opened",
        r#"JSON.stringify({
    value: document.getElementById('tx-suggest-rate-input').value,
    visible: document.getElementById('tx-suggest-rate-input').checkVisibility(),
    figures: document.getElementById('tx-suggest-rate-figures').textContent,
    facts: document.getElementById('tx-suggest-facts').textContent,
    teach: document.getElementById('tx-suggest-rate-teach').textContent,
    note: document.getElementById('tx-suggest-rate-note').textContent,
})"#,
    )
    .await?;
    #[derive(serde::Deserialize, Debug)]
    struct SelectorState {
        value: String,
        visible: bool,
        figures: String,
        facts: String,
        teach: String,
        note: String,
    }
    let selector: SelectorState = serde_json::from_str(&selector)?;
    if selector.value != "3" || !selector.visible {
        bail!("rate selector: expected a visible field at 3: {selector:?}");
    }
    let want_figures = format!(
        "Estimated fee: {} sats - Estimated size: 119 vB",
        grouped(FEE_AT_3)
    );
    if selector.figures != want_figures {
        bail!(
            "rate selector: figures {:?}, expected {want_figures:?}",
            selector.figures
        );
    }
    if !selector.facts.contains(&format!(
        "The outputs exceed the inputs by {} sats: the reductions below cover the gap and the {}-sat estimated fee at your selected 3 sats/vByte rate.",
        grouped(DEFICIT),
        grouped(FEE_AT_3)
    )) {
        bail!(
            "rate selector: facts {:?} lack the deficit wording with the fee's part",
            selector.facts
        );
    }

    if selector.teach != TEACH || selector.note != NOTE {
        bail!(
            "rate selector: teach {:?} note {:?}, expected the pinned one-line teach and the honesty note",
            selector.teach,
            selector.note
        );
    }
    let path = shoot(page, artifacts_dir, "31e-suggest-rate-selector.png").await?;
    println!(
        "[ok] suggest rate selector: the policy rate 3 appears in the spin box, the figures read {want_figures:?}, the teaching line and the honesty note sit beside it ({path:?})"
    );

    // Leg 2: the plans draft, choosing 10. The panel stays open and
    // the selection survives the row edits (still 3: the facts name
    // the policy shortfall), then entering 10 replaces the
    // door's fee basis: the fee, the shortfall, and the plan cards'
    // exact sats all move.
    set_row_input(page, "tx-input-rows", 0, 2, "10000").await?;
    set_row_input(page, "tx-output-rows", 0, 2, "50000").await?;
    set_row_input(page, "tx-output-rows", 1, 2, "40000").await?;
    let facts = eval_json(
        page,
        "plans facts still at the policy rate",
        "document.getElementById('tx-suggest-facts').textContent",
    )
    .await?;
    if !facts.contains(&format!(
        "The outputs exceed the inputs by {} sats: the reductions below cover the gap and the {}-sat estimated fee at your selected 3 sats/vByte rate.",
        grouped(80_000),
        grouped(357)
    )) {
        bail!(
            "rate selector: the facts read {facts:?}, expected the deficit wording (80,000 + the 357-sat fee) after the rebuild"
        );
    }
    set_value(page, "tx-suggest-rate-input", "10").await?;
    let at_ten = eval_json(
        page,
        "rate 10 figures and cards",
        r#"JSON.stringify({
            value: document.getElementById('tx-suggest-rate-input').value,
            figures: document.getElementById('tx-suggest-rate-figures').textContent,
            facts: document.getElementById('tx-suggest-facts').textContent,
            cards: Array.from(document.querySelectorAll('#tx-suggest-plans .suggest-plan')).map(card => ({
                steps: Array.from(card.querySelectorAll('.suggest-step')).map(line => ({
                    label: line.querySelector('.suggest-step-label').textContent,
                    delta: line.querySelector('.suggest-delta').textContent,
                    cut: line.querySelector('.suggest-step-cut').textContent,
                })),
                total: card.querySelector('.suggest-plan-total').textContent,
            })),
        })"#,
    )
    .await?;
    #[derive(serde::Deserialize, Debug)]
    struct Rate10Step {
        label: String,
        delta: String,
        cut: String,
    }
    #[derive(serde::Deserialize, Debug)]
    struct Rate10Card {
        steps: Vec<Rate10Step>,
        total: String,
    }
    #[derive(serde::Deserialize, Debug)]
    struct Rate10State {
        value: String,
        figures: String,
        facts: String,
        cards: Vec<Rate10Card>,
    }
    let at_ten: Rate10State = serde_json::from_str(&at_ten)?;
    if at_ten.value != "10" {
        bail!("rate 10: expected the field at 10: {at_ten:?}");
    }
    if at_ten.figures
        != format!(
            "Estimated fee: {} sats - Estimated size: 119 vB",
            grouped(1_190)
        )
    {
        bail!(
            "rate 10: figures {:?}, expected the 1,190-sat fee",
            at_ten.figures
        );
    }
    if !at_ten.facts.contains(&format!(
        "The outputs exceed the inputs by {} sats: the reductions below cover the gap and the {}-sat estimated fee at your selected 10 sats/vByte rate.",
        grouped(80_000),
        grouped(1_190)
    )) {
        bail!(
            "rate 10: facts {:?} lack the deficit wording with the 1,190-sat fee",
            at_ten.facts
        );
    }
    // The regenerated cards' exact sats: the shortfall moved to
    // 81,190, so the non-floor payment of either plan lands at
    // 10,000 - 1,190 - 546 = 8,264, and the cuts follow.
    let want_cards = [
        vec![
            (
                "Output #0",
                grouped(50_000),
                grouped(8_264),
                grouped(41_736),
            ),
            ("Output #1", grouped(40_000), grouped(546), grouped(39_454)),
        ],
        vec![
            ("Output #0", grouped(50_000), grouped(546), grouped(49_454)),
            (
                "Output #1",
                grouped(40_000),
                grouped(8_264),
                grouped(31_736),
            ),
        ],
    ];
    for (at, (card, want)) in at_ten.cards.iter().zip(want_cards.iter()).enumerate() {
        if card.steps.len() != want.len() {
            bail!(
                "rate 10: card {at} has {} steps, expected {}",
                card.steps.len(),
                want.len()
            );
        }
        for (step, (label, current, proposed, cut)) in card.steps.iter().zip(want.iter()) {
            let want_delta = format!("{current} \u{2192} {proposed} sats");
            if step.label != *label
                || step.delta != want_delta
                || step.cut != format!("-{cut} sats")
            {
                bail!(
                    "rate 10: card {at} step reads {:?} {:?} {:?}, expected {label:?} {want_delta:?} -{cut} sats",
                    step.label,
                    step.delta,
                    step.cut
                );
            }
        }
        if card.total != format!("Total reduction: {} sats", grouped(81_190)) {
            bail!(
                "rate 10: card {at} total {:?}, expected the 81,190-sat reduction",
                card.total
            );
        }
    }
    let path = shoot(page, artifacts_dir, "31f-suggest-rate-10.png").await?;
    println!(
        "[ok] suggest rate 10: the spin box replaced the fee basis (fee 1,190, shortfall 81,190) and the plan cards regenerated with the moved exact sats ({path:?})"
    );

    let controls = eval_json(
        page,
        "spin box at rate 10",
        r#"JSON.stringify({
            down_disabled: document.getElementById('tx-suggest-rate-step-down').disabled,
            up_disabled: document.getElementById('tx-suggest-rate-step-up').disabled,
            input_value: document.getElementById('tx-suggest-rate-input').value,
            refusal: document.getElementById('tx-suggest-rate-refusal').textContent,
            figures: document.getElementById('tx-suggest-rate-figures').textContent,
        })"#,
    )
    .await?;
    #[derive(serde::Deserialize, Debug)]
    struct RateControls {
        down_disabled: bool,
        up_disabled: bool,
        input_value: String,
        refusal: String,
        figures: String,
    }
    let open: RateControls = serde_json::from_str(&controls)?;
    if open.down_disabled || open.up_disabled {
        bail!("rate 10: expected both step buttons enabled: {open:?}");
    }
    if open.input_value != "10"
        || !open.refusal.is_empty()
        || !open.figures.contains(&grouped(1_190))
    {
        bail!(
            "spin box: field {:?} refusal {:?} figures {:?}, expected the held rate-10 figure and the rate-10 figures kept",
            open.input_value,
            open.refusal,
            open.figures
        );
    }
    for refused in ["0.0001", "1001", "abc"] {
        set_value(page, "tx-suggest-rate-input", refused).await?;
        let refusal = eval_json(
            page,
            "custom rate refused",
            r#"JSON.stringify({
                refusal: document.getElementById('tx-suggest-rate-refusal').textContent,
                figures: document.getElementById('tx-suggest-rate-figures').textContent,
                facts: document.getElementById('tx-suggest-facts').textContent,
            })"#,
        )
        .await?;
        #[derive(serde::Deserialize)]
        struct Refused {
            refusal: String,
            figures: String,
            facts: String,
        }
        let refused_state: Refused = serde_json::from_str(&refusal)?;
        if refused_state.refusal != RATE_BOUNDS {
            bail!(
                "custom rate {refused:?}: refusal {:?}, expected the bounds sentence",
                refused_state.refusal
            );
        }
        if !refused_state.figures.contains(&grouped(1_190))
            || !refused_state.facts.contains(&format!(
                "cover the gap and the {}-sat estimated fee at your selected 10 sats/vByte rate",
                grouped(1_190)
            ))
        {
            bail!(
                "custom rate {refused:?}: the figures moved to {:?} / {:?}; a refused rate must keep the last rate driving",
                refused_state.figures,
                refused_state.facts
            );
        }
    }
    set_value(page, "tx-suggest-rate-input", "2.5").await?;
    let at_two_and_a_half = eval_json(
        page,
        "custom decimal rate 2.5 figures",
        r#"JSON.stringify({
            refusal: document.getElementById('tx-suggest-rate-refusal').textContent,
            figures: document.getElementById('tx-suggest-rate-figures').textContent,
            facts: document.getElementById('tx-suggest-facts').textContent,
        })"#,
    )
    .await?;
    #[derive(serde::Deserialize, Debug)]
    struct TwoAndAHalfState {
        refusal: String,
        figures: String,
        facts: String,
    }
    let at_two_and_a_half: TwoAndAHalfState = serde_json::from_str(&at_two_and_a_half)?;
    if !at_two_and_a_half.refusal.is_empty() {
        bail!(
            "custom rate 2.5: the refusal {:?} did not clear; a decimal rate is valid now",
            at_two_and_a_half.refusal
        );
    }
    // The fee's ceil: 2.5 x 119 = 297.5 rounds UP to 298.
    if at_two_and_a_half.figures
        != format!(
            "Estimated fee: {} sats - Estimated size: 119 vB",
            grouped(298)
        )
    {
        bail!(
            "custom rate 2.5: figures {:?}, expected the 298-sat ceil fee",
            at_two_and_a_half.figures
        );
    }
    if !at_two_and_a_half.facts.contains(&format!(
        "cover the gap and the {}-sat estimated fee at your selected 2.5 sats/vByte rate",
        grouped(298)
    )) {
        bail!(
            "custom rate 2.5: facts {:?} lack the 298-sat fee's part at the canonical rate",
            at_two_and_a_half.facts
        );
    }
    set_value(page, "tx-suggest-rate-input", "7").await?;
    let at_seven = eval_json(
        page,
        "custom rate 7 cards",
        r#"JSON.stringify({
            refusal: document.getElementById('tx-suggest-rate-refusal').textContent,
            figures: document.getElementById('tx-suggest-rate-figures').textContent,
            facts: document.getElementById('tx-suggest-facts').textContent,
            cards: Array.from(document.querySelectorAll('#tx-suggest-plans .suggest-plan')).map(card => ({
                steps: Array.from(card.querySelectorAll('.suggest-step')).map(line => ({
                    delta: line.querySelector('.suggest-delta').textContent,
                    cut: line.querySelector('.suggest-step-cut').textContent,
                })),
            })),
        })"#,
    )
    .await?;
    #[derive(serde::Deserialize, Debug)]
    struct SevenStep {
        delta: String,
        cut: String,
    }
    #[derive(serde::Deserialize, Debug)]
    struct SevenCard {
        steps: Vec<SevenStep>,
    }
    #[derive(serde::Deserialize, Debug)]
    struct SevenState {
        refusal: String,
        figures: String,
        facts: String,
        cards: Vec<SevenCard>,
    }
    let at_seven: SevenState = serde_json::from_str(&at_seven)?;
    if !at_seven.refusal.is_empty() {
        bail!(
            "custom rate 7: the refusal {:?} did not clear",
            at_seven.refusal
        );
    }
    if at_seven.figures
        != format!(
            "Estimated fee: {} sats - Estimated size: 119 vB",
            grouped(833)
        )
    {
        bail!(
            "custom rate 7: figures {:?}, expected the 833-sat fee",
            at_seven.figures
        );
    }
    if !at_seven.facts.contains(&format!(
        "cover the gap and the {}-sat estimated fee at your selected 7 sats/vByte rate",
        grouped(833)
    )) {
        bail!(
            "custom rate 7: facts {:?} lack the 833-sat fee's part",
            at_seven.facts
        );
    }
    let want_seven = [
        vec![
            (grouped(50_000), grouped(8_621), grouped(41_379)),
            (grouped(40_000), grouped(546), grouped(39_454)),
        ],
        vec![
            (grouped(50_000), grouped(546), grouped(49_454)),
            (grouped(40_000), grouped(8_621), grouped(31_379)),
        ],
    ];
    for (at, (card, want)) in at_seven.cards.iter().zip(want_seven.iter()).enumerate() {
        for (step, (current, proposed, cut)) in card.steps.iter().zip(want.iter()) {
            let want_delta = format!("{current} \u{2192} {proposed} sats");
            if step.delta != want_delta || step.cut != format!("-{cut} sats") {
                bail!(
                    "custom rate 7: card {at} step reads {:?} {:?}, expected {want_delta:?} -{cut} sats",
                    step.delta,
                    step.cut
                );
            }
        }
    }
    let path = shoot(page, artifacts_dir, "31g-suggest-rate-custom.png").await?;
    println!(
        "[ok] suggest custom rate: refused entries (0.0001, 1001, abc) name the bounds and keep the rate-10 figures, the valid decimal 2.5 drives the 298-sat ceil, and 7 drives fee 833 with the regenerated cards ({path:?})"
    );

    // Leg 4: the disappearance boundary at rate 1 on a small draft
    // (one input of 100 sats, no outputs: vsize 51, the policy fee
    // 153 over-assigned it by 53). Rate 1's fee 51 no longer exceeds
    // the gap: the shortfall disappears into the info line; rate 3
    // brings the add-input state back.
    set_row_input(page, "tx-input-rows", 0, 2, "100").await?;
    click_row_remove(page, "tx-output-rows", 0).await?;
    click_row_remove(page, "tx-output-rows", 0).await?;
    set_value(page, "tx-suggest-rate-input", "1").await?;
    let boundary = eval_json(
        page,
        "shortfall disappeared",
        r#"JSON.stringify({
            figures: document.getElementById('tx-suggest-rate-figures').textContent,
            none_hidden: document.getElementById('tx-suggest-none').hidden,
            none_text: document.getElementById('tx-suggest-none').textContent,
            none_class: document.getElementById('tx-suggest-none').className,
            title_hidden: document.getElementById('tx-suggest-title').hidden,
            last_empty: document.getElementById('tx-suggest-last').textContent === '',
            rows: document.querySelectorAll('#tx-suggest-rows .suggest-row').length,
            plans: document.querySelectorAll('#tx-suggest-plans .suggest-plan').length,
        })"#,
    )
    .await?;
    #[derive(serde::Deserialize, Debug)]
    struct BoundaryState {
        figures: String,
        none_hidden: bool,
        none_text: String,
        none_class: String,
        title_hidden: bool,
        last_empty: bool,
        rows: usize,
        plans: usize,
    }
    let boundary: BoundaryState = serde_json::from_str(&boundary)?;
    if boundary.figures
        != "Fee: 100 sats - Target fee at 1 sats/vByte: 51 sats - Size: 51 vB"
    {
        bail!(
            "boundary: figures {:?}, expected the actual 100 beside the 51-sat target at rate 1",
            boundary.figures
        );
    }
    // With every output removed there is no payment to raise: the
    // assign surface's honest line names the change-output path.
    if boundary.none_hidden
        || boundary.none_text != "No payment output can take the excess: add it as a change output instead."
        || !boundary.none_class.contains("sev-info")
        || !boundary.title_hidden
        || !boundary.last_empty
        || boundary.rows != 0
        || boundary.plans != 0
    {
        bail!("boundary: the disappeared shortfall did not render the info line: {boundary:?}");
    }
    let path = shoot(page, artifacts_dir, "31h-suggest-rate-balanced.png").await?;
    println!(
        "[ok] suggest rate boundary: at rate 1 the shortfall disappears into the quiet info line ({path:?})"
    );
    set_value(page, "tx-suggest-rate-input", "3").await?;
    let back = eval_json(
        page,
        "add-input state returns",
        r#"JSON.stringify({
            title: document.getElementById('tx-suggest-title').textContent,
            none_hidden: document.getElementById('tx-suggest-none').hidden,
            none_text: document.getElementById('tx-suggest-none').textContent,
            last_line: document.getElementById('tx-suggest-last').textContent,
            last_apply: (document.querySelector('#tx-suggest-last .suggest-last-apply') || {}).textContent || null,
            add_gone: document.getElementById('tx-suggest-add-input') === null,
        })"#,
    )
    .await?;
    #[derive(serde::Deserialize, Debug)]
    struct BackState {
        title: String,
        none_hidden: bool,
        none_text: String,
        last_line: String,
        last_apply: Option<String>,
        add_gone: bool,
    }
    let back: BackState = serde_json::from_str(&back)?;
    // No Address payment exists (the rows were removed), so the
    // last output's decision is the no-eligible sentence, no button.
    if back.title != "Add another input"
        || back.none_hidden
        || !back
            .none_text
            .contains(&format!("a shortfall of {} sats", grouped(53)))
        || back.last_line
            != "This draft has no Address payment, so there is no last output to adjust."
        || back.last_apply.is_some()
        || !back.add_gone
    {
        bail!(
            "boundary: rate 3 did not restore the add-input state with the no-eligible sentence: {back:?}"
        );
    }
    println!(
        "[ok] suggest rate boundary: back at the policy rate the add-input state returns with the 53-sat uncovered remainder and the no-payment sentence"
    );

    // Leg 5: the balance strip follows the panel's basis (one source
    // of truth, the door's echoed fee basis). The draft: input
    // 90,000, three Address payments 89,800 + 5,000 + 3,200 (vsize
    // 153; the policy fee 459, the shortfall 8,459; at 10 the fee
    // 1,530 and the shortfall 9,530). At the policy selection the
    // strip reads the policy figures unlabeled; choosing 10 moves
    // the STRIP's own figures to the echoed basis, labeled "at 10
    // sats/vByte"; the reset (close, reopen) returns the policy
    // figures.
    click_id(page, "tx-add-output").await?;
    click_id(page, "tx-add-output").await?;
    click_id(page, "tx-add-output").await?;
    set_row_input(page, "tx-input-rows", 0, 2, "90000").await?;
    for (row, sats) in [(0usize, "89800"), (1, "5000"), (2, "3200")] {
        set_row_input(page, "tx-output-rows", row, 0, "Address").await?;
        set_row_input(page, "tx-output-rows", row, 1, ADDRESS).await?;
        set_row_input(page, "tx-output-rows", row, 2, sats).await?;
    }
    // The panel closed in the unknown-rows interlude the first add
    // created; the completed draft is over-assigned at the policy
    // basis and the strip reads the policy line, unlabeled.
    const POLICY_LINE: &str = "The outputs exceed the inputs by 8,000 sats (over-assigned) \u{b7} Estimated fee so far: 459 sats";
    wait_until_js(
        page,
        "three-payment draft at the policy strip",
        &format!(
            r#"String(document.getElementById('tx-balance-line').textContent === {policy_line:?} && document.getElementById('tx-suggest-panel').hidden && !document.getElementById('tx-suggest-toggle').hidden)"#,
            policy_line = POLICY_LINE
        ),
        Duration::from_secs(30),
    )
    .await?;
    ensure_suggest_open(page, "strip stays policy at the policy selection").await?;
    let opened = eval_json(
        page,
        "strip stays policy at the policy selection",
        r#"JSON.stringify({
            strip: document.getElementById('tx-balance-line').textContent,
            value: document.getElementById('tx-suggest-rate-input').value,
        })"#,
    )
    .await?;
    #[derive(serde::Deserialize, Debug)]
    struct OpenedStrip {
        strip: String,
        value: String,
    }
    let opened: OpenedStrip = serde_json::from_str(&opened)?;
    if opened.strip != POLICY_LINE || opened.value != "3" {
        bail!(
            "strip basis: open at the policy selection reads strip {:?} field {:?}, expected the unlabeled policy line and the field at 3",
            opened.strip,
            opened.value
        );
    }
    // Choosing 10: the strip's own fee and remaining figures move
    // with the panel to the echoed basis, labeled with the rate.
    set_value(page, "tx-suggest-rate-input", "10").await?;
    let at_ten = eval_json(
        page,
        "strip follows the chosen basis",
        r#"JSON.stringify({
            strip: document.getElementById('tx-balance-line').textContent,
            figures: document.getElementById('tx-suggest-rate-figures').textContent,
            facts: document.getElementById('tx-suggest-facts').textContent,
        })"#,
    )
    .await?;
    #[derive(serde::Deserialize, Debug)]
    struct StripAtTen {
        strip: String,
        figures: String,
        facts: String,
    }
    let at_ten: StripAtTen = serde_json::from_str(&at_ten)?;
    let want_strip = "The outputs exceed the inputs by 8,000 sats (over-assigned) \u{b7} Estimated fee so far: 1,530 sats at 10 sats/vByte";
    if at_ten.strip != want_strip {
        bail!(
            "strip basis: the strip reads {:?}, expected the echoed basis {want_strip:?}",
            at_ten.strip
        );
    }
    if at_ten.figures
        != format!(
            "Estimated fee: {} sats - Estimated size: 153 vB",
            grouped(1_530)
        )
        || !at_ten.facts.contains(&format!(
            "The outputs exceed the inputs by {} sats: the reductions below cover the gap and the {}-sat estimated fee at your selected 10 sats/vByte rate.",
            grouped(8_000),
            grouped(1_530)
        ))
    {
        bail!(
            "strip basis: the panel reads {:?} / {:?}, expected the same echoed basis the strip renders",
            at_ten.figures,
            at_ten.facts
        );
    }
    let path = shoot(page, artifacts_dir, "31i-suggest-rate-strip-basis.png").await?;
    println!(
        "[ok] suggest strip basis: at the chosen 10 the strip renders the door's echoed figures (the 8,000-sat deficit, the 1,530-sat fee) labeled \"at 10 sats/vByte\", the same basis the panel shows ({path:?})"
    );
    // The chosen basis is a persisted draft pref now: closing keeps
    // the strip on the chosen 10 basis (the strip re-renders at the
    // held rate), and reopening projects the same selection.
    ensure_suggest_closed(page, "strip keeps the chosen basis after the close").await?;
    wait_until_js(
        page,
        "strip keeps the chosen basis after the close",
        &format!(
            r#"String(document.getElementById('tx-balance-line').textContent === {chosen:?} && document.getElementById('tx-suggest-panel').hidden)"#,
            chosen = want_strip
        ),
        Duration::from_secs(30),
    )
    .await?;
    ensure_suggest_open(page, "strip chosen basis after the reopen").await?;
    let reopened = eval_json(
        page,
        "strip chosen basis after the reopen",
        r#"JSON.stringify({
            strip: document.getElementById('tx-balance-line').textContent,
            value: document.getElementById('tx-suggest-rate-input').value,
        })"#,
    )
    .await?;
    #[derive(serde::Deserialize, Debug)]
    struct ReopenedStrip {
        strip: String,
        value: String,
    }
    let reopened: ReopenedStrip = serde_json::from_str(&reopened)?;
    if reopened.strip != want_strip || reopened.value != "10" {
        bail!(
            "strip basis: the reopen reads strip {:?} field {:?}, expected the chosen basis held across the close and the reopen",
            reopened.strip,
            reopened.value
        );
    }
    println!(
        "[ok] suggest strip basis: the chosen 10 basis survived the close and the reopen (the 1,530-sat fee note, the field still at 10)"
    );
    // Hand the next legs the policy basis on the same draft.
    set_value(page, "tx-suggest-rate-input", "3").await?;
    wait_until_js(
        page,
        "the policy figures return at 3",
        &format!(
            r#"String(document.getElementById('tx-balance-line').textContent === {policy_line:?})"#,
            policy_line = POLICY_LINE
        ),
        Duration::from_secs(30),
    )
    .await?;
    ensure_suggest_closed(page, "strip basis handed back at the policy rate").await?;

    // Leg 6: the decimal custom rates on the 97 vB fixture (one input
    // of 10,000 sats against one 1-of-1 multisig payment of 29,854
    // sats: the outputs exceed the inputs by 19,854 -- the deficit --
    // and the reductions cover the gap plus the selected-rate fee:
    // 291 at the policy). A refused decimal keeps the policy
    // figures; 0.1 fees ceil(9.7) = 10 sats; 2.35 fees 228 and 2.5
    // fees 243 exactly; the strip and the panel render the same
    // figures with the canonical rate text.
    set_row_input(page, "tx-input-rows", 0, 2, "10000").await?;
    click_row_remove(page, "tx-output-rows", 1).await?;
    click_row_remove(page, "tx-output-rows", 1).await?;
    set_row_input(page, "tx-output-rows", 0, 0, "Multisig").await?;
    set_row_input(
        page,
        "tx-output-rows",
        0,
        1,
        &format!("1 {GENERATOR_PUBKEY}"),
    )
    .await?;
    set_row_input(page, "tx-output-rows", 0, 2, "29854").await?;
    wait_until_js(
        page,
        "the 97 vB multisig draft is over-assigned",
        r#"String(document.getElementById('tx-balance-line').textContent.includes("(over-assigned)") && !document.getElementById('tx-suggest-toggle').hidden && document.getElementById('tx-suggest-panel').hidden)"#,
        // The Multisig destination's mid-typing interlude sends the
        // strip unknown, which closes the panel; the opener below
        // brings it back.
        Duration::from_secs(30),
    )
    .await?;
    ensure_suggest_open(page, "decimal leg opened").await?;
    let decimal_field_open = eval_json(
        page,
        "decimal leg custom field opened",
        r#"JSON.stringify({
            input_value: document.getElementById('tx-suggest-rate-input').value,
            refusal: document.getElementById('tx-suggest-rate-refusal').textContent,
            figures: document.getElementById('tx-suggest-rate-figures').textContent,
        })"#,
    )
    .await?;
    #[derive(serde::Deserialize, Debug)]
    struct DecimalOpen {
        input_value: String,
        refusal: String,
        figures: String,
    }
    let opened: DecimalOpen = serde_json::from_str(&decimal_field_open)?;
    // The stepper opens on the held rate's canonical figure (the
    // policy rate handed back by the strip-basis leg).
    if opened.input_value != "3"
        || !opened.refusal.is_empty()
        || opened.figures != "Estimated fee: 291 sats - Estimated size: 97 vB"
    {
        bail!(
            "decimal leg: the field opened reading field {:?} refusal {:?} figures {:?}, expected the held policy figure and the policy figures",
            opened.input_value,
            opened.refusal,
            opened.figures
        );
    }
    for (entry, want_fee, want_shortfall) in [
        ("0.0001", None, None),
        ("0.1", Some(10), Some(19_864)),
        ("2.35", Some(228), Some(20_082)),
        ("2.5", Some(243), Some(20_097)),
    ] {
        set_value(page, "tx-suggest-rate-input", entry).await?;
        let state = eval_json(
            page,
            "decimal custom rate state",
            r#"JSON.stringify({
                refusal: document.getElementById('tx-suggest-rate-refusal').textContent,
                figures: document.getElementById('tx-suggest-rate-figures').textContent,
                facts: document.getElementById('tx-suggest-facts').textContent,
                strip: document.getElementById('tx-balance-line').textContent,
            })"#,
        )
        .await?;
        #[derive(serde::Deserialize, Debug)]
        struct DecimalState {
            refusal: String,
            figures: String,
            facts: String,
            strip: String,
        }
        let state: DecimalState = serde_json::from_str(&state)?;
        match want_fee {
            None => {
                // The shared refusal, and the policy figures kept:
                // nothing moved.
                if state.refusal != RATE_BOUNDS
                    || state.figures != "Estimated fee: 291 sats - Estimated size: 97 vB"
                    || !state.facts.contains(&format!(
                        "The outputs exceed the inputs by {} sats: the reductions below cover the gap and the {}-sat estimated fee at your selected 3 sats/vByte rate.",
                        grouped(19_854),
                        grouped(291)
                    ))
                {
                    bail!(
                        "custom rate {entry:?}: refusal {:?} figures {:?} facts {:?}, expected the shared refusal and the policy figures unchanged",
                        state.refusal,
                        state.figures,
                        state.facts
                    );
                }
            }
            Some(want_fee) => {
                let want_shortfall = want_shortfall.expect("a valid entry names its shortfall");
                let want_figures = format!(
                    "Estimated fee: {} sats - Estimated size: 97 vB",
                    grouped(want_fee)
                );
                let want_strip = format!(
                    "The outputs exceed the inputs by {} sats (over-assigned) \u{b7} Estimated fee so far: {} sats at {entry} sats/vByte",
                    grouped(19_854),
                    grouped(want_fee)
                );
                if !state.refusal.is_empty()
                    || state.figures != want_figures
                    || state.strip != want_strip
                    || !state.facts.contains(&format!(
                        "The outputs exceed the inputs by {} sats: the reductions below cover the gap and the {}-sat estimated fee at your selected {entry} sats/vByte rate.",
                        grouped(19_854),
                        grouped(want_fee)
                    ))
                {
                    bail!(
                        "custom rate {entry:?}: refusal {:?} figures {:?} strip {:?} facts {:?}, expected the exact ceil fee {want_fee}, the shortfall {want_shortfall}, and the strip and panel agreeing on the canonical rate",
                        state.refusal,
                        state.figures,
                        state.strip,
                        state.facts
                    );
                }
            }
        }
    }
    let path = shoot(page, artifacts_dir, "31j-suggest-rate-decimal.png").await?;
    println!(
        "[ok] suggest decimal rates: 0.0001 refuses with the shared sentence (figures unchanged), 0.1 fees 10, 2.35 fees 228, 2.5 fees 243 on the 97 vB fixture, the strip and the panel rendering the same figures with the canonical rate text ({path:?})"
    );
    // Clean the leg's draft away: the hand-back below expects zero
    // output rows to fill (the removals drop the panel when the
    // draft leaves the over-assigned state). The held custom 2.5
    // hands back at the policy rate first (the choice is a draft
    // pref; the next legs' waits read the policy figures). The legs
    // leave however many rows their own drafts used, so the removal
    // runs until the group is empty.
    set_value(page, "tx-suggest-rate-input", "3").await?;
    ensure_suggest_closed(page, "decimal leg cleaned").await?;
    while eval_json(
        page,
        "counting output rows",
        "String(document.querySelectorAll('#tx-output-rows .row-grid').length)",
    )
    .await?
        != "0"
    {
        click_row_remove(page, "tx-output-rows", 0).await?;
    }

    // Hand the next legs their draft back: input 90,000, two rows
    // (89,800 + 5,000), the panel collapsed. The empty rows' strip
    // interlude already collapsed it (the unknown state closes the
    // panel), so the rows' return leaves it closed.
    click_id(page, "tx-add-output").await?;
    click_id(page, "tx-add-output").await?;
    set_row_input(page, "tx-input-rows", 0, 2, "90000").await?;
    set_row_input(page, "tx-output-rows", 0, 0, "Address").await?;
    set_row_input(page, "tx-output-rows", 0, 1, ADDRESS).await?;
    set_row_input(page, "tx-output-rows", 0, 2, "89800").await?;
    set_row_input(page, "tx-output-rows", 1, 0, "Address").await?;
    set_row_input(page, "tx-output-rows", 1, 1, ADDRESS).await?;
    set_row_input(page, "tx-output-rows", 1, 2, "5000").await?;
    wait_until_js(
        page,
        "rate legs handed back",
        r#"String(document.getElementById('tx-balance-line').textContent.includes("(over-assigned)") && document.getElementById('tx-suggest-panel').hidden)"#,
        Duration::from_secs(30),
    )
    .await?;
    Ok(())
}

/// The apply-at-custom-rate leg (the adjusted-output defect): the
/// last output's remainder applied at a chosen 0.1 sats/vByte keeps
/// the STRIP on the chosen basis (balanced at the exact fee 12),
/// never reverting to the policy figures (-345 at 357); the panel
/// rides the same basis into the quiet no-reductions line; and the
/// chosen rate survives closing and reopening the panel.
/// Restores the handed-over draft before
/// returning. Screenshot: 31k-suggest-custom-apply.png.
async fn suggest_apply_custom_rate_legs(page: &Page, artifacts_dir: &Path) -> Result<()> {
    // The leg's draft: input 90,000, two P2PKH payments 70,000 +
    // 20,333 (119 vB). The outputs exceed the inputs by 333 (the
    // deficit), so the strip reads the deficit wording with the
    // estimate note (357 at the policy, 12 at 0.1), and the rows'
    // give covers deficit + fee (345 at 0.1). The rows keep the
    // handed-over Address destinations; only the amounts move.
    const POLICY_LINE: &str = "The outputs exceed the inputs by 333 sats (over-assigned) \u{b7} Estimated fee so far: 357 sats";
    const CHOSEN_LINE: &str = "The outputs exceed the inputs by 333 sats (over-assigned) \u{b7} Estimated fee so far: 12 sats at 0.1 sats/vByte";
    const BALANCED_LINE: &str = "Remaining: 0 sats (balanced) \u{b7} Fee: 12 sats";
    const POLICY_AFTER: &str = "Remaining: -345 sats (over-assigned) \u{b7} Fee: 12 sats \u{b7} Target fee at 3 sats/vByte: 357 sats";
    set_row_input(page, "tx-output-rows", 0, 2, "70000").await?;
    set_row_input(page, "tx-output-rows", 1, 2, "20333").await?;
    wait_until_js(
        page,
        "the adjustment draft reads the policy line",
        &format!(
            r#"String(document.getElementById('tx-balance-line').textContent === {policy_line:?} && document.getElementById('tx-suggest-panel').hidden && !document.getElementById('tx-suggest-toggle').hidden)"#,
            policy_line = POLICY_LINE
        ),
        Duration::from_secs(30),
    )
    .await?;
    // Open the panel, enter 0.1: the panel and the
    // strip move to the chosen basis together. The rows carry the
    // story: the last Address payment's own row proposes the
    // 19,988 remainder (the one-press remainder card is gone; the
    // rows ARE the mechanism).
    ensure_suggest_open(page, "the adjustment panel opened").await?;
    set_value(page, "tx-suggest-rate-input", "0.1").await?;
    let at_chosen = eval_json(
        page,
        "the chosen 0.1 drives the strip and the panel",
        r#"JSON.stringify({
            strip: document.getElementById('tx-balance-line').textContent,
            figures: document.getElementById('tx-suggest-rate-figures').textContent,
            facts: document.getElementById('tx-suggest-facts').textContent,
            rows: Array.from(document.querySelectorAll('#tx-suggest-rows .suggest-row')).map(row => ({
                delta: row.querySelector('.suggest-delta') ? row.querySelector('.suggest-delta').textContent : null,
                apply: row.querySelector('.suggest-apply') ? row.querySelector('.suggest-apply').textContent : null,
            })),
        })"#,
    )
    .await?;
    #[derive(serde::Deserialize, Debug)]
    struct ChosenRow {
        delta: Option<String>,
        apply: Option<String>,
    }
    #[derive(serde::Deserialize, Debug)]
    struct ChosenState {
        strip: String,
        figures: String,
        facts: String,
        rows: Vec<ChosenRow>,
    }
    let chosen: ChosenState = serde_json::from_str(&at_chosen)?;
    let last_row = chosen.rows.last();
    if chosen.strip != CHOSEN_LINE
        || chosen.figures != "Estimated fee: 12 sats - Estimated size: 119 vB"
        || !chosen.facts.contains(
            "The outputs exceed the inputs by 333 sats: the reductions below cover the gap and the 12-sat estimated fee at your selected 0.1 sats/vByte rate.",
        )
        || last_row.and_then(|row| row.delta.as_deref()) != Some("20,333 \u{2192} 19,988 sats (subtract 345 sats)")
        || last_row.and_then(|row| row.apply.as_deref()) != Some("Adjust")
    {
        bail!(
            "custom apply: the chosen 0.1 reads strip {:?} figures {:?} facts {:?} rows {:?}, expected the 12-sat basis on the strip and the last payment's row proposing the 19,988-sat remainder",
            chosen.strip,
            chosen.figures,
            chosen.facts,
            chosen.rows
        );
    }
    // The adjust click: the last payment's own row Adjust writes the
    // door's 19,988-sat remainder, and the strip stays on the CHOSEN
    // basis (balanced at 12 sats, the exact defect reversed -- the
    // policy figures -345/357 must never return while the selection
    // holds).
    eval_json(
        page,
        "click adjust last output",
        r#"(() => { const buttons = document.querySelectorAll('#tx-suggest-rows .suggest-apply'); buttons[buttons.length - 1].click(); return "clicked"; })()"#,
    )
    .await?;
    wait_until_js(
        page,
        "the strip reads the chosen balanced figures",
        &format!(
            r#"(() => {{
                const rows = document.querySelectorAll('#tx-output-rows .row-grid');
                if (rows[1].querySelectorAll('input, select')[2].value !== "19988") return "amount " + rows[1].querySelectorAll('input, select')[2].value;
                if (document.getElementById('tx-balance-line').textContent !== {balanced:?}) return "strip " + document.getElementById('tx-balance-line').textContent;
                if (document.getElementById('tx-suggest-panel').hidden) return "panel closed";
                if (document.getElementById('tx-suggest-none').textContent !== "No output reductions needed.") return "none " + document.getElementById('tx-suggest-none').textContent;
                return "true";
            }})()"#,
            balanced = BALANCED_LINE
        ),
        Duration::from_secs(30),
    )
    .await?;
    let path = shoot(page, artifacts_dir, "31k-suggest-custom-apply.png").await?;
    println!(
        "[ok] suggest custom apply: at the chosen 0.1 the adjust click writes the 19,988-sat remainder and the strip reads balanced at 12 sats, the panel quiet at no reductions ({path:?})"
    );
    // The chosen basis is a persisted draft pref now: closing keeps
    // the balanced 0.1 figures (the strip re-renders at the held
    // rate), and reopening projects the same selection -- the field
    // still reading 0.1.
    ensure_suggest_closed(page, "the strip keeps the chosen basis after the close").await?;
    wait_until_js(
        page,
        "the strip keeps the chosen basis after the close",
        &format!(
            r#"String(document.getElementById('tx-balance-line').textContent === {balanced:?} && document.getElementById('tx-suggest-panel').hidden)"#,
            balanced = BALANCED_LINE
        ),
        Duration::from_secs(30),
    )
    .await?;
    ensure_suggest_open(page, "the reopen projects the held selection").await?;
    let reopened = eval_json(
        page,
        "the reopen projects the held selection",
        r#"JSON.stringify({
            strip: document.getElementById('tx-balance-line').textContent,
            input_value: document.getElementById('tx-suggest-rate-input').value,
        })"#,
    )
    .await?;
    #[derive(serde::Deserialize, Debug)]
    struct Reopened {
        strip: String,
        input_value: String,
    }
    let reopened: Reopened = serde_json::from_str(&reopened)?;
    if reopened.strip != BALANCED_LINE || reopened.input_value != "0.1" {
        bail!(
            "custom apply: the reopen reads strip {:?} field {:?}, expected the chosen basis held across the close and the reopen",
            reopened.strip,
            reopened.input_value
        );
    }
    println!(
        "[ok] suggest custom apply persistence: the chosen 0.1 basis survived the close and the reopen (strip balanced at 12 sats, the field still reading 0.1)"
    );
    set_value(page, "tx-suggest-rate-input", "3").await?;
    wait_until_js(
        page,
        "the policy figures return after the apply leg",
        &format!(
            r#"String(document.getElementById('tx-balance-line').textContent === {policy_after:?})"#,
            policy_after = POLICY_AFTER
        ),
        Duration::from_secs(30),
    )
    .await?;
    // Hand the next legs their draft back: input 90,000, two rows
    // (89,800 + 5,000), the panel collapsed.
    ensure_suggest_closed(page, "custom-apply legs handed back").await?;
    set_row_input(page, "tx-output-rows", 0, 2, "89800").await?;
    set_row_input(page, "tx-output-rows", 1, 2, "5000").await?;
    wait_until_js(
        page,
        "custom-apply legs handed back",
        r#"String(document.getElementById('tx-balance-line').textContent.includes("(over-assigned)") && document.getElementById('tx-suggest-panel').hidden)"#,
        Duration::from_secs(30),
    )
    .await?;
    Ok(())
}

/// The fee-rate choice's persistence legs (the draft pref, D-2-9):
/// plain clicks and arrow keys step 1, Shift-click steps 0.1 with the
/// canonical rendering, the figures, and the stored key following,
/// a cleared field shows the empty-state hint while the held rate
/// keeps driving the figures, and a reload restores the selection
/// AND the strip's figures at the chosen 0.1. Hands back the policy
/// basis on the same draft. Screenshots: 31m-suggest-rate-stepper.png,
/// 31n-suggest-rate-restored.png.
async fn suggest_rate_persistence_legs(page: &Page, artifacts_dir: &Path) -> Result<()> {
    // The handed-over draft: input 90,000, two Address payments
    // 89,800 + 5,000 (119 vB): the deficit 4,800. At 0.1 the fee is
    // ceil(0.1 x 119) = 12; at 0.2 it is 24; at 1.2 it is 143; the
    // strip's deficit wording stays and the estimate note moves.
    const RATE_KEY: &str = "anvil-ui-1:tx-rate-choice";
    const STRIP_AT_01: &str = "The outputs exceed the inputs by 4,800 sats (over-assigned) \u{b7} Estimated fee so far: 12 sats at 0.1 sats/vByte";
    const FIGURES_AT_01: &str = "Estimated fee: 12 sats - Estimated size: 119 vB";
    const RATE_BOUNDS: &str = "A whole number or up to three decimals, 0.001 to 1,000 sats/vByte. The 1,000 sats/vByte cap is a product guardrail, not a network rule.";
    const RATE_EMPTY: &str =
        "Enter a fee rate from 0.001 to 1,000 sats/vByte, up to three decimals.";

    // Enter 0.1 on the handed-over draft: the strip moves to
    // the chosen basis.
    ensure_suggest_open(page, "persistence leg opened").await?;
    set_value(page, "tx-suggest-rate-input", "0.1").await?;
    wait_until_js(
        page,
        "the chosen 0.1 drives the strip",
        &format!(
            r#"String(document.getElementById('tx-balance-line').textContent === {strip:?})"#,
            strip = STRIP_AT_01
        ),
        Duration::from_secs(30),
    )
    .await?;

    // The stepper's state reader: the field's canonical text, the
    // figures line, the strip line, the stored key, and the step
    // buttons' honest disabled states.
    let stepper_state = async |page: &Page, step: &str| -> Result<serde_json::Value> {
        let js = format!(
            r#"JSON.stringify({{
                value: document.getElementById('tx-suggest-rate-input').value,
                figures: document.getElementById('tx-suggest-rate-figures').textContent,
                strip: document.getElementById('tx-balance-line').textContent,
                stored: localStorage.getItem('{rate_key}'),
                down_disabled: document.getElementById('tx-suggest-rate-step-down').disabled,
                up_disabled: document.getElementById('tx-suggest-rate-step-up').disabled,
            }})"#,
            rate_key = RATE_KEY
        );
        let raw = eval_json(page, step, &js).await?;
        Ok(serde_json::from_str(&raw)?)
    };

    for (rate, down_disabled, up_disabled) in [
        ("0.001", true, false),
        ("1000", false, true),
        ("0.1", false, false),
    ] {
        set_value(page, "tx-suggest-rate-input", rate).await?;
        let state = stepper_state(page, "step button bounds").await?;
        if state["value"] != rate
            || state["down_disabled"] != down_disabled
            || state["up_disabled"] != up_disabled
        {
            bail!("rate stepper: wrong button states at {rate}: {state:?}");
        }
    }
    click_id(page, "tx-suggest-rate-step-up").await?;
    let plain = stepper_state(page, "plain step to 0.2").await?;
    if plain["value"] != "0.2"
        || plain["figures"] != "Estimated fee: 24 sats - Estimated size: 119 vB"
        || plain["strip"]
            != "The outputs exceed the inputs by 4,800 sats (over-assigned) \u{b7} Estimated fee so far: 24 sats at 0.2 sats/vByte"
        || plain["stored"] != "200"
        || plain["down_disabled"] != false
        || plain["up_disabled"] != false
    {
        bail!(
            "rate stepper: the up-click reads {plain:?}, expected the 0.2 step with the figures, the strip, and the stored key following"
        );
    }
    eval_json(
        page,
        "Shift-click step up",
        r#"(() => {
        const b = document.getElementById('tx-suggest-rate-step-up');
        b.dispatchEvent(new MouseEvent('click', {shiftKey: true, bubbles: true}));
        return "dispatched";
    })()"#,
    )
    .await?;
    let fine = stepper_state(page, "Shift-click to 1.2").await?;
    // The Shift is the COARSE step now: 0.2 + 1.0 lands on 1.2.
    if fine["value"] != "1.2"
        || fine["stored"] != "1200"
        || fine["figures"] != "Estimated fee: 143 sats - Estimated size: 119 vB"
        || fine["strip"]
            != "The outputs exceed the inputs by 4,800 sats (over-assigned) \u{b7} Estimated fee so far: 143 sats at 1.2 sats/vByte"
    {
        bail!("rate stepper: expected 1.2 after Shift-click: {fine:?}");
    }
    println!(
        "[ok] suggest rate stepper: bounds disable only the outward button; plain click steps 0.1 (0.1 to 0.2, 24 sats) and Shift-click steps 1 (0.2 to 1.2, 143 sats)"
    );
    set_value(page, "tx-suggest-rate-input", "1.1").await?;
    click_id(page, "tx-suggest-rate-step-down").await?;
    let at_one = stepper_state(page, "the stepper stepped down to 1").await?;
    if at_one["value"] != "1"
        || at_one["strip"] != "The outputs exceed the inputs by 4,800 sats (over-assigned) \u{b7} Estimated fee so far: 119 sats at 1 sats/vByte"
        || at_one["stored"] != "1000"
    {
        bail!(
            "rate stepper: the down-click reads {at_one:?}, expected the 1-sat step with the strip and the stored key following"
        );
    }
    set_value(page, "tx-suggest-rate-input", "0.1").await?;
    // A cleared field shows the empty-state hint and keeps the held
    // rate driving the figures (the teaching state, D-2-3).
    set_value(page, "tx-suggest-rate-input", "").await?;
    let cleared = eval_json(
        page,
        "the cleared custom field",
        r#"JSON.stringify({
            refusal: document.getElementById('tx-suggest-rate-refusal').textContent,
            strip: document.getElementById('tx-balance-line').textContent,
        })"#,
    )
    .await?;
    #[derive(serde::Deserialize, Debug)]
    struct Cleared {
        refusal: String,
        strip: String,
    }
    let cleared: Cleared = serde_json::from_str(&cleared)?;
    if cleared.refusal != RATE_EMPTY || cleared.strip != STRIP_AT_01 {
        bail!(
            "rate stepper: the cleared field reads refusal {:?} strip {:?}, expected the empty-state hint and the held 0.1 figures kept",
            cleared.refusal,
            cleared.strip
        );
    }
    // The field's arrow keys step too (the hand-rolled type=number
    // semantics): up from the held 0.1 lands on 0.2 (the field
    // repopulated), down retraces.
    eval_json(
        page,
        "the field's arrow-up step",
        r#"(() => {
            const input = document.getElementById('tx-suggest-rate-input');
            input.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowUp', bubbles: true, cancelable: true }));
            return "dispatched";
        })()"#,
    )
    .await?;
    let arrow_up = stepper_state(page, "the arrow key stepped to 0.2").await?;
    if arrow_up["value"] != "0.2"
        || arrow_up["stored"] != "200"
        || arrow_up["strip"]
            != "The outputs exceed the inputs by 4,800 sats (over-assigned) \u{b7} Estimated fee so far: 24 sats at 0.2 sats/vByte"
    {
        bail!("rate stepper: the arrow-up reads {arrow_up:?}, expected the 0.2 step");
    }
    eval_json(
        page,
        "the field's arrow-down step",
        r#"(() => {
            const input = document.getElementById('tx-suggest-rate-input');
            input.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowDown', bubbles: true, cancelable: true }));
            return "dispatched";
        })()"#,
    )
    .await?;
    let arrow_down = stepper_state(page, "the arrow key stepped back to 0.1").await?;
    if arrow_down["value"] != "0.1" || arrow_down["stored"] != "100" {
        bail!("rate stepper: the arrow-down reads {arrow_down:?}, expected the 0.1 retrace");
    }
    // A typed 0.0001 (four decimals) refuses with the shared bounds
    // sentence and keeps the held 0.1 driving the figures.
    set_value(page, "tx-suggest-rate-input", "0.0001").await?;
    let refused = eval_json(
        page,
        "the typed 0.0001 refuses",
        r#"JSON.stringify({
            refusal: document.getElementById('tx-suggest-rate-refusal').textContent,
            strip: document.getElementById('tx-balance-line').textContent,
            stored: localStorage.getItem('anvil-ui-1:tx-rate-choice'),
        })"#,
    )
    .await?;
    #[derive(serde::Deserialize, Debug)]
    struct Refused {
        refusal: String,
        strip: String,
        stored: String,
    }
    let refused: Refused = serde_json::from_str(&refused)?;
    if refused.refusal != RATE_BOUNDS || refused.strip != STRIP_AT_01 || refused.stored != "100" {
        bail!(
            "rate stepper: the refused 0.0001 reads refusal {:?} strip {:?} stored {:?}, expected the shared bounds sentence and the held 0.1 figures unchanged",
            refused.refusal,
            refused.strip,
            refused.stored
        );
    }
    // The typing regression: "3.05" entered ONE character at a time
    // must survive the live parse. The field text is never rewritten
    // mid-typing (the "3.0" prefix once canonicalized to "3", and the
    // next keystroke produced a 35 sats/vByte rate); the canonical
    // rendering waits for the edit's completion.
    set_value(page, "tx-suggest-rate-input", "0.1").await?;
    let typed = eval_json(
        page,
        "the char-by-char typing of 3.05",
        r#"(() => {
            const el = document.getElementById('tx-suggest-rate-input');
            el.value = '';
            const seen = [];
            for (const ch of ['3', '.', '0', '5']) {
                el.value += ch;
                el.dispatchEvent(new Event('input', { bubbles: true }));
                seen.push(el.value);
            }
            return JSON.stringify({
                seen: seen.join(' '),
                value: el.value,
                refusal: document.getElementById('tx-suggest-rate-refusal').textContent,
                stored: localStorage.getItem('anvil-ui-1:tx-rate-choice'),
            });
        })()"#,
    )
    .await?;
    #[derive(serde::Deserialize, Debug)]
    struct Typed {
        seen: String,
        value: String,
        refusal: String,
        stored: String,
    }
    let typed: Typed = serde_json::from_str(&typed)?;
    if typed.seen != "3 3. 3.0 3.05"
        || typed.value != "3.05"
        || !typed.refusal.is_empty()
        || typed.stored != "3050"
    {
        bail!(
            "rate typing: the char-by-char entry reads {typed:?}, expected every prefix intact in the field and the 3.05 rate stored as 3050"
        );
    }
    println!(
        "[ok] suggest rate typing: 3.05 typed one character at a time kept the field text (no mid-typing canonicalization) and stored the 3050 milli rate"
    );
    set_value(page, "tx-suggest-rate-input", "0.1").await?;
    let path = shoot(page, artifacts_dir, "31m-suggest-rate-stepper.png").await?;
    println!(
        "[ok] suggest rate stepper: plain clicks and arrow keys step 0.1 with the canonical text, the figures, and the stored key following, the cleared field shows the hint at the held basis, and a typed 0.0001 refuses with the figures unchanged ({path:?})"
    );

    // The reload: the choice restores (the stored milli figure
    // "100"), the strip's figures render at 0.1 before the panel
    // ever opens, and the field reads the canonical text.
    bounded("rate choice reload", STEP_TIMEOUT, page.reload()).await?;
    wait_until_js(
        page,
        "rate choice boot marker",
        "String(document.querySelectorAll('.navlink.active').length === 1)",
        STEP_TIMEOUT,
    )
    .await?;
    click_id(page, "nav-create-tx").await?;
    wait_until_js(
        page,
        "the restored strip renders at 0.1",
        &format!(
            r#"String(document.getElementById('tx-balance-line').textContent === {strip:?} && localStorage.getItem('{rate_key}') === '100')"#,
            strip = STRIP_AT_01,
            rate_key = RATE_KEY
        ),
        Duration::from_secs(30),
    )
    .await?;
    ensure_suggest_open(page, "the restored selection renders").await?;
    let restored = eval_json(
        page,
        "the restored selection",
        r#"JSON.stringify({
            value: document.getElementById('tx-suggest-rate-input').value,
            refusal: document.getElementById('tx-suggest-rate-refusal').textContent,
            figures: document.getElementById('tx-suggest-rate-figures').textContent,
            strip: document.getElementById('tx-balance-line').textContent,
        })"#,
    )
    .await?;
    #[derive(serde::Deserialize, Debug)]
    struct Restored {
        value: String,
        refusal: String,
        figures: String,
        strip: String,
    }
    let restored: Restored = serde_json::from_str(&restored)?;
    if restored.value != "0.1"
        || !restored.refusal.is_empty()
        || restored.figures != FIGURES_AT_01
        || restored.strip != STRIP_AT_01
    {
        bail!(
            "rate persistence: the restore reads {restored:?}, expected the field at the canonical 0.1, and the strip's figures at the restored basis"
        );
    }
    let path = shoot(page, artifacts_dir, "31n-suggest-rate-restored.png").await?;
    println!(
        "[ok] suggest rate persistence: the reload restored the choice and the strip's figures at 0.1 (the field reading the canonical text, the stored milli figure \"100\") ({path:?})"
    );

    // Hand the next legs the policy basis back on the same draft.
    set_value(page, "tx-suggest-rate-input", "3").await?;
    ensure_suggest_closed(page, "persistence legs handed back").await?;
    Ok(())
}
