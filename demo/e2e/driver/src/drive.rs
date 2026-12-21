//! CDP drive of the built anvil-ui web app.
//!
//! The driver never launches a browser: it connects to the CDP endpoint
//! of a Chromium that runs inside a podman container, reached over a
//! host-loopback published port (the FerroFolio technique). The app is
//! a plain DOM document (static HTML + Rust wasm, D-1-1/D-1-3), so the
//! driver speaks to it the way a user does: set field values, dispatch
//! real input events, click the primary buttons, and assert on the
//! rendered inspection reports' text.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use chromiumoxide::cdp::IntoEventKind;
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
    let path = artifacts_dir.join(name);
    bounded(
        &format!("capturing {name}"),
        SHOT_TIMEOUT,
        page.save_screenshot(ScreenshotParams::builder().build(), &path),
    )
    .await?;
    Ok(path)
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

/// Clicks the element with `id` (the app's nav buttons and primary
/// buttons are real DOM buttons; a `.click()` fires their listeners).
async fn click_id(page: &Page, id: &str) -> Result<()> {
    let js = format!(
        r#"(() => {{
            const el = document.getElementById("{id}");
            if (!el) return "MISSING";
            el.click();
            return "ok";
        }})()"#
    );
    let reply = eval_json(page, &format!("clicking #{id}"), &js).await?;
    if reply == "MISSING" {
        bail!("no element #{id}; inventory:\n{}", truncate(&app_text(page).await?, 3000));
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
        bail!("no element #{id}; inventory:\n{}", truncate(&app_text(page).await?, 3000));
    }
    Ok(())
}

/// Selects the option whose visible text is `label` in select `id`.
async fn select_option(page: &Page, id: &str, label: &str) -> Result<()> {    let needle = serde_json::to_string(label)?;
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
        bail!("no element #{id}; inventory:\n{}", truncate(&app_text(page).await?, 3000));
    }
    if reply == "NO_OPTION" {
        bail!("select #{id} has no option {label:?}");
    }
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
        ("nav buttons", "document.querySelectorAll('#nav .navlink').length"),
        ("visible page", "Array.from(document.querySelectorAll('section.page')).filter((p) => !p.hidden).map((p) => p.id).join(', ')"),
        ("result panels", "Array.from(document.querySelectorAll('section.result')).map((p) => p.id + '=' + (p.hidden ? 'hidden' : 'shown')).join(', ')"),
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

/// The full drive: load, verify-decode, dust analysis, wallet open
/// (WIF), broadcast honesty; screenshots on every step. Each bail
/// carries the captured text for the artifacts.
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
    expect_in("load", "Create Transaction", &text)?;
    expect_in("load", "Script Trace", &text)?;
    expect_in("load", "Chain profile", &text)?;
    let path = shoot(&page, &targets.artifacts_dir, "01-loaded.png").await?;
    println!("[ok] load: app rendered, permanent nav present ({path:?})");
    print_console(&mut console);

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
    // evidence line ("N inputs, M outputs").
    for (label, want) in [
        ("Version", expected.version.to_string()),
        ("Lock time", expected.lock_time.to_string()),
        ("Total size (bytes)", expected.size_bytes.to_string()),
    ] {
        let got = row_value(&page, "verify-result", label)
            .await?
            .unwrap_or_else(|| format!("(no {label} row)"));
        if got != want {
            bail!(
                "verify decode: the {label} row shows {got:?}, the fixture expects {want:?}"
            );
        }
    }
    let shape_line = format!(
        "{} inputs, {} outputs",
        expected.ins_count, expected.outs_count
    );
    expect_in("verify decode", &shape_line, &text)?;
    let path = shoot(&page, &targets.artifacts_dir, "02-verify-decode.png").await?;
    println!("[ok] verify: fixture decoded into the report ({path:?})");
    print_console(&mut console);

    // Analysis surface: the same fixture's dust check (relay policy,
    // no prevout values needed) reports every output spendable.
    click_id(&page, "nav-analysis").await?;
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
    expect_in("dust", "spendable at standard dust limits", &text)?;
    let path = shoot(&page, &targets.artifacts_dir, "03-dust.png").await?;
    println!("[ok] analysis: dust verdict rendered ({path:?})");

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
    let path = shoot(&page, &targets.artifacts_dir, "04-open-wallet.png").await?;
    println!("[ok] open wallet: WIF decoded to its fixture address ({path:?})");

    // Broadcast surface: the request shape is real; the send itself is
    // the explicit `anvil rpc broadcast --yes` host path (D-1-4), so
    // the verdict is an honest "not sent" with the command to run.
    click_id(&page, "nav-broadcast").await?;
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
    let path = shoot(&page, &targets.artifacts_dir, "05-broadcast.png").await?;
    println!("[ok] broadcast: honest not-sent verdict rendered ({path:?})");

    Ok(())
}
