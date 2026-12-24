//! The driver's `tool` subcommand: ONE browser action per invocation
//! against the RUNNING containerized Chromium (the same CDP resolve
//! path the e2e drive uses), so an agent can drive the live app from
//! bash: `anvil-e2e-driver tool <action> [args]`.
//!
//! Each invocation is a fresh process — it connects, re-attaches to
//! the persistent app tab (the browser's one http(s) target),
//! performs the single action, and exits. The state that persists
//! across invocations lives in the browser process itself (the tab,
//! its history, its localStorage), not in the driver.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use chromiumoxide::browser::Browser;
use chromiumoxide::cdp::browser_protocol::target::{CreateTargetParams, TargetId};
use chromiumoxide::page::{Page, ScreenshotParams};
use futures::StreamExt;
use tokio::time::{Instant, sleep};

use crate::drive::{
    STEP_TIMEOUT, app_text, bounded, cdp_http_get, eval_json, resolve_cdp_ws, truncate,
    wait_until_js,
};

/// Budget for the browser-level CDP connect + WebSocket handshake
/// (the e2e drive's connect shape).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(60);

/// Budget for one screenshot capture (the e2e drive's shot budget).
const SHOT_TIMEOUT: Duration = Duration::from_secs(60);

/// Budget for the load wait after open/reset (the wasm's first boot
/// is the slowest thing an open waits on).
const LOAD_BUDGET: Duration = Duration::from_secs(120);

/// Budget for the element-lookup retry: the wasm boots async, so an
/// element the app renders after boot may legitimately not exist yet.
const APPEAR_BUDGET: Duration = Duration::from_secs(60);

/// The tool's flags and actions, one line each.
const USAGE: &str = "usage: anvil-e2e-driver tool [--cdp-url URL] [--artifacts-dir DIR] \
<open URL | click SELECTOR | fill SELECTOR VALUE | select SELECTOR VALUE | text | eval JS | \
shot NAME | reset>";

/// The one action this invocation performs.
#[derive(Debug)]
enum Action {
    /// Navigate the persistent tab to `url` (creating it if absent).
    Open { url: String },
    /// Click the first element matching the CSS selector (#id works).
    Click { selector: String },
    /// Set the element's value and fire the bubbling input + change
    /// events the app's listeners expect (the user's typing shape).
    Fill { selector: String, value: String },
    /// Select the option whose value OR visible text is `value`.
    Select { selector: String, value: String },
    /// Print the page's visible text.
    Text,
    /// Evaluate a JS expression and print its JSON-encoded result.
    Eval { js: String },
    /// Save a full-page screenshot as <artifacts-dir>/<name>.png.
    Shot { name: String },
    /// Clear localStorage and reload the persistent tab.
    Reset,
}

/// The tool's configuration: where CDP lives and where shot artifacts
/// land. Defaults match the interactive container (see
/// demo/e2e/verify-browser.sh): CDP on the container loopback, the
/// artifacts volume at /artifacts, both overridable by flag or the
/// CDP_URL / ARTIFACTS_DIR environment variables.
struct ToolConfig {
    cdp_url: String,
    artifacts_dir: PathBuf,
}

/// Parses the tool's argv (everything after the `tool` subcommand):
/// `--key=value` / `--key value` flags, then the action and its
/// positional arguments.
fn parse_tool_args(argv: &[String]) -> Result<(ToolConfig, Action)> {
    let mut cdp_url: Option<String> = None;
    let mut artifacts_dir: Option<PathBuf> = None;
    let mut positional: Vec<String> = Vec::new();
    let mut args = argv.iter();
    while let Some(arg) = args.next() {
        if let Some(flag) = arg.strip_prefix("--") {
            let (key, inline) = match flag.split_once('=') {
                Some((k, v)) => (k, Some(v.to_string())),
                None => (flag, None),
            };
            let value = match inline {
                Some(value) => value,
                None => args
                    .next()
                    .cloned()
                    .with_context(|| format!("expected a value after --{key}"))?,
            };
            match key {
                "cdp-url" => cdp_url = Some(value),
                "artifacts-dir" => artifacts_dir = Some(PathBuf::from(value)),
                other => bail!("unknown tool flag --{other}\n{USAGE}"),
            }
        } else {
            positional.push(arg.clone());
        }
    }
    let config = ToolConfig {
        cdp_url: cdp_url
            .or_else(|| std::env::var("CDP_URL").ok())
            .unwrap_or_else(|| "http://127.0.0.1:9222".to_string()),
        artifacts_dir: artifacts_dir
            .or_else(|| std::env::var("ARTIFACTS_DIR").ok().map(PathBuf::from))
            .unwrap_or_else(|| PathBuf::from("/artifacts")),
    };
    let action = parse_action(&positional)?;
    Ok((config, action))
}

/// Matches the action word and its positional arguments.
fn parse_action(positional: &[String]) -> Result<Action> {
    let (action, rest) = match positional.split_first() {
        Some((first, rest)) => (first.as_str(), rest),
        None => bail!("{USAGE}"),
    };
    let one = |what: &str| -> Result<String> {
        match rest {
            [value] => Ok(value.clone()),
            _ => bail!("{action} takes exactly one {what}\n{USAGE}"),
        }
    };
    let two = |first: &str, second: &str| -> Result<(String, String)> {
        match rest {
            [a, b] => Ok((a.clone(), b.clone())),
            _ => bail!("{action} takes exactly one {first} and one {second}\n{USAGE}"),
        }
    };
    let none = || -> Result<()> {
        match rest {
            [] => Ok(()),
            _ => bail!("{action} takes no arguments\n{USAGE}"),
        }
    };
    match action {
        "open" => Ok(Action::Open { url: one("url")? }),
        "click" => Ok(Action::Click {
            selector: one("css selector")?,
        }),
        "fill" => {
            let (selector, value) = two("css selector", "value")?;
            Ok(Action::Fill { selector, value })
        }
        "select" => {
            let (selector, value) = two("css selector", "value")?;
            Ok(Action::Select { selector, value })
        }
        "text" => {
            none()?;
            Ok(Action::Text)
        }
        "eval" => Ok(Action::Eval {
            js: one("js expression")?,
        }),
        "shot" => Ok(Action::Shot {
            name: one("screenshot name")?,
        }),
        "reset" => {
            none()?;
            Ok(Action::Reset)
        }
        other => bail!("unknown tool action {other:?}\n{USAGE}"),
    }
}

/// The entry: connect, perform the one action, exit. The connection's
/// lifetime is this invocation's; the browser (and its tab) outlives
/// it.
pub async fn run(argv: &[String]) -> Result<()> {
    let (config, action) = parse_tool_args(argv)?;
    let ws = resolve_cdp_ws(&config.cdp_url).await?;
    let (browser, mut handler) = bounded(
        "connecting to the running Chromium over CDP",
        CONNECT_TIMEOUT,
        Browser::connect(ws),
    )
    .await?;
    tokio::spawn(async move {
        while handler.next().await.is_some() {
            // The handler drives the browser connection; it lives as
            // long as this invocation does.
        }
    });
    perform(&browser, &config, action).await
}

/// Performs the one action, printing its short result to stdout.
async fn perform(browser: &Browser, config: &ToolConfig, action: Action) -> Result<()> {
    let artifacts_dir = &config.artifacts_dir;
    match action {
        Action::Open { url } => {
            let page = match existing_tab(&config.cdp_url, browser).await? {
                Some(page) => page,
                None => {
                    // A fresh tab at about:blank becomes the app tab
                    // through the navigate below (creating the tab
                    // directly at the url races its own load).
                    let blank = CreateTargetParams::builder()
                        .url("about:blank")
                        .build()
                        .map_err(anyhow::Error::msg)
                        .context("building create-target params")?;
                    bounded(
                        "creating the persistent tab",
                        STEP_TIMEOUT,
                        browser.new_page(blank),
                    )
                    .await?
                }
            };
            navigate(&page, &url).await?;
            println!("ok: opened {url} in the persistent tab");
        }
        Action::Click { selector } => {
            let page = live_tab(&config.cdp_url, browser).await?;
            click(&page, &selector).await?;
            println!("ok: clicked {selector}");
        }
        Action::Fill { selector, value } => {
            let page = live_tab(&config.cdp_url, browser).await?;
            fill(&page, &selector, &value).await?;
            println!("ok: filled {selector}");
        }
        Action::Select { selector, value } => {
            let page = live_tab(&config.cdp_url, browser).await?;
            select(&page, &selector, &value).await?;
            println!("ok: selected {value:?} in {selector}");
        }
        Action::Text => {
            let page = live_tab(&config.cdp_url, browser).await?;
            println!("{}", app_text(&page).await?);
        }
        Action::Eval { js } => {
            let page = live_tab(&config.cdp_url, browser).await?;
            let result = bounded("eval", STEP_TIMEOUT, page.evaluate_expression(js.as_str()))
                .await
                .context("evaluating")?;
            // The RemoteObject's `value` is already a JSON value; an
            // undefined JS result has none — printed as null.
            let value = result.value().cloned().unwrap_or(serde_json::Value::Null);
            println!("{}", serde_json::to_string(&value)?);
        }
        Action::Shot { name } => {
            let page = live_tab(&config.cdp_url, browser).await?;
            let path = shot(&page, artifacts_dir, &name).await?;
            println!("{}", path.display());
        }
        Action::Reset => {
            let page = live_tab(&config.cdp_url, browser).await?;
            eval_json(
                &page,
                "clearing localStorage",
                r#"(() => { localStorage.clear(); return "ok"; })()"#,
            )
            .await?;
            let url = eval_json(&page, "reading location.href", "String(location.href)").await?;
            navigate(&page, &url).await?;
            println!("ok: localStorage cleared, reloaded {url}");
        }
    }
    Ok(())
}

/// One page target of the raw /json/list reply; only the id, the
/// type and the url are read.
#[derive(serde::Deserialize)]
struct RawTarget {
    id: String,
    #[serde(rename = "type")]
    kind: String,
    url: String,
}

/// The browser's page targets, straight from the CDP endpoint's
/// /json/list — a raw HTTP GET with no handler involvement, so the
/// answer is authoritative the moment the endpoint is up (the
/// browser-level handler instead learns targets through async
/// discovery events a fresh connect can race).
async fn page_targets(cdp_url: &str) -> Result<Vec<RawTarget>> {
    let body = cdp_http_get(cdp_url, "/json/list").await?;
    let targets: Vec<RawTarget> =
        serde_json::from_str(&body).with_context(|| format!("parsing /json/list body: {body}"))?;
    Ok(targets.into_iter().filter(|t| t.kind == "page").collect())
}

/// The persistent app tab: the browser's one http(s) target. A fresh
/// chromium has only about:blank; the first `open` creates the tab,
/// and every later invocation re-attaches to it by listing targets.
async fn existing_tab(cdp_url: &str, browser: &Browser) -> Result<Option<Page>> {
    let targets = page_targets(cdp_url).await?;
    let id = match targets.iter().find(|t| is_app_url(&t.url)) {
        Some(target) => target.id.clone(),
        None => return Ok(None),
    };
    // Attach through the browser handler, which learns the target via
    // its own discovery; the earliest polls of a fresh connect can
    // legitimately lose that race, so retry until the budget.
    let deadline = Instant::now() + CONNECT_TIMEOUT;
    loop {
        match browser.get_page(TargetId::new(id.clone())).await {
            Ok(page) => return Ok(Some(page)),
            Err(err) if Instant::now() <= deadline => {
                let _ = err;
                sleep(Duration::from_millis(100)).await;
            }
            Err(err) => bail!("attaching to the app tab {id}: {err}"),
        }
    }
}

/// The persistent tab, required: every action except `open` needs the
/// tab `open` created.
async fn live_tab(cdp_url: &str, browser: &Browser) -> Result<Page> {
    existing_tab(cdp_url, browser).await?.ok_or_else(|| {
        anyhow::anyhow!(
            "no app tab yet — run `tool open <url>` first (the persistent tab is the browser's one http(s) target)"
        )
    })
}

fn is_app_url(url: &str) -> bool {
    url.starts_with("http://") || url.starts_with("https://")
}

/// Navigates the tab and waits for the document load.
async fn navigate(page: &Page, url: &str) -> Result<()> {
    bounded("navigating", STEP_TIMEOUT, page.goto(url)).await?;
    wait_until_js(
        page,
        "waiting for the document load",
        "String(document.readyState === 'complete')",
        LOAD_BUDGET,
    )
    .await
}

/// Bounded retry for element-touching actions: the wasm boots async,
/// so the element may not exist yet (the house wait_until_js shape);
/// mid-navigation evaluation errors retry on the same budget.
async fn wait_reply(page: &Page, step: &str, js: &str) -> Result<String> {
    let deadline = Instant::now() + APPEAR_BUDGET;
    loop {
        match eval_json(page, step, js).await {
            Ok(reply) if reply != "MISSING" => return Ok(reply),
            _ if Instant::now() > deadline => {
                bail!(
                    "{step}: the element never appeared within {APPEAR_BUDGET:?}; captured:\n{}",
                    truncate(&app_text(page).await?, 3000)
                )
            }
            _ => sleep(Duration::from_millis(500)).await,
        }
    }
}

/// Clicks the first element matching the CSS selector (#id works): a
/// real DOM click() that fires the element's listeners.
async fn click(page: &Page, selector: &str) -> Result<()> {
    let needle = serde_json::to_string(selector)?;
    let js = format!(
        r#"(() => {{
            const el = document.querySelector({needle});
            if (!el) return "MISSING";
            el.click();
            return "ok";
        }})()"#
    );
    let step = format!("clicking {selector}");
    wait_reply(page, &step, &js).await?;
    Ok(())
}

/// Sets the element's value and fires the bubbling input + change
/// events the app's listeners expect (the house set_value shape).
async fn fill(page: &Page, selector: &str, value: &str) -> Result<()> {
    let needle = serde_json::to_string(selector)?;
    let value_json = serde_json::to_string(value)?;
    let js = format!(
        r#"(() => {{
            const el = document.querySelector({needle});
            if (!el) return "MISSING";
            el.value = {value_json};
            el.dispatchEvent(new Event("input", {{ bubbles: true }}));
            el.dispatchEvent(new Event("change", {{ bubbles: true }}));
            return "ok";
        }})()"#
    );
    let step = format!("filling {selector}");
    wait_reply(page, &step, &js).await?;
    Ok(())
}

/// Selects the option whose value OR visible text is `value`, firing
/// the bubbling input + change events (the house select_option shape).
async fn select(page: &Page, selector: &str, value: &str) -> Result<()> {
    let needle = serde_json::to_string(selector)?;
    let value_json = serde_json::to_string(value)?;
    let js = format!(
        r#"(() => {{
            const el = document.querySelector({needle});
            if (!el) return "MISSING";
            const match = Array.from(el.options || []).find((o) => o.value === {value_json} || o.text === {value_json});
            if (!match) return "NO_OPTION " + JSON.stringify(Array.from(el.options || []).map((o) => o.value));
            el.value = match.value;
            el.dispatchEvent(new Event("input", {{ bubbles: true }}));
            el.dispatchEvent(new Event("change", {{ bubbles: true }}));
            return "ok";
        }})()"#
    );
    let step = format!("selecting {value:?} in {selector}");
    let reply = wait_reply(page, &step, &js).await?;
    if let Some(options) = reply.strip_prefix("NO_OPTION ") {
        bail!("{step}: the select offers {options}");
    }
    Ok(())
}

/// One full-page screenshot artifact; the path is printed by the
/// caller. The name is restricted to a safe filename set (it lands in
/// the shared artifacts volume).
async fn shot(page: &Page, artifacts_dir: &Path, name: &str) -> Result<PathBuf> {
    let safe = !name.is_empty()
        && !name.starts_with('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        && !name.contains("..");
    if !safe {
        bail!("shot name {name:?} must be a simple filename (letters, digits, '.', '_', '-')");
    }
    std::fs::create_dir_all(artifacts_dir)
        .with_context(|| format!("creating artifacts dir {}", artifacts_dir.display()))?;
    // A trailing .png is tolerated (the extension is appended either
    // way, so `shot evidence.png` lands evidence.png, not.png.png).
    let stem = name.strip_suffix(".png").unwrap_or(name);
    let path = artifacts_dir.join(format!("{stem}.png"));
    bounded(
        &format!("capturing {name} (full page)"),
        SHOT_TIMEOUT,
        page.save_screenshot(ScreenshotParams::builder().full_page(true).build(), &path),
    )
    .await?;
    Ok(path)
}
