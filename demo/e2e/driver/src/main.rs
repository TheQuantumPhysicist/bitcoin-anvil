//! The anvil-ui e2e driver: connects over CDP to a Chromium that runs
//! inside a podman container (the FerroFolio technique; the driver never
//! launches a browser), loads the built Flutter web app, and drives the
//! decode, dust, compare, and probe surfaces, screenshotting every step
//! into the artifacts directory.

mod drive;

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

/// The driver's inputs: where CDP lives, where the app is served, where
/// artifacts land, and the committed fixture carrying the transaction
/// hex.
struct Config {
    cdp_url: String,
    spa_url: String,
    artifacts_dir: PathBuf,
    fixture_tx_path: PathBuf,
}

fn parse_args() -> Result<Config> {
    let mut cdp_url: Option<String> = None;
    let mut spa_url: Option<String> = None;
    let mut artifacts_dir: Option<PathBuf> = None;
    let mut fixture_tx_path: Option<PathBuf> = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        // Both --key=value and --key value forms are accepted.
        let joined = if arg.starts_with("--") && !arg.contains('=') {
            match args.next() {
                Some(value) => format!("{arg}={value}"),
                None => bail!("expected a value after {arg}"),
            }
        } else {
            arg.clone()
        };
        let mut parts = joined.splitn(2, '=');
        let (key, value) = match (parts.next(), parts.next()) {
            (Some(k), Some(v)) => (k, v),
            _ => bail!("expected --key=value, got {joined}"),
        };
        match key {
            "--cdp-url" => cdp_url = Some(value.to_string()),
            "--spa-url" => spa_url = Some(value.to_string()),
            "--artifacts-dir" => artifacts_dir = Some(PathBuf::from(value)),
            "--fixture-tx" => fixture_tx_path = Some(PathBuf::from(value)),
            other => bail!("unknown argument {other}"),
        }
    }
    Ok(Config {
        cdp_url: cdp_url.context("missing required --cdp-url")?,
        spa_url: spa_url.context("missing required --spa-url")?,
        artifacts_dir: artifacts_dir.context("missing required --artifacts-dir")?,
        fixture_tx_path: fixture_tx_path.context("missing required --fixture-tx")?,
    })
}

/// The committed decode fixture's shape: the input hex is driven, and
/// the expected facts are asserted against the rendered report rows.
#[derive(serde::Deserialize)]
struct FixtureTx {
    input: FixtureTxInput,
    expected: FixtureTxExpected,
}

#[derive(serde::Deserialize)]
struct FixtureTxInput {
    tx_hex: String,
}

#[derive(serde::Deserialize)]
struct FixtureTxExpected {
    version: u32,
    lock_time: u32,
    size_bytes: usize,
    ins: Vec<serde_json::Value>,
    outs: Vec<serde_json::Value>,
}

fn load_fixture(path: &Path) -> Result<(String, drive::FixtureExpectation)> {
    let raw = std::fs::read_to_string(path).with_context(|| format!("reading fixture {path:?}"))?;
    let fixture: FixtureTx =
        serde_json::from_str(&raw).with_context(|| format!("parsing fixture {path:?}"))?;
    let expected = drive::FixtureExpectation {
        version: fixture.expected.version,
        lock_time: fixture.expected.lock_time,
        size_bytes: fixture.expected.size_bytes,
        ins_count: fixture.expected.ins.len(),
        outs_count: fixture.expected.outs.len(),
    };
    Ok((fixture.input.tx_hex, expected))
}

#[tokio::main]
async fn main() -> Result<()> {
    let config = parse_args()?;
    let (tx_hex, expected) = load_fixture(&config.fixture_tx_path)?;
    drive::run(
        drive::Targets {
            cdp_url: config.cdp_url,
            spa_url: config.spa_url,
            artifacts_dir: config.artifacts_dir,
            tx_hex,
        },
        expected,
    )
    .await
}
