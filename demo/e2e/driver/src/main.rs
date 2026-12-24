//! The anvil-ui e2e driver: connects over CDP to a Chromium that runs
//! inside a podman container (the FerroFolio technique; the driver never
//! launches a browser), loads the built anvil-ui web app, and drives
//! the eleven pages' surfaces, screenshotting every step into the
//! artifacts directory.

mod drive;
mod tool;

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

/// The driver's inputs: where CDP lives, where the app is served,
/// where artifacts land, the committed fixture carrying the
/// transaction hex, and the committed fixture QR PNG (the seed QR
/// image-import leg's upload), as base64.
struct Config {
    cdp_url: String,
    spa_url: String,
    artifacts_dir: PathBuf,
    fixture_tx_path: PathBuf,
    fixture_qr_path: PathBuf,
    fixture_qr_control_path: PathBuf,
}

fn parse_args(argv: &[String]) -> Result<Config> {
    let mut cdp_url: Option<String> = None;
    let mut spa_url: Option<String> = None;
    let mut artifacts_dir: Option<PathBuf> = None;
    let mut fixture_tx_path: Option<PathBuf> = None;
    let mut fixture_qr_path: Option<PathBuf> = None;
    let mut fixture_qr_control_path: Option<PathBuf> = None;
    let mut args = argv.iter();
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
            "--fixture-qr" => fixture_qr_path = Some(PathBuf::from(value)),
            "--fixture-qr-control" => fixture_qr_control_path = Some(PathBuf::from(value)),
            other => bail!("unknown argument {other}"),
        }
    }
    Ok(Config {
        cdp_url: cdp_url.context("missing required --cdp-url")?,
        spa_url: spa_url.context("missing required --spa-url")?,
        artifacts_dir: artifacts_dir.context("missing required --artifacts-dir")?,
        fixture_tx_path: fixture_tx_path.context("missing required --fixture-tx")?,
        fixture_qr_path: fixture_qr_path.context("missing required --fixture-qr")?,
        fixture_qr_control_path: fixture_qr_control_path
            .context("missing required --fixture-qr-control")?,
    })
}

/// The fixture QR PNG's bytes as base64: the image-import leg hands
/// them to the page's file input through a DataTransfer (the file
/// itself lives on the mounted fixtures volume).
fn load_qr_fixture(path: &Path) -> Result<String> {
    let raw = std::fs::read(path).with_context(|| format!("reading fixture {path:?}"))?;
    Ok(base64_encode(&raw))
}

/// Base64 (the standard alphabet, padded): the driver's own encoder
/// so no new dependency joins the dev harness.
fn base64_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.as_chunks::<3>().0 {
        let value = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        for shift in [18, 12, 6, 0] {
            out.push(char::from(
                ALPHABET[usize::try_from(value >> shift & 63).expect("a 6-bit mask fits usize")],
            ));
        }
    }
    match data.len() % 3 {
        1 => {
            let value = u32::from(data[data.len() - 1]) << 16;
            out.push(char::from(
                ALPHABET[usize::try_from(value >> 18).expect("a 6-bit mask fits usize")],
            ));
            out.push(char::from(
                ALPHABET[usize::try_from(value >> 12 & 63).expect("a 6-bit mask fits usize")],
            ));
            out.push_str("==");
        }
        2 => {
            let value =
                (u32::from(data[data.len() - 2]) << 16) | (u32::from(data[data.len() - 1]) << 8);
            out.push(char::from(
                ALPHABET[usize::try_from(value >> 18).expect("a 6-bit mask fits usize")],
            ));
            out.push(char::from(
                ALPHABET[usize::try_from(value >> 12 & 63).expect("a 6-bit mask fits usize")],
            ));
            out.push(char::from(
                ALPHABET[usize::try_from(value >> 6 & 63).expect("a 6-bit mask fits usize")],
            ));
            out.push('=');
        }
        _ => {}
    }
    out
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
    let argv: Vec<String> = std::env::args().skip(1).collect();
    // The interactive one-action-per-invocation mode (`tool`), or the
    // full e2e drive.
    match argv.first().map(String::as_str) {
        Some("tool") => tool::run(&argv[1..]).await,
        _ => {
            let config = parse_args(&argv)?;
            let (tx_hex, expected) = load_fixture(&config.fixture_tx_path)?;
            drive::run(
                drive::Targets {
                    cdp_url: config.cdp_url,
                    spa_url: config.spa_url,
                    artifacts_dir: config.artifacts_dir,
                    tx_hex,
                    qr_fixtures: drive::QrFixtureBytes {
                        seed_qr: load_qr_fixture(&config.fixture_qr_path)?,
                        control: load_qr_fixture(&config.fixture_qr_control_path)?,
                    },
                },
                expected,
            )
            .await
        }
    }
}
