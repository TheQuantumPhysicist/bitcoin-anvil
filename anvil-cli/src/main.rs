//! Binary entry point: parse arguments, run one command, write its output,
//! map failures to exit codes. All command logic lives in `commands`; all
//! rendering in `human` and `output`.
//!
//! Exit codes:
//! - 0 success
//! - 2 usage error (clap: unknown flag, missing argument, malformed number)
//! - 3 input data failed to parse or validate, or a validation verdict failed
//! - 4 I/O error (standard input or output)

#![forbid(unsafe_code)]

mod cli;
mod commands;
mod error;
mod human;
mod output;
mod reports;

use clap::Parser as _;
use error::CliError;
use std::io::Write as _;
use std::process::ExitCode;

fn main() -> ExitCode {
    let parsed = cli::Cli::parse();
    match commands::dispatch(parsed) {
        Ok(result) => {
            if let Err(error) = write_stdout(&result.stdout) {
                // A failing output stream (broken pipe, closed stdout) is an
                // I/O failure, not a data failure.
                eprintln!("anvil: I/O error: {error}");
                return ExitCode::from(4);
            }
            eprint!("{}", result.stderr);
            ExitCode::from(result.exit_code)
        }
        Err(CliError::Data(error)) => {
            eprintln!("anvil: {error:#}");
            ExitCode::from(3)
        }
        Err(CliError::Io(error)) => {
            eprintln!("anvil: I/O error: {error}");
            ExitCode::from(4)
        }
        Err(CliError::ProbeTransport(error)) => {
            eprintln!("anvil: {error}");
            ExitCode::from(4)
        }
        Err(CliError::RpcTransport(error)) => {
            eprintln!("anvil: {error}");
            ExitCode::from(4)
        }
        Err(CliError::ElectrumTransport(error)) => {
            eprintln!("anvil: {error}");
            ExitCode::from(4)
        }
    }
}

/// Writes the stdout payload; stderr is written by the caller.
fn write_stdout(payload: &str) -> std::io::Result<()> {
    let mut stdout = std::io::stdout().lock();
    stdout.write_all(payload.as_bytes())?;
    stdout.flush()
}

#[cfg(test)]
mod test_util;
