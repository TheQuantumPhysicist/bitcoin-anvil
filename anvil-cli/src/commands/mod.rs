//! Command dispatch: one parsed clap invocation -> one finished output.

pub mod address;
pub mod key;
pub mod script;
pub mod tx;

use crate::cli::Command;
use crate::error::CliError;
use crate::output::Output;

/// Runs one parsed command to its output.
pub fn dispatch(cli: crate::cli::Cli) -> Result<Output, CliError> {
    match cli.command {
        Command::Tx(tx) => tx::run(tx),
        Command::Script(script) => script::run(script),
        Command::Address(address) => address::run(address),
        Command::Key(key) => key::run(key),
    }
}

/// Resolves an input argument: `-` reads standard input (leading and
/// trailing whitespace trimmed), any other value is used verbatim. Serves
/// transaction/script hex AND key secrets alike: secrets are read from
/// standard input so they never sit in shell history or /proc cmdline (spec
/// section 18: never require secrets as command-line arguments).
pub fn read_input(arg: &str) -> Result<String, CliError> {
    if arg == "-" {
        read_trimmed(&mut std::io::stdin())
    } else {
        Ok(arg.to_owned())
    }
}

/// Reads everything from `reader` and trims surrounding whitespace: the exact
/// normalization `-` applies, extracted so tests can feed a reader without
/// owning the process's standard input.
fn read_trimmed(reader: &mut impl std::io::Read) -> Result<String, CliError> {
    let mut buffer = String::new();
    reader.read_to_string(&mut buffer)?;
    Ok(buffer.trim().to_owned())
}
