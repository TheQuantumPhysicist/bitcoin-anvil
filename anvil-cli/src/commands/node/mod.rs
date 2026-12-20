//! `anvil node ...`: the reachability probe dispatch. The probe itself is
//! anvil-node's `probe` call; this module adapts the parsed arguments,
//! renders the report, and classifies the failure exit codes.

use crate::cli::{NodeCommand, NodeProbeArgs, NodeSubcommand};
use crate::error::CliError;
use crate::output::{self, Output};
use crate::reports::NodeProbeReport;
use anvil_node::{ProbeError, probe as engine_probe};
use std::time::Duration;

/// Runs one `anvil node ...` invocation.
pub fn run(command: NodeCommand) -> Result<Output, CliError> {
    match command.subcommand {
        NodeSubcommand::Probe(args) => probe(args),
    }
}

/// `anvil node probe`: one explicit connection, one P2P v1 handshake, one
/// report. Human form on stdout, full JSON report on stderr. An
/// unreachable node is a verdict (exit 0); a misbehaving peer is a data
/// error (3); a failed transport is an I/O error (4).
pub fn probe(args: NodeProbeArgs) -> Result<Output, CliError> {
    let timeout = Duration::from_secs(args.timeout);
    let report =
        engine_probe(&args.host, args.port, args.profile, timeout).map_err(probe_failure)?;
    let rendered = NodeProbeReport::from_library(report, args.profile);
    let stdout = crate::human::probe(&rendered);
    let stderr = output::json(&rendered)?;
    Ok(Output::with_verdict(stdout, stderr, output::EXIT_OK))
}

/// The exit-code classification of a probe failure, per the library's
/// contract (anvil-node README): a connected peer that sent malformed data
/// or violated the protocol is a data error (exit 3); the transport
/// failing mid-handshake (socket I/O, shared deadline expired) is an I/O
/// failure (exit 4).
fn probe_failure(error: ProbeError) -> CliError {
    match error {
        ProbeError::Wire(_)
        | ProbeError::Protocol(_)
        | ProbeError::PeerClosed
        | ProbeError::SystemClockBeforeEpoch => CliError::data(error),
        ProbeError::Io {
            phase: _,
            source: _,
        }
        | ProbeError::Timeout { phase: _ } => CliError::ProbeTransport(error),
    }
}

#[cfg(test)]
mod tests;
