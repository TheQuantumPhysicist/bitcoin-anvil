//! `anvil rpc ...`: the optional Bitcoin Core RPC dispatch. The node
//! client is anvil-rpc's typed surface; this module adapts the parsed
//! arguments, reads the config file and the credential sources, builds
//! the reports, and classifies the failure exit codes.
//!
//! - Every command here is an explicit user action. Nothing runs unless
//!   the user typed it, and nothing retries.
//! - The broadcast's dry run (no `--yes`) is computed entirely offline:
//!   the client is never constructed and no byte reaches any socket.

use crate::cli::{
    RpcBroadcastArgs, RpcCheckArgs, RpcCommand, RpcFeeArgs, RpcSubcommand, RpcUtxosArgs,
};
use crate::error::CliError;
use crate::output::{self, Output};
use crate::reports::{
    FeeReport, RpcBroadcastInput, RpcBroadcastOutcome, RpcBroadcastOutput, RpcBroadcastRefusal,
    RpcBroadcastReport, RpcBroadcastWarning, RpcCheckReport, RpcFeeReport, RpcUtxoRow,
    RpcUtxoState, RpcUtxosReport,
};
use anvil_chain::ChainProfile;
use anvil_core::DustCheck;
use anvil_rpc::{
    Auth, AuthConfig, Client, Config, RpcError, TransportError, UsernamePassword,
    estimate_smart_fee, expected_chain_name, get_blockchain_info, get_tx_out, send_raw_transaction,
};
use bitcoin::hex::FromHex as _;
use bitcoin::{Amount, Network, OutPoint, ScriptBuf};

/// Runs one `anvil rpc ...` invocation.
pub fn run(command: RpcCommand) -> Result<Output, CliError> {
    match command.subcommand {
        RpcSubcommand::Check(args) => check(args),
        RpcSubcommand::Utxos(args) => utxos(args),
        RpcSubcommand::Fee(args) => fee(args),
        RpcSubcommand::Broadcast(args) => broadcast(args),
    }
}

/// `anvil rpc check`: one connection, one getblockchaininfo, the
/// profile-vs-chain sanity verdict. A mismatch is a typed refusal (exit 3,
/// the report still printed, both chain names shown) -- the verdict-style
/// exit of `tx validate`, because the report IS the refusal's content.
pub fn check(args: RpcCheckArgs) -> Result<Output, CliError> {
    let config = load_config(&args.config)?;
    let client = build_client(&config, args.profile)?;
    let report = chain_probe(&client, &config, args.profile).map_err(rpc_failure)?;
    let exit_code = if report.chains_match {
        output::EXIT_OK
    } else {
        output::EXIT_VALIDATION_FAILED
    };
    Ok(Output::with_verdict(
        crate::human::rpc_check(&report),
        output::json(&report)?,
        exit_code,
    ))
}

/// The check machinery one level below the commands: one
/// getblockchaininfo over the given connection, the check report.
/// Shared by `anvil rpc check` and the broadcast's pre-flight (the
/// broadcast then reuses the same verified connection for the send).
fn chain_probe(
    client: &Client,
    config: &Config,
    profile: ChainProfile,
) -> Result<RpcCheckReport, RpcError> {
    let info = get_blockchain_info(client)?;
    let chains_match = info.chain == expected_chain_name(profile);
    let report = RpcCheckReport {
        profile: profile.to_string(),
        host: config.host.clone(),
        port: config.effective_port(profile),
        chain_expected: expected_chain_name(profile).to_owned(),
        chain_reported: info.chain,
        chains_match,
        blocks: info.blocks,
        headers: info.headers,
        best_block_hash: info.bestblockhash,
        initial_block_download: info.initial_block_download,
    };
    Ok(report)
}

/// `anvil rpc utxos`: one gettxout per outpoint, one typed row per answer.
/// Money is exact (the node's decimal token parsed with integer
/// arithmetic); the script type is the local classifier's vocabulary.
pub fn utxos(args: RpcUtxosArgs) -> Result<Output, CliError> {
    let outpoints: Vec<OutPoint> = args
        .outpoints
        .iter()
        .map(|spec| super::parse_outpoint(spec))
        .collect::<Result<_, _>>()?;
    let config = load_config(&args.config)?;
    let client = build_client(&config, args.profile)?;
    let mut rows = Vec::new();
    for outpoint in &outpoints {
        let info =
            get_tx_out(&client, &outpoint.txid.to_string(), outpoint.vout).map_err(rpc_failure)?;
        let state = match info {
            None => RpcUtxoState::Absent,
            Some(info) => {
                let script =
                    ScriptBuf::from_hex(&info.script_pubkey.hex).map_err(CliError::data)?;
                RpcUtxoState::Unspent {
                    amount_sats: info.value_sats,
                    script_type: anvil_core::classify(&script),
                    script_pubkey_hex: info.script_pubkey.hex,
                    confirmations: info.confirmations,
                }
            }
        };
        rows.push(RpcUtxoRow {
            outpoint: outpoint.to_string(),
            state,
        });
    }
    let report = RpcUtxosReport {
        profile: args.profile.to_string(),
        host: config.host.clone(),
        port: config.effective_port(args.profile),
        utxos: rows,
    };
    Ok(Output::with_verdict(
        crate::human::rpc_utxos(&report),
        output::json(&report)?,
        output::EXIT_OK,
    ))
}

/// `anvil rpc fee`: one estimatesmartfee, the sats view. An insufficient
/// estimate is a typed data refusal (exit 3) quoting the node's errors.
pub fn fee(args: RpcFeeArgs) -> Result<Output, CliError> {
    let config = load_config(&args.config)?;
    let client = build_client(&config, args.profile)?;
    let estimate = estimate_smart_fee(&client, args.target).map_err(rpc_failure)?;
    let (sat_per_kvbyte, blocks) = match estimate.view() {
        anvil_rpc::FeeView::Rate {
            sat_per_kvbyte,
            blocks,
        } => (sat_per_kvbyte, blocks),
        anvil_rpc::FeeView::Insufficient { blocks, errors } => {
            return Err(CliError::msg(format!(
                "node has insufficient fee data for a {blocks}-block target: {}",
                errors.join("; ")
            )));
        }
        anvil_rpc::FeeView::Shapeless { blocks } => {
            return Err(CliError::msg(format!(
                "node answered neither feerate nor errors for a {blocks}-block target"
            )));
        }
    };
    let report = RpcFeeReport {
        profile: args.profile.to_string(),
        target_blocks: args.target,
        sat_per_kvbyte,
        // Kilovbyte to vbyte is exactly 1000: the floor rate is the exact
        // kvB rate divided, never a float.
        sat_per_vbyte_floor: sat_per_kvbyte / 1000,
        blocks,
    };
    Ok(Output::with_verdict(
        crate::human::rpc_fee(&report),
        output::json(&report)?,
        output::EXIT_OK,
    ))
}

/// `anvil rpc broadcast`: the explicit flow. WITHOUT `--yes` the summary
/// is computed offline and nothing is sent -- no client, no socket, exit
/// 0. WITH `--yes` the exact same report is built, then the pre-flight
/// connection check (the check machinery's one getblockchaininfo) runs
/// BEFORE the send: an unreachable node or a chain mismatch refuses the
/// broadcast (typed refusal, exit 3, the report still printed, nothing
/// on the wire); on a verified matching node the transaction is sent
/// once, and the outcome line names the txid.
pub fn broadcast(args: RpcBroadcastArgs) -> Result<Output, CliError> {
    let hex_tx = crate::commands::read_input(&args.tx)?;
    let hex_tx = hex_tx.trim().to_owned();
    let raw = Vec::from_hex(&hex_tx).map_err(CliError::data)?;
    let transaction = anvil_core::parse_tx(&raw).map_err(CliError::data)?;
    let decoded = anvil_core::decode(&raw).map_err(CliError::data)?;
    let values = crate::commands::prevout_values(&args.prevout)?;
    let prevouts: Vec<Option<Amount>> = transaction
        .input
        .iter()
        .map(|input| values.get(&input.previous_output).copied())
        .collect();
    let fee = crate::commands::fee_view(&transaction, &prevouts)?;
    let validity = anvil_core::validity_hex(&hex_tx);

    let total_out_sats = decoded
        .outputs
        .iter()
        .try_fold::<u64, _, _>(0u64, |sum, output| {
            sum.checked_add(output.value.to_sat())
                .ok_or_else(|| CliError::msg("output total exceeds the satoshi range"))
        })?;
    let total_in_sats = match &fee {
        FeeReport::Exact {
            fee_sats,
            sat_per_vbyte_floor: _,
        } => Some(
            total_out_sats
                .checked_add(*fee_sats)
                .ok_or_else(|| CliError::msg("input total exceeds the satoshi range"))?,
        ),
        // Fee unknown means inputs unknown; the total is never fabricated.
        FeeReport::Unknown { missing_count: _ } => None,
    };

    let mut warnings = Vec::new();
    for (index, output) in transaction.output.iter().enumerate() {
        if let DustCheck::Dust { minimal_non_dust } = anvil_core::standardness_dust(output) {
            warnings.push(RpcBroadcastWarning::DustOutput {
                index,
                minimal_non_dust_sats: minimal_non_dust.to_sat(),
            });
        }
    }

    let inputs = decoded
        .inputs
        .iter()
        .enumerate()
        .map(|(index, input)| RpcBroadcastInput {
            index,
            previous_txid: input.previous_txid.to_string(),
            previous_vout: input.previous_vout,
            sequence: input.sequence,
            rbf: input.rbf,
        })
        .collect();
    let outputs = decoded
        .outputs
        .iter()
        .enumerate()
        .map(|(index, output)| {
            let script = ScriptBuf::from_hex(&output.script_pubkey_hex).map_err(CliError::data)?;
            let address = bitcoin::Address::from_script(&script, Network::from(args.profile))
                .ok()
                .map(|address| address.to_string());
            Ok(RpcBroadcastOutput {
                index,
                value_sats: output.value.to_sat(),
                script_type: output.script_class,
                address,
                script_pubkey_hex: output.script_pubkey_hex.clone(),
            })
        })
        .collect::<Result<Vec<_>, CliError>>()?;

    let outcome = if args.yes {
        send_with_preflight(&args, &hex_tx)?
    } else {
        // No client is constructed: the dry run cannot touch a socket.
        RpcBroadcastOutcome::DryRun
    };
    let exit_code = match &outcome {
        // A refused send is a verdict (the report IS the refusal's
        // content), not a crash: exit 3, the tx-validate class.
        RpcBroadcastOutcome::Refused { refusal: _ } => output::EXIT_VALIDATION_FAILED,
        RpcBroadcastOutcome::DryRun
        | RpcBroadcastOutcome::Sent {
            txid: _,
            preflight: _,
        } => output::EXIT_OK,
    };

    let report = RpcBroadcastReport {
        profile: args.profile.to_string(),
        txid: decoded.txid.to_string(),
        raw_tx_hex: hex_tx,
        inputs,
        outputs,
        total_in_sats,
        total_out_sats,
        fee,
        signatures: validity.signatures,
        warnings,
        outcome,
    };
    Ok(Output::with_verdict(
        crate::human::rpc_broadcast(&report),
        output::json(&report)?,
        exit_code,
    ))
}

/// The `--yes` send path: the pre-flight connection check runs the check
/// machinery's one getblockchaininfo BEFORE the one sendrawtransaction,
/// over the same verified connection. The check failing is never an
/// error that skips the report: it IS the typed refusal outcome, and the
/// caller prints the full report with nothing sent.
fn send_with_preflight(
    args: &RpcBroadcastArgs,
    hex_tx: &str,
) -> Result<RpcBroadcastOutcome, CliError> {
    let config = load_config(&args.config)?;
    let client = build_client(&config, args.profile)?;
    let preflight = match chain_probe(&client, &config, args.profile) {
        Ok(report) => report,
        Err(error) => {
            return Ok(RpcBroadcastOutcome::Refused {
                refusal: RpcBroadcastRefusal::Unreachable {
                    detail: error.to_string(),
                },
            });
        }
    };
    if !preflight.chains_match {
        return Ok(RpcBroadcastOutcome::Refused {
            refusal: RpcBroadcastRefusal::ChainMismatch { preflight },
        });
    }
    // The ONLY send in the product: one explicit user-flagged call, on
    // a node whose chain the pre-flight just verified. The outcome
    // carries the node's echoed txid (its acceptance token, parsed
    // strictly by anvil-rpc); the summary's txid stays the locally
    // computed one.
    let sent_txid = send_raw_transaction(&client, hex_tx).map_err(rpc_failure)?;
    Ok(RpcBroadcastOutcome::Sent {
        txid: sent_txid.to_string(),
        preflight,
    })
}

/// Reads and parses the config file. An unreadable file is I/O (4); a
/// malformed file is a data error (3).
fn load_config(path: &str) -> Result<Config, CliError> {
    let text = std::fs::read_to_string(path)?;
    Config::from_json_str(&text).map_err(CliError::data)
}

/// Builds the client, resolving the credential source. The stdin mode
/// reads the user name and password as two lines here (the only place
/// standard input is consumed for rpc commands).
fn build_client(config: &Config, profile: ChainProfile) -> Result<Client, CliError> {
    let auth = match &config.auth {
        AuthConfig::CookieFile { path } => Auth::CookieFile(path.clone()),
        AuthConfig::UserPassStdin => {
            let (username, password) = read_user_pass_stdin()?;
            Auth::Credentials(UsernamePassword::new(username, password))
        }
    };
    Ok(Client::new(
        config.host.clone(),
        config.effective_port(profile),
        auth,
        config.timeout(),
    ))
}

/// Reads the credential pair from standard input: the user name on the
/// first line, the password on the second (a password may contain colons,
/// so the split is at the newline, not at a colon). Never echoed anywhere.
fn read_user_pass_stdin() -> Result<(String, String), CliError> {
    let mut input = String::new();
    std::io::Read::read_to_string(&mut std::io::stdin(), &mut input)?;
    user_pass_from_text(&input)
}

/// The pure parse behind the stdin read: exactly two lines, the user name
/// then the password, surrounding whitespace trimmed, split at the FIRST
/// newline so colon-containing passwords survive. One line only is a
/// refusal, never a guessed password.
fn user_pass_from_text(text: &str) -> Result<(String, String), CliError> {
    let (username, rest) = match text.split_once('\n') {
        Some((username, rest)) => (username.trim(), rest),
        None => {
            return Err(CliError::msg(
                "expected two lines on standard input: the RPC user name, then the RPC password",
            ));
        }
    };
    let password = rest.trim();
    Ok((username.to_owned(), password.to_owned()))
}

/// The exit-code classification of an RPC failure: the transport failing
/// mid-call (socket I/O, deadline) is I/O (4); framing violations and bad
/// statuses are the node misbehaving (data, 3), as are the node's
/// refusals, auth rejections, and strict-parse failures.
fn rpc_failure(error: RpcError) -> CliError {
    match error {
        RpcError::Transport(transport) => match transport {
            TransportError::Io {
                phase: _,
                source: _,
            }
            | TransportError::Timeout { phase: _ } => CliError::RpcTransport(transport),
            TransportError::HostUnresolved
            | TransportError::PeerClosed { phase: _ }
            | TransportError::HttpStatus { status: _ }
            | TransportError::ChunkedUnsupported
            | TransportError::ContentLengthMissing
            | TransportError::BodyTooLarge {
                declared: _,
                cap: _,
            }
            | TransportError::MalformedHeaders { reason: _ } => CliError::data(transport),
        },
        RpcError::Cookie(_)
        | RpcError::Auth { status: _ }
        | RpcError::Rpc {
            code: _,
            message: _,
        }
        | RpcError::Parse(_) => CliError::data(error),
    }
}

#[cfg(test)]
mod tests;
