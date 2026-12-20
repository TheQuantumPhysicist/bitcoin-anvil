//! `anvil tx to-psbt`: the raw-unsigned-transaction to PSBT construct
//! seam (BIP 174's creator role through anvil-psbt), the hardware
//! handoff step of the replay recipe.

use super::raw_tx;
use crate::cli::TxToPsbtArgs;
use crate::error::CliError;
use crate::output::{self, Output};
use crate::reports::{ToPsbtInputReport, ToPsbtReport, UtxoKnowledge};
use anvil_chain::ChainProfile;
use bitcoin::Transaction;

/// Runs `anvil tx to-psbt`: PSBT base64 on stdout; the per-input
/// known/unknown UTXO summary on stderr as JSON -- the same channel
/// split `tx replay-mark` uses.
pub fn run(args: TxToPsbtArgs) -> Result<Output, CliError> {
    let raw = raw_tx(&args.tx)?;
    let tx = anvil_core::parse_tx(&raw).map_err(CliError::data)?;
    let psbt = anvil_psbt::from_unsigned_tx(&tx).map_err(CliError::data)?;
    let report = report(&tx, args.profile);
    Ok(Output::with_verdict(
        format!("{}\n", anvil_psbt::to_base64(&psbt)),
        output::json(&report)?,
        output::EXIT_OK,
    ))
}

/// The report over what the transaction itself knows: outpoint and
/// sequence per input, and the typed UTXO knowledge state (the creator
/// role records no UTXO information).
fn report(tx: &Transaction, profile: ChainProfile) -> ToPsbtReport {
    ToPsbtReport {
        profile: profile.to_string(),
        txid: tx.compute_txid().to_string(),
        input_count: tx.input.len(),
        output_count: tx.output.len(),
        inputs: tx
            .input
            .iter()
            .enumerate()
            .map(|(index, input)| ToPsbtInputReport {
                index,
                outpoint_txid: input.previous_output.txid.to_string(),
                outpoint_vout: input.previous_output.vout,
                sequence: input.sequence.to_consensus_u32(),
                utxo: UtxoKnowledge::Unknown,
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests;
