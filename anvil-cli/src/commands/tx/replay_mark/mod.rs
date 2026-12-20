//! `anvil tx replay-mark`: the replay-prevention convenience path (spec
//! section 15's motivating workflow).
//!
//! - Appends ONE zero-value OP_RETURN output through the canonical
//!   anvil-core `replay_mark` op; nothing else in the transaction changes
//!   and nothing reorders.
//! - The payload is exactly what the user names (`--payload-hex` hex bytes
//!   or `--message` UTF-8 bytes), or the documented 81-byte default with
//!   `--default-mark`; there is no silent payload.
//! - The marked transaction hex goes to stdout; the JSON report goes to
//!   stderr, the same channel split `tx edit` uses. The report carries the
//!   fee view (exact fee and its floor rate before and after the mark when
//!   `--prevout` covers every input, unknown-with-missing-count otherwise;
//!   a zero-value append cannot change the fee in satoshis, only the rate),
//!   the size delta, the invalidations, and the standardness warnings.

use crate::cli::ReplayMarkArgs;
use crate::commands::replay_mark_payload;
use crate::error::CliError;
use crate::output::{self, Output};
use crate::reports::{ReplayMarkFee, ReplayMarkReport};
use bitcoin::hex::{DisplayHex as _, FromHex};
use bitcoin::{Amount, Transaction};

/// Runs one `anvil tx replay-mark <TX|-> --profile NAME [...]` invocation.
pub fn run(args: ReplayMarkArgs) -> Result<Output, CliError> {
    let text = crate::commands::read_input(&args.tx)?;
    let raw = Vec::from_hex(&text).map_err(CliError::data)?;
    let tx = anvil_core::parse_tx(&raw).map_err(CliError::data)?;
    let payload = replay_mark_payload(&args.payload)?;
    let tracked = super::tracked_signatures(&text, &tx)?;
    let outcome = anvil_core::replay_mark(&tx, &payload, &tracked).map_err(CliError::data)?;
    let marked = outcome.transaction;
    let fee = fee_view(&tx, &marked, &args.prevout)?;
    let report = ReplayMarkReport {
        profile: args.profile.to_string(),
        payload_bytes: payload.len(),
        op_return_index: marked.output.len() - 1,
        vsize_before: tx.vsize(),
        vsize_after: marked.vsize(),
        fee,
        invalidated_inputs: outcome.report.invalidated_inputs,
        warnings: outcome.report.warnings,
    };
    let stderr = output::json(&report)?;
    Ok(Output::with_verdict(
        format!("{}\n", bitcoin::consensus::serialize(&marked).as_hex()),
        stderr,
        output::EXIT_OK,
    ))
}

/// The mark's fee view: the exact fee and its floor rate before and after
/// the mark when the supplied prevout values cover every input;
/// unknown-with-missing-count otherwise. The mark appends a zero-value
/// output, so the absolute fee cannot change; the rate drops because the
/// transaction grows. Nothing is fabricated.
fn fee_view(
    original: &Transaction,
    marked: &Transaction,
    specs: &[String],
) -> Result<ReplayMarkFee, CliError> {
    let values = crate::commands::prevout_values(specs)?;
    let prevouts: Vec<Option<Amount>> = original
        .input
        .iter()
        .map(|input| values.get(&input.previous_output).copied())
        .collect();
    let original_estimate = anvil_core::fee(original, &prevouts).map_err(CliError::data)?;
    let marked_estimate = anvil_core::fee(marked, &prevouts).map_err(CliError::data)?;
    match (original_estimate, marked_estimate) {
        (anvil_core::FeeEstimate::Exact(before), anvil_core::FeeEstimate::Exact(after)) => {
            // A parsed transaction always has positive vsize, so an exact
            // fee always carries a rate; `fee_rate`'s `None` guards callers
            // that bypass the parse.
            let rate_before =
                anvil_core::fee_rate(&anvil_core::FeeEstimate::Exact(before), original.vsize())
                    .expect(
                        "parsed transaction has positive vsize, so an exact fee always has a rate",
                    );
            let rate_after =
                anvil_core::fee_rate(&anvil_core::FeeEstimate::Exact(after), marked.vsize())
                    .expect(
                        "parsed transaction has positive vsize, so an exact fee always has a rate",
                    );
            Ok(ReplayMarkFee::Exact {
                fee_sats: after.to_sat(),
                // The mark appends a zero-value output: the fee in
                // satoshis cannot change. Any other delta would be an
                // arithmetic bug.
                fee_delta_sats: after
                    .to_sat()
                    .checked_sub(before.to_sat())
                    .expect("a zero-value append never lowers the fee"),
                sat_per_vbyte_floor_before: rate_before.sat_per_vbyte_floor(),
                sat_per_vbyte_floor_after: rate_after.sat_per_vbyte_floor(),
            })
        }
        (
            anvil_core::FeeEstimate::Unknown { missing_count },
            anvil_core::FeeEstimate::Unknown {
                missing_count: _same,
            },
        ) => Ok(ReplayMarkFee::Unknown { missing_count }),
        // The two estimates share one prevout slice over the same input
        // list, so the mixed shapes cannot occur; named arms keep the
        // match exhaustive.
        (
            anvil_core::FeeEstimate::Exact(_),
            anvil_core::FeeEstimate::Unknown { missing_count: _ },
        )
        | (
            anvil_core::FeeEstimate::Unknown { missing_count: _ },
            anvil_core::FeeEstimate::Exact(_),
        ) => Err(CliError::msg(
            "inconsistent fee estimates over one prevout slice",
        )),
    }
}

#[cfg(test)]
mod tests;
