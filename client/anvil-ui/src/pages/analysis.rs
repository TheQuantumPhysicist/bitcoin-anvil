//! Card 8, Analysis: fee, dust, RBF, CPFP, and replay surfaces over
//! the engine's analysis seams. The replacement-pair comparison is
//! the CLI's `tx replay-check` analysis; the page's kinds are the
//! ones the engine exposes here. Each kind's failures focus the field
//! that caused them (D-2-6).

use super::{
    chain_profile_id, fail, next_state, on_submit_and_click, prevout_line, run, state_of, text_of,
    u64_of,
};
use anvil_chain::ChainProfile;
use anvil_wasm::error::WasmError;
use web_sys::Document;

pub fn wire(doc: &Document) {
    on_submit_and_click(doc, "analysis", move |doc| {
        if state_of(doc, "analysis") == "complete" {
            let tx = text_of(doc, "analysis-tx");
            super::carry_to(doc, "create-tx", "create-tx-result-hex", &tx);
        } else {
            analyze(doc);
        }
    });
}

fn prevout_values(text: &str) -> Result<Vec<Option<u64>>, WasmError> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(prevout_line)
        .map(|value| value.map(Some))
        .collect()
}

fn analyze(doc: &Document) {
    let kind = text_of(doc, "analysis-kind");
    let tx = text_of(doc, "analysis-tx");
    let tx_b = text_of(doc, "analysis-tx-b");
    let prevouts_text = text_of(doc, "analysis-prevouts");
    let profile_id = chain_profile_id(doc);

    // A re-run starts from the empty state: an error leaves the
    // button at Analyze instead of a stale next-step label.
    next_state(doc, "analysis", "empty", "Analyze");

    // The value and rate fields pre-flight so their failures focus
    // their own fields (D-2-6); only the kinds that consume them ask.
    let values = if kind == "Fee" || kind == "RBF" || kind == "CPFP" {
        match prevout_values(&prevouts_text) {
            Ok(values) => values,
            Err(error) => {
                return fail(
                    doc,
                    "analysis",
                    "analysis-prevouts",
                    "Supply each spent output's value in whole satoshis, one per line in input order, then analyze again.",
                    &error,
                );
            }
        }
    } else {
        Vec::new()
    };
    let target = if kind == "CPFP" {
        match u64_of(doc, "analysis-target", "Target rate") {
            Ok(rate) => rate,
            Err(error) => {
                return fail(
                    doc,
                    "analysis",
                    "analysis-target",
                    "Enter the desired fee rate in sat/vB, then analyze again.",
                    &error,
                );
            }
        }
    } else {
        0
    };

    match kind.as_str() {
        "Fee" => run(
            doc,
            "analysis",
            "analysis-tx",
            "Enter the transaction's complete hexadecimal encoding, then analyze again.",
            move |doc| {
                let (estimate, vsize, rate) = anvil_wasm::tx::tx_fee_typed(&tx, &values)?;
                next_state(doc, "analysis", "complete", "Edit transaction");
                Ok(anvil_wasm::tx::tx_fee_report(&estimate, vsize, rate))
            },
        ),
        "Dust" => run(
            doc,
            "analysis",
            "analysis-tx",
            "Enter the transaction's complete hexadecimal encoding, then analyze again.",
            move |doc| {
                let checks = anvil_wasm::tx::tx_dust_typed(&tx)?;
                next_state(doc, "analysis", "complete", "Edit transaction");
                Ok(anvil_wasm::tx::tx_dust_report(&checks))
            },
        ),
        "RBF" => run(
            doc,
            "analysis",
            "analysis-tx",
            "Enter the transaction's complete hexadecimal encoding, then analyze again.",
            move |doc| {
                let args = anvil_wasm::analysis::RbfCheckArgs {
                    candidate: anvil_wasm::analysis::RbfTxSpec { tx_hex: tx.clone() },
                    candidate_prevout_values_sats: values.clone(),
                    replaced: if tx_b.is_empty() {
                        vec![]
                    } else {
                        vec![anvil_wasm::analysis::RbfTxSpec {
                            tx_hex: tx_b.clone(),
                        }]
                    },
                    replaced_prevout_values_sats: if tx_b.is_empty() {
                        vec![]
                    } else {
                        vec![values.clone()]
                    },
                    confirmed_outpoints: vec![],
                    incremental_relay_fee_sat_per_vbyte: 1,
                };
                let verdict = anvil_wasm::analysis::analysis_rbf_typed(&args)?;
                next_state(doc, "analysis", "complete", "Edit transaction");
                Ok(anvil_wasm::analysis::rbf_report(&verdict))
            },
        ),
        "CPFP" => run(
            doc,
            "analysis",
            "analysis-tx-b",
            "Enter the child transaction's hexadecimal encoding, then analyze again.",
            move |doc| {
                let view = anvil_wasm::analysis::analysis_cpfp_typed(
                    &anvil_wasm::analysis::PackageTxSpec {
                        tx_hex: tx_b.clone(),
                        prevout_values_sats: values.clone(),
                    },
                    &[anvil_wasm::analysis::PackageTxSpec {
                        tx_hex: tx.clone(),
                        prevout_values_sats: values.clone(),
                    }],
                    target,
                )?;
                next_state(doc, "analysis", "complete", "Edit transaction");
                Ok(anvil_wasm::analysis::cpfp_report(&view, target))
            },
        ),
        _ => {
            // Replay: two transactions, two profiles. The comparison
            // transaction is required: the exposure is a property of
            // the PAIR. The motivating pair is mainnet vs XBT
            // (byte-identical wire identity, different rules); the
            // counterpart profile follows this one to that pair.
            if tx_b.is_empty() {
                let error =
                    WasmError::msg("the replay comparison needs the second transaction's hex");
                return fail(
                    doc,
                    "analysis",
                    "analysis-tx-b",
                    "Enter the second transaction's hexadecimal encoding, then analyze again.",
                    &error,
                );
            }
            run(
                doc,
                "analysis",
                "analysis-tx-b",
                "Enter both transactions' hexadecimal encoding, then analyze again.",
                move |doc| {
                    let exposure = anvil_wasm::analysis::analysis_replay_typed(
                        &tx,
                        anvil_wasm::profile::parse_profile(&profile_id)?,
                        &tx_b,
                        replay_counterparty(&profile_id),
                    )?;
                    next_state(doc, "analysis", "complete", "Edit transaction");
                    Ok(anvil_wasm::analysis::replay_report(&exposure))
                },
            )
        }
    }
}

/// The replay pair's counterpart profile.
fn replay_counterparty(profile_id: &str) -> ChainProfile {
    if profile_id == "Xbt" {
        ChainProfile::Mainnet
    } else {
        ChainProfile::Xbt
    }
}
