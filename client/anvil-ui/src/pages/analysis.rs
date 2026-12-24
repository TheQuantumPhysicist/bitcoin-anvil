//! Card 8, Analysis: fee, dust, RBF, CPFP, and replay surfaces over
//! the engine's analysis seams. The replacement-pair comparison is
//! the CLI's `tx replay-check` analysis; the page's kinds are the
//! ones the engine exposes here. Each kind's failures focus the field
//! that caused them (D-2-6).

use super::{
    chain_profile_id, create_tx, fail, next_state, on_submit_and_click, prevout_line, run,
    state_of, text_of, u64_of,
};
use crate::dom::element;
use anvil_chain::ChainProfile;
use anvil_wasm::error::WasmError;
use web_sys::Document;

/// The selected calculation's parameters, and only those (D-2-3: a
/// field the page hides teaches nothing; a visible one lies about
/// what the calculation consumes). Kind → the input ids it uses.
const PARAMETERS: &[(&str, &[&str])] = &[
    ("Fee", &["analysis-tx", "analysis-prevouts"]),
    ("Dust", &["analysis-tx"]),
    (
        "RBF",
        &[
            "analysis-tx",
            "analysis-tx-b",
            "analysis-prevouts",
            "analysis-prevouts-b",
        ],
    ),
    (
        "CPFP",
        &[
            "analysis-tx",
            "analysis-tx-b",
            "analysis-prevouts",
            "analysis-prevouts-b",
            "analysis-target",
        ],
    ),
    ("Replay", &["analysis-tx", "analysis-tx-b"]),
];

/// Shows only the selected calculation's parameter fields. A field
/// several calculations share (the transaction) is set once: its
/// visibility follows the SELECTED kind's set, not the last tuple
/// that mentions it.
fn sync_parameters(doc: &Document) {
    let kind = text_of(doc, "analysis-kind");
    let (first, second) = match kind.as_str() {
        "CPFP" => ("Parent", "Child"),
        "RBF" => ("Replaced", "Replacement"),
        "Replay" => (
            "Transaction A (selected profile)",
            "Transaction B (other side of BTC mainnet / XBT)",
        ),
        _ => ("Transaction", "Comparison"),
    };
    for (id, role, values) in [
        ("analysis-label", first, "values-label"),
        ("analysis-label-b", second, "values-label-b"),
    ] {
        element::<web_sys::HtmlElement>(doc, id).set_text_content(Some(role));
        element::<web_sys::HtmlElement>(doc, values)
            .set_text_content(Some(&format!("{role} previous output values (sats)")));
    }
    let shown = PARAMETERS
        .iter()
        .find(|(name, _)| *name == kind)
        .map(|(_, ids)| *ids)
        .unwrap_or(&[]);
    let mut seen: Vec<&str> = Vec::new();
    for (_, ids) in PARAMETERS {
        for id in *ids {
            if seen.contains(id) {
                continue;
            }
            seen.push(id);
            crate::dom::set_field_hidden(doc, id, !shown.contains(id));
        }
    }
}

pub fn wire(doc: &Document) {
    sync_parameters(doc);
    for (source, values) in [
        ("analysis-tx", "analysis-prevouts"),
        ("analysis-tx-b", "analysis-prevouts-b"),
    ] {
        let field = element::<web_sys::HtmlTextAreaElement>(doc, values);
        crate::dom::listen(
            &element::<web_sys::HtmlTextAreaElement>(doc, source),
            "input",
            move |_: web_sys::Event| field.set_value(""),
        );
    }
    let kind = element::<web_sys::HtmlSelectElement>(doc, "analysis-kind");
    let doc_handle = doc.clone();
    crate::dom::listen(&kind, "change", move |_: web_sys::Event| {
        sync_parameters(&doc_handle);
    });
    on_submit_and_click(doc, "analysis", move |doc| {
        if state_of(doc, "analysis") == "complete" {
            // Edit transaction: the examined transaction loads into the
            // builder's EDITABLE rows (the shared loader), not into a
            // hidden result field.
            let tx = text_of(doc, "analysis-tx");
            create_tx::load_into_builder(doc, &tx);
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

const AMOUNT_HELP: &str =
    "Check each previous output amount in input order. The total must cover all outputs.";

fn pair_refusal(error: anvil_wasm::analysis::PairError) -> super::ClassifiedRefusal {
    use anvil_wasm::analysis::PairError;
    let (field, corrective) = match error {
        PairError::OriginalTx(_) => ("analysis-tx", "Enter a transaction with unique inputs."),
        PairError::OriginalValues(_) => ("analysis-prevouts", AMOUNT_HELP),
        PairError::ComparisonValues(_) => ("analysis-prevouts-b", AMOUNT_HELP),
        PairError::ComparisonTx(_) => (
            "analysis-tx-b",
            "Enter a comparison transaction referencing the correct outputs.",
        ),
    };
    super::ClassifiedRefusal {
        field,
        corrective,
        error: error.into_error(),
    }
}

fn analyze(doc: &Document) {
    let kind = text_of(doc, "analysis-kind");
    let tx = text_of(doc, "analysis-tx");
    let tx_b = text_of(doc, "analysis-tx-b");
    let paired = kind == "RBF" || kind == "CPFP";
    let profile_id = chain_profile_id(doc);

    // A re-run starts from the empty state: an error leaves the
    // button at Analyze instead of a stale next-step label.
    next_state(doc, "analysis", "empty", "Analyze");

    let mut values = Vec::new();
    let mut values_b = Vec::new();
    if paired || kind == "Replay" || kind == "Fee" {
        let mut counts = Vec::new();
        for (id, hex) in [("analysis-tx", &tx), ("analysis-tx-b", &tx_b)]
            .into_iter()
            .take(if kind == "Fee" { 1 } else { 2 })
        {
            match anvil_wasm::support::parse_tx_hex(hex) {
                Ok(parsed) => {
                    if kind != "Replay"
                        && let Err(error) = anvil_wasm::analysis::unique_inputs(&parsed)
                    {
                        return fail(
                            doc,
                            "analysis",
                            id,
                            "Enter a transaction with unique inputs.",
                            &error,
                        );
                    }
                    counts.push(parsed.input.len());
                }
                Err(error) => {
                    return fail(
                        doc,
                        "analysis",
                        id,
                        "Enter this transaction's complete hexadecimal encoding.",
                        &error,
                    );
                }
            }
        }
        if kind != "Replay" {
            for ((id, destination), count) in [
                ("analysis-prevouts", &mut values),
                ("analysis-prevouts-b", &mut values_b),
            ]
            .into_iter()
            .zip(counts)
            {
                match prevout_values(&text_of(doc, id)) {
                    Ok(parsed) if parsed.len() == count => *destination = parsed,
                    Ok(parsed) => {
                        return fail(
                            doc,
                            "analysis",
                            id,
                            "Supply one amount per input in order.",
                            &WasmError::msg(format!(
                                "Expected {count} previous output values, received {}.",
                                parsed.len()
                            )),
                        );
                    }
                    Err(error) => {
                        return fail(
                            doc,
                            "analysis",
                            id,
                            "Enter whole sats in input order.",
                            &error,
                        );
                    }
                }
            }
        }
    }
    let target = if kind == "CPFP" {
        match u64_of(doc, "analysis-target", "Target rate (sat/vB)", 1..=u64::MAX) {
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
            "analysis-prevouts",
            AMOUNT_HELP,
            move |doc| {
                let (estimate, vsize, _rate) = anvil_wasm::tx::tx_fee_typed(&tx, &values)?;
                next_state(doc, "analysis", "complete", "Edit transaction");
                // The rate's exact/estimated label follows the
                // transaction's own completeness (the engine's
                // unsigned-inputs distinction, the build report's
                // phrase; the round-14 finding).
                let unsigned = anvil_wasm::tx::unsigned_inputs_present(&tx);
                Ok(anvil_wasm::tx::tx_fee_report(&estimate, vsize, unsigned))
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
        "RBF" => super::run_classified(doc, "analysis", move |doc| {
            let args = anvil_wasm::analysis::RbfCheckArgs {
                candidate: anvil_wasm::analysis::RbfTxSpec { tx_hex: tx_b },
                candidate_prevout_values_sats: values_b,
                replaced: vec![anvil_wasm::analysis::RbfTxSpec { tx_hex: tx }],
                replaced_prevout_values_sats: vec![values],
                confirmed_outpoints: vec![],
                incremental_relay_fee_sat_per_vbyte: 1,
            };
            let verdict = anvil_wasm::analysis::analysis_rbf_typed(&args).map_err(pair_refusal)?;
            next_state(doc, "analysis", "complete", "Edit transaction");
            Ok(anvil_wasm::analysis::rbf_report(&verdict))
        }),
        "CPFP" => super::run_classified(doc, "analysis", move |doc| {
            let view = anvil_wasm::analysis::analysis_cpfp_typed(
                &anvil_wasm::analysis::PackageTxSpec {
                    tx_hex: tx_b,
                    prevout_values_sats: values_b,
                },
                &[anvil_wasm::analysis::PackageTxSpec {
                    tx_hex: tx,
                    prevout_values_sats: values,
                }],
                target,
            )
            .map_err(pair_refusal)?;
            next_state(doc, "analysis", "complete", "Edit transaction");
            Ok(anvil_wasm::analysis::cpfp_report(&view, target))
        }),
        _ => {
            let counterpart = match profile_id.as_str() {
                "Mainnet" => ChainProfile::Xbt,
                "Xbt" => ChainProfile::Mainnet,
                _ => {
                    return fail(
                        doc,
                        "analysis",
                        "chain-profile",
                        "Select BTC mainnet or XBT.",
                        &WasmError::msg("Replay comparison requires BTC mainnet and XBT."),
                    );
                }
            };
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
                        counterpart,
                    )?;
                    next_state(doc, "analysis", "complete", "Edit transaction");
                    Ok(anvil_wasm::analysis::replay_report(&exposure))
                },
            )
        }
    }
}
