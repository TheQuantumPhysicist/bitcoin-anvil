//! Method-surface tests: pinned Core-shaped fixtures parse into the typed
//! structs; money fields are exact; malformed shapes refuse.

use super::{
    MempoolEntry, Replaceable, SmartFeeEstimate, estimate_smart_fee, get_blockchain_info,
    get_mempool_entry, get_raw_transaction_verbose, get_tx_out, send_raw_transaction,
};
use crate::error::RpcError;
use crate::test_util::{MockNode, ScriptedReply, rpc_error, rpc_success};
use bitcoin::Txid;
use std::str::FromStr as _;
use std::time::Duration;

/// A client aimed at the mock with a generous budget.
fn client_at(addr: std::net::SocketAddr) -> crate::client::Client {
    crate::client::Client::new(
        addr.ip().to_string(),
        addr.port(),
        crate::auth::Auth::Credentials(crate::auth::UsernamePassword::new(
            String::from("user"),
            String::from("pass"),
        )),
        Duration::from_secs(10),
    )
}

/// Pinned fixture: Core v32-style getblockchaininfo on regtest (trimmed to
/// the consumed fields plus extras a newer Core adds).
const BLOCKCHAIN_INFO_RESULT: &str = r#"{
    "chain": "regtest", "blocks": 101, "headers": 101,
    "bestblockhash": "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206",
    "verificationprogress": 1, "initialblockdownload": false, "size_on_disk": 12345,
    "warnings": []
}"#;

#[test]
fn blockchain_info_parses_the_pinned_fixture() {
    let mock = MockNode::canned(ScriptedReply::ok(&rpc_success(BLOCKCHAIN_INFO_RESULT)));
    let client = client_at(mock.addr);
    let info = get_blockchain_info(&client).unwrap();
    assert_eq!(info.chain, "regtest");
    assert_eq!(info.blocks, 101);
    assert_eq!(info.headers, 101);
    assert!(!info.initial_block_download);
    // The request was one JSON-RPC call with no params.
    let received = mock.received();
    assert_eq!(received.len(), 1);
    assert!(
        received[0]
            .body_text()
            .contains(r#""method":"getblockchaininfo""#),
        "{}",
        received[0].body_text()
    );
}

/// Pinned fixture: a verbose getrawtransaction of the Coinbin signed test
/// vector (mainnet), shaped like Core's reply (confirmed).
const RAW_TX_VERBOSE_RESULT: &str = r#"{
    "txid": "a6e265dc99e6af2f85ed2f2c1e3a4e3b6a0d3e5f7b8c9d0e1f2a3b4c5d6e7f80",
    "hash": "a6e265dc99e6af2f85ed2f2c1e3a4e3b6a0d3e5f7b8c9d0e1f2a3b4c5d6e7f80",
    "version": 1, "size": 226, "vsize": 226, "weight": 904, "locktime": 0,
    "vin": [ { "txid": "f2b3eb2deb76566e7324307cd47c35eeb88413f971d88519859b1834307ecfec",
               "vout": 1, "sequence": 4294967295 } ],
    "vout": [ { "value": 0.94000000, "n": 0,
                "scriptPubKey": { "asm": "OP_DUP OP_HASH160 ...", "hex": "76a914...", "type": "pubkeyhash" } } ],
    "hex": "0100000001...",
    "blockhash": "000000000933ea01ad0ee98420977970aec7d64f6b2c8ece1009ee4b8a9a5bdd",
    "confirmations": 21, "time": 1700000000, "blocktime": 1700000000
}"#;

#[test]
fn verbose_transaction_parses_with_typed_ids() {
    let mock = MockNode::canned(ScriptedReply::ok(&rpc_success(RAW_TX_VERBOSE_RESULT)));
    let client = client_at(mock.addr);
    let tx = get_raw_transaction_verbose(
        &client,
        "a6e265dc99e6af2f85ed2f2c1e3a4e3b6a0d3e5f7b8c9d0e1f2a3b4c5d6e7f80",
    )
    .unwrap();
    assert_eq!(
        tx.txid,
        Txid::from_str("a6e265dc99e6af2f85ed2f2c1e3a4e3b6a0d3e5f7b8c9d0e1f2a3b4c5d6e7f80").unwrap()
    );
    assert_eq!(tx.confirmations, Some(21));
    assert!(tx.blockhash.is_some());
}

/// Pinned fixture: gettxout for one UTXO. The value token is the EXACT
/// money path; the shape mirrors Core's reply.
const TXOUT_RESULT: &str = r#"{
    "bestblock": "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206",
    "confirmations": 5,
    "value": 0.94000000,
    "scriptPubKey": { "asm": "OP_DUP OP_HASH160 097072524438d003d23a2f23edb65aae1bb3e469 OP_EQUALVERIFY OP_CHECKSIG",
                      "hex": "76a914097072524438d003d23a2f23edb65aae1bb3e46988ac", "type": "pubkeyhash" },
    "coinbase": false
}"#;

#[test]
fn txout_value_is_exact_sats() {
    let mock = MockNode::canned(ScriptedReply::ok(&rpc_success(TXOUT_RESULT)));
    let client = client_at(mock.addr);
    let txout = get_tx_out(&client, "f2b3", 1).unwrap().unwrap();
    assert_eq!(txout.value_sats, 94_000_000);
    assert_eq!(txout.confirmations, 5);
    assert_eq!(
        txout.script_pubkey.hex,
        "76a914097072524438d003d23a2f23edb65aae1bb3e46988ac"
    );
}

#[test]
fn txout_null_result_means_absent() {
    let mock = MockNode::canned(ScriptedReply::ok(&rpc_success("null")));
    let client = client_at(mock.addr);
    assert_eq!(get_tx_out(&client, "f2b3", 1).unwrap(), None);
}

/// Pinned fixture: a pre-32 mempool entry with replaceability unknown.
const MEMPOOL_ENTRY_RESULT: &str = r#"{
    "vsize": 226, "weight": 904, "time": 1700000000, "height": 101,
    "fees": { "base": 0.00001000, "modified": 0.00001000, "ancestor": 0.00001000, "descendant": 0.00001000 },
    "descendantcount": 1, "descendantsize": 226, "descendantfees": 1000,
    "bip125-replaceable": "unknown"
}"#;

#[test]
fn mempool_entry_parses_fees_exactly_and_replaceability() {
    let mock = MockNode::canned(ScriptedReply::ok(&rpc_success(MEMPOOL_ENTRY_RESULT)));
    let client = client_at(mock.addr);
    let entry: MempoolEntry = get_mempool_entry(&client, "a6e2").unwrap();
    assert_eq!(entry.vsize, 226);
    assert_eq!(entry.fees.base_sats, 1_000);
    assert_eq!(entry.bip125_replaceable, Some(Replaceable::Unknown));
}

/// Pinned fixture: a Core 32.1.0 `getmempoolentry` reply, captured by
/// demo/regtest/run-regtest.sh (node subversion /Satoshi:32.1.0/ recorded
/// in the run manifest). Core 32 removed `bip125-replaceable` from the
/// reply; the shape must parse with the field absent.
const MEMPOOL_ENTRY_CORE32_RESULT: &str = r#"{
    "vsize_adjusted": 110, "vsize": 110, "vsize_bip141": 110, "weight": 437,
    "time": 1797807890, "height": 101,
    "descendantcount": 1, "descendantsize": 110, "ancestorcount": 1, "ancestorsize": 110,
    "wtxid": "558dd1cf8cd3ed69f32c6edd06389569a51ffdba69c9690e4702a7a04a074ffe",
    "chunkweight": 437,
    "fees": { "base": 0.00100000, "modified": 0.00100000, "ancestor": 0.00100000, "descendant": 0.00100000, "chunk": 0.00100000 },
    "depends": [], "spentby": [], "unbroadcast": true
}"#;

#[test]
fn mempool_entry_core32_shape_without_replaceability_parses() {
    let mock = MockNode::canned(ScriptedReply::ok(&rpc_success(MEMPOOL_ENTRY_CORE32_RESULT)));
    let client = client_at(mock.addr);
    let entry: MempoolEntry = get_mempool_entry(&client, "a6e2").unwrap();
    assert_eq!(entry.vsize, 110);
    assert_eq!(entry.fees.base_sats, 100_000);
    assert_eq!(entry.bip125_replaceable, None);
}

#[test]
fn mempool_entry_replaceability_bools_parse() {
    let true_shape = r#"{"vsize":1,"fees":{"base":0.00000001},"bip125-replaceable":true}"#;
    let false_shape = r#"{"vsize":1,"fees":{"base":0.00000001},"bip125-replaceable":false}"#;
    let parse = |text| {
        serde_json::from_str::<MempoolEntry>(text)
            .unwrap()
            .bip125_replaceable
    };
    assert_eq!(parse(true_shape), Some(Replaceable::Replaceable));
    assert_eq!(parse(false_shape), Some(Replaceable::Final));
    let error = serde_json::from_str::<MempoolEntry>(
        r#"{"vsize":1,"fees":{"base":0.00000001},"bip125-replaceable":"maybe"}"#,
    )
    .unwrap_err();
    assert!(error.to_string().contains("unknown variant"), "{error}");
}

#[test]
fn fee_estimate_parses_the_feerate_exactly() {
    let mock = MockNode::canned(ScriptedReply::ok(&rpc_success(
        r#"{"feerate": 0.00001234, "blocks": 6}"#,
    )));
    let client = client_at(mock.addr);
    let estimate = estimate_smart_fee(&client, 6).unwrap();
    match estimate.view() {
        super::FeeView::Rate {
            sat_per_kvbyte,
            blocks,
        } => {
            assert_eq!(sat_per_kvbyte, 1_234);
            assert_eq!(blocks, 6);
        }
        other => panic!("expected a rate, got {other:?}"),
    }
}

#[test]
fn fee_estimate_insufficient_data_is_typed() {
    let mock = MockNode::canned(ScriptedReply::ok(&rpc_success(
        r#"{"errors": ["Insufficient data or no feerate found"], "blocks": 6}"#,
    )));
    let client = client_at(mock.addr);
    let estimate: SmartFeeEstimate = estimate_smart_fee(&client, 6).unwrap();
    match estimate.view() {
        super::FeeView::Insufficient { blocks, errors } => {
            assert_eq!(blocks, 6);
            assert_eq!(
                errors,
                vec![String::from("Insufficient data or no feerate found")]
            );
        }
        other => panic!("expected Insufficient, got {other:?}"),
    }
}

#[test]
fn fee_estimate_without_feerate_or_errors_is_shapeless() {
    let mock = MockNode::canned(ScriptedReply::ok(&rpc_success(r#"{"blocks": 6}"#)));
    let client = client_at(mock.addr);
    let estimate = estimate_smart_fee(&client, 6).unwrap();
    assert_eq!(estimate.view(), super::FeeView::Shapeless { blocks: 6 });
}

#[test]
fn send_raw_transaction_parses_the_node_echoed_txid() {
    // Pinned reply shape: Core's sendrawtransaction result is the accepted
    // transaction's txid as a JSON string (pinned Bitcoin Core 32.1.0,
    // captured by demo/regtest/run-regtest.sh; the node echoed exactly
    // this id for a broadcast the harness sent).
    let mock = MockNode::canned(ScriptedReply::ok(&rpc_success(
        r#""d701a7b74c8061d16924363f9029defdb556e4f2ab82ec5cfab3bf60cbb8b1e2""#,
    )));
    let client = client_at(mock.addr);
    let txid = send_raw_transaction(&client, "0100000001").unwrap();
    assert_eq!(
        txid,
        Txid::from_str("d701a7b74c8061d16924363f9029defdb556e4f2ab82ec5cfab3bf60cbb8b1e2").unwrap()
    );
    let received = mock.received();
    assert_eq!(received.len(), 1);
    assert!(
        received[0]
            .body_text()
            .contains(r#""method":"sendrawtransaction""#),
        "{}",
        received[0].body_text()
    );
}

#[test]
fn send_raw_transaction_null_result_is_a_strict_refusal() {
    // A method that promises a txid refuses a null success result; the
    // former unit-type parse accepted any shape here and hid real ones.
    let mock = MockNode::canned(ScriptedReply::ok(&rpc_success("null")));
    let client = client_at(mock.addr);
    let error = send_raw_transaction(&client, "0100000001").unwrap_err();
    assert!(error.to_string().contains("null result"), "{error}");
}

#[test]
fn send_raw_transaction_policy_refusal_is_the_typed_rpc_error() {
    // Core refuses a low-fee raw transaction with error -26.
    let mock = MockNode::canned(ScriptedReply::ok(&rpc_error(
        -26,
        "insufficient fee (including all parent fees): 8 sat/kvB waiting < 1 sat/kvB minimum",
    )));
    let client = client_at(mock.addr);
    let error = send_raw_transaction(&client, "0100000001").unwrap_err();
    match error {
        RpcError::Rpc { code, message } => {
            assert_eq!(code, -26);
            assert!(message.contains("insufficient fee"));
        }
        other => panic!("expected an Rpc refusal, got {other:?}"),
    }
}

#[test]
fn wrong_chain_name_still_parses_as_info() {
    // The CHAIN CHECK is the CLI's refusal; the method surface reports the
    // node's chain verbatim. A mismatched chain is data, not a parse error.
    let mock = MockNode::canned(ScriptedReply::ok(&rpc_success(
        r#"{"chain": "test", "blocks": 0, "headers": 0, "bestblockhash": "h", "initialblockdownload": true}"#,
    )));
    let client = client_at(mock.addr);
    let info = get_blockchain_info(&client).unwrap();
    assert_eq!(info.chain, "test");
}

#[test]
fn missing_required_field_is_a_strict_parse_refusal() {
    // A response missing "chain" must refuse, not default: strict parse.
    let mock = MockNode::canned(ScriptedReply::ok(&rpc_success(
        r#"{"blocks": 0, "headers": 0, "bestblockhash": "h", "initialblockdownload": false}"#,
    )));
    let client = client_at(mock.addr);
    let error = get_blockchain_info(&client).unwrap_err();
    assert!(
        error.to_string().contains("missing field `chain`"),
        "{error}"
    );
}

#[test]
fn txout_value_beyond_eight_decimals_is_refused() {
    // A node that prints a ninth decimal is not Core's documented format;
    // the exact parser refuses instead of rounding.
    let mock = MockNode::canned(ScriptedReply::ok(&rpc_success(
        r#"{"value": 0.940000001, "confirmations": 5, "scriptPubKey": {"hex": "76"}}"#,
    )));
    let client = client_at(mock.addr);
    let error = get_tx_out(&client, "f2b3", 1).unwrap_err();
    assert!(error.to_string().contains("fractional"), "{error}");
}

#[test]
fn verbose_transaction_of_a_garbage_txid_is_a_parse_refusal() {
    let mock = MockNode::canned(ScriptedReply::ok(&rpc_success(
        r#"{"txid": "not-a-txid", "hex": "0100", "confirmations": 1, "blockhash": null}"#,
    )));
    let client = client_at(mock.addr);
    let error = get_raw_transaction_verbose(&client, "not-a-txid").unwrap_err();
    match error {
        RpcError::Parse(_) => {}
        other => panic!("expected a strict-parse refusal, got {other:?}"),
    }
}
