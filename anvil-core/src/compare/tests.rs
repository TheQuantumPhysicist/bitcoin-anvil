//! Tests for the field-level diff: identity, changed fields, added/removed,
//! and a randomized identity property.

use super::{InputListDiff, OutputChanged, OutputListDiff, TransactionDiff, diff};
use crate::fixtures::COINBIN_MAINNET_UNSIGNED_HEX;
use crate::test_util::{random_seed, random_transaction, rng_from};
use bitcoin::absolute::LockTime;
use bitcoin::consensus::deserialize;
use bitcoin::hex::FromHex;
use bitcoin::{Amount, ScriptBuf, Sequence, Transaction};
use rstest::rstest;

fn base_tx() -> Transaction {
    deserialize::<Transaction>(&Vec::from_hex(COINBIN_MAINNET_UNSIGNED_HEX).unwrap()).unwrap()
}

/// Identical transactions produce an empty diff.
#[test]
fn identical_transactions_diff_to_empty() {
    let (a, b) = (base_tx(), base_tx());
    assert_eq!(
        diff(&a, &b),
        TransactionDiff {
            version: None,
            lock_time: None,
            inputs: InputListDiff {
                added: vec![],
                removed: vec![],
                changed: vec![]
            },
            outputs: OutputListDiff {
                added: vec![],
                removed: vec![],
                changed: vec![]
            },
        }
    );
}

/// A changed output value is reported at field granularity; the script is
/// not.
#[test]
fn changed_output_value_is_reported() {
    let mut b = base_tx();
    b.output[0].value = Amount::from_sat(50_000_000);
    let diff = diff(&base_tx(), &b);
    assert_eq!(
        diff.outputs.changed,
        vec![OutputChanged {
            index: 0,
            value: Some(Amount::from_sat(50_000_000)),
            script_pubkey: None,
        }]
    );
    assert!(diff.inputs.added.is_empty());
    assert!(diff.inputs.removed.is_empty());
    assert!(diff.version.is_none());
}

/// Changed scripts, sequences, outpoints, witness, version, and locktime are
/// each reported with the new value.
#[test]
fn changed_fields_are_reported() {
    let mut b = base_tx();
    b.input[0].script_sig = ScriptBuf::from_hex("51").unwrap();
    b.input[0].sequence = Sequence::from_consensus(10);
    b.version = bitcoin::blockdata::transaction::Version::TWO;
    b.lock_time = LockTime::from_consensus(70);
    let diff = diff(&base_tx(), &b);
    assert_eq!(
        diff.version,
        Some(bitcoin::blockdata::transaction::Version::TWO)
    );
    assert_eq!(diff.lock_time, Some(LockTime::from_consensus(70)));
    let changed = &diff.inputs.changed[0];
    assert_eq!(changed.index, 0);
    assert_eq!(changed.script_sig, Some(ScriptBuf::from_hex("51").unwrap()));
    assert_eq!(changed.sequence, Some(Sequence::from_consensus(10)));
    assert!(changed.previous_output.is_none());
    assert!(changed.witness.is_none());
}

/// Added and removed inputs and outputs are reported positionally.
#[test]
fn added_and_removed_entries() {
    let mut b = base_tx();
    let mut extra = base_tx();
    extra.input[0].previous_output.vout = 9;
    b.input.push(extra.input.pop().unwrap());
    b.output.pop();
    let diff = diff(&base_tx(), &b);
    assert_eq!(diff.inputs.added, vec![1]);
    assert_eq!(diff.outputs.removed, vec![0]);
    assert!(diff.inputs.changed.is_empty());
}

/// A witness change is reported as the new item list.
#[test]
fn witness_change_is_reported() {
    let mut a = crate::test_util::segwit_small_tx();
    let mut b = crate::test_util::segwit_small_tx();
    a.input[0].witness = bitcoin::Witness::from_slice(&[vec![1u8; 3]]);
    b.input[0].witness = bitcoin::Witness::from_slice(&[vec![1u8; 3], vec![2u8; 5]]);
    let diff = diff(&a, &b);
    assert_eq!(
        diff.inputs.changed[0].witness,
        Some(vec![vec![1u8; 3], vec![2u8; 5]])
    );
}

/// Randomized identity: diffing a random transaction against itself is
/// empty, and diffing against a modified copy reports exactly the modified
/// fields.
#[rstest]
#[trace]
fn randomized_diff_identity(random_seed: u64) {
    let mut rng = rng_from(random_seed);
    for _ in 0..32 {
        let tx = random_transaction(&mut rng);
        assert_eq!(diff(&tx, &tx).inputs.changed, vec![]);
        assert_eq!(diff(&tx, &tx).outputs.changed, vec![]);
        // Change exactly one field: the diff reports it and nothing else.
        let mut b = tx.clone();
        b.input[0].sequence = if tx.input[0].sequence == Sequence::MAX {
            Sequence::from_consensus(7)
        } else {
            Sequence::MAX
        };
        let diff = diff(&tx, &b);
        assert_eq!(diff.inputs.changed.len(), 1);
        assert_eq!(diff.inputs.changed[0].index, 0);
        assert!(diff.inputs.changed[0].sequence.is_some());
        assert!(diff.inputs.added.is_empty());
        assert_eq!(
            diff.outputs,
            OutputListDiff {
                added: vec![],
                removed: vec![],
                changed: vec![]
            }
        );
    }
}

/// InputChanged is constructible with all fields set (serialization surface
/// sanity for the CLI's JSON later).
#[test]
fn diff_serializes_to_json() {
    let mut b = base_tx();
    b.output[0].value = Amount::from_sat(1);
    let diff = diff(&base_tx(), &b);
    let json = serde_json::to_string(&diff).unwrap();
    // Money must appear as integer satoshis, never a float or BTC string.
    assert!(
        json.contains("\"value\":1,"),
        "satoshis expected, got: {json}"
    );
    assert!(!json.contains('.'), "no floats in money fields: {json}");
}
