//! The sighash detection and the invalidation-matrix tests.
//!
//! The detection is pinned by REAL transactions with verifiable
//! provenance (the BIP 143 vectors' signed serializations and a live
//! mainnet taproot spend): the detector must read the sighash types
//! the chain actually carries, and the matrix's cells are exercised
//! against those same kinds.

use super::{
    Commitment, CommitmentBreak, EditKind, OutputEditShape, P2SH_P2WPKH_BIP143,
    P2SH_P2WPKH_SECOND_BIP143, P2WPKH_BIP143, P2WSH_SINGLE_BIP143, P2WSH_SIX_SIGHASH_BIP143,
    SighashBase, SighashKind, SignatureVerdict, TAPROOT_SCRIPT_PATH_REAL, input_signature_kinds,
    kind_from_hash_byte, taproot_default_kind,
};
use bitcoin::consensus::Decodable;
use bitcoin::{Transaction, TxIn};

fn all() -> SighashKind {
    SighashKind {
        base: SighashBase::All,
        anyonecanpay: false,
    }
}

fn none() -> SighashKind {
    SighashKind {
        base: SighashBase::None,
        anyonecanpay: false,
    }
}

fn single() -> SighashKind {
    SighashKind {
        base: SighashBase::Single,
        anyonecanpay: false,
    }
}

fn all_acp() -> SighashKind {
    SighashKind {
        base: SighashBase::All,
        anyonecanpay: true,
    }
}

fn none_acp() -> SighashKind {
    SighashKind {
        base: SighashBase::None,
        anyonecanpay: true,
    }
}

fn single_acp() -> SighashKind {
    SighashKind {
        base: SighashBase::Single,
        anyonecanpay: true,
    }
}

fn fixture_tx(hex: &str) -> Transaction {
    let bytes: Vec<u8> =
        bitcoin::hex::FromHex::from_hex(hex.trim()).expect("a fixture hex decodes");
    Transaction::consensus_decode(&mut bytes.as_slice()).expect("a fixture tx decodes")
}

#[test]
fn the_bip143_p2sh_p2wpkh_example_carries_scriptsig_all_and_witness_all() {
    let tx = fixture_tx(P2SH_P2WPKH_BIP143);
    assert_eq!(
        input_signature_kinds(&tx, 0),
        vec![all()],
        "input 0 signs through the legacy scriptSig with SIGHASH_ALL"
    );
    assert_eq!(
        input_signature_kinds(&tx, 1),
        vec![all()],
        "input 1 signs through the witness with SIGHASH_ALL"
    );
}

#[test]
fn the_bip143_native_p2wpkh_example_carries_witness_all() {
    let tx = fixture_tx(P2WPKH_BIP143);
    assert_eq!(input_signature_kinds(&tx, 0), vec![all()]);
}

#[test]
fn the_bip143_out_of_range_single_example_carries_two_single_signatures() {
    let tx = fixture_tx(P2WSH_SINGLE_BIP143);
    assert_eq!(
        input_signature_kinds(&tx, 1),
        vec![single(), single()],
        "input 1 is a multisig whose two witness signatures are SIGHASH_SINGLE"
    );
}

#[test]
fn the_bip143_six_sighash_example_pins_all_six_der_classes() {
    let tx = fixture_tx(P2WSH_SIX_SIGHASH_BIP143);
    assert_eq!(
        input_signature_kinds(&tx, 0),
        vec![all(), none(), single(), all_acp(), none_acp(), single_acp()],
        "one real witness carries all six DER sighash types, in that byte order"
    );
}

#[test]
fn the_second_p2sh_p2wpkh_example_carries_witness_all() {
    let tx = fixture_tx(P2SH_P2WPKH_SECOND_BIP143);
    assert_eq!(input_signature_kinds(&tx, 0), vec![all()]);
}

#[test]
fn the_real_taproot_spend_carries_default_signatures_and_ignores_controls() {
    let tx = fixture_tx(TAPROOT_SCRIPT_PATH_REAL);
    let input0 = input_signature_kinds(&tx, 0);
    assert_eq!(
        input0,
        vec![taproot_default_kind(); 11],
        "every 64-byte witness item is a SIGHASH_DEFAULT signature; the control blocks and scripts must not classify"
    );
    assert_eq!(
        input_signature_kinds(&tx, 8),
        vec![taproot_default_kind(); 10],
        "the last input's ten 64-byte signatures classify, and this fixture's 65-byte control block does not (best effort by shape: a 65-byte item whose last byte names a sighash type would read as a signature -- the shape cannot tell a control block from a typed signature)"
    );
}

#[test]
fn a_nonce_or_non_der_push_yields_no_signature_kind() {
    assert_eq!(kind_from_hash_byte(0x00), None);
    assert_eq!(kind_from_hash_byte(0x05), None);
    assert_eq!(
        kind_from_hash_byte(0x14),
        None,
        "a control block's last byte is not a sighash type"
    );
}

#[test]
fn an_unsigned_input_reports_no_signatures() {
    let tx = Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn::default()],
        output: vec![],
    };
    assert!(input_signature_kinds(&tx, 0).is_empty());
    assert!(
        input_signature_kinds(&tx, 3).is_empty(),
        "an out-of-range index is empty, not a panic"
    );
}

// --- the matrix ------------------------------------------------------------

#[test]
fn an_appended_output_invalidates_all_like_commitments_only() {
    let appended = EditKind::OutputsEdited {
        shape: OutputEditShape::Appended,
    };
    for kind in [all(), all_acp(), taproot_default_kind()] {
        assert!(
            matches!(
                super::verdict_for(kind, super::SigEra::Legacy, appended, 0),
                SignatureVerdict::Invalidated {
                    reason: CommitmentBreak::OutputCommitmentChanged
                }
            ),
            "kind {kind:?} commits to all outputs: an append changes the hash"
        );
    }
    for kind in [none(), single(), single_acp(), none_acp()] {
        assert!(
            matches!(
                super::verdict_for(kind, super::SigEra::Legacy, appended, 0),
                SignatureVerdict::Unaffected { .. }
            ),
            "kind {kind:?} does not commit to the appended output"
        );
    }
}

#[test]
fn an_inserted_output_breaks_single_pairings_but_not_none() {
    let inserted = EditKind::OutputsEdited {
        shape: OutputEditShape::InsertedBefore { at: 0 },
    };
    for kind in [
        single(),
        single_acp(),
        all(),
        all_acp(),
        taproot_default_kind(),
    ] {
        assert!(
            matches!(
                super::verdict_for(kind, super::SigEra::Legacy, inserted, 0),
                SignatureVerdict::Invalidated { .. }
            ),
            "kind {kind:?} breaks under an output insert at its own index"
        );
    }
    for kind in [none(), none_acp()] {
        assert!(matches!(
            super::verdict_for(kind, super::SigEra::Legacy, inserted, 0),
            SignatureVerdict::Unaffected { .. }
        ));
    }
    // An insert AFTER the signature's index leaves output[nIn] where
    // it was: the SINGLE pairing survives (every era's preimage).
    let inserted_after = EditKind::OutputsEdited {
        shape: OutputEditShape::InsertedBefore { at: 2 },
    };
    for kind in [single(), single_acp()] {
        assert!(
            matches!(
                super::verdict_for(kind, super::SigEra::Legacy, inserted_after, 0),
                SignatureVerdict::Unaffected { .. }
            ),
            "a tail insert does not shift the SINGLE pairing"
        );
        assert!(matches!(
            super::verdict_for(
                taproot_default_kind(),
                super::SigEra::Taproot,
                inserted_after,
                0
            ),
            SignatureVerdict::Invalidated { .. }
        ));
    }
}

#[test]
fn a_reshaped_output_set_breaks_single_and_all_but_not_none() {
    let reshaped = EditKind::OutputsEdited {
        shape: OutputEditShape::OutputSetReshaped,
    };
    for kind in [all(), single(), single_acp(), taproot_default_kind()] {
        assert!(matches!(
            super::verdict_for(kind, super::SigEra::Legacy, reshaped, 0),
            SignatureVerdict::Invalidated { .. }
        ));
    }
    for kind in [none(), none_acp()] {
        assert!(matches!(
            super::verdict_for(kind, super::SigEra::Legacy, reshaped, 0),
            SignatureVerdict::Unaffected { .. }
        ));
    }
}

#[test]
fn an_input_set_edit_spares_anyonecanpay_signatures() {
    let others = EditKind::InputSetEdited {
        changed_outpoint_index: None,
    };
    for kind in [all(), none(), single(), taproot_default_kind()] {
        assert!(
            matches!(
                super::verdict_for(kind, super::SigEra::Legacy, others, 0),
                SignatureVerdict::Invalidated {
                    reason: CommitmentBreak::InputVectorChanged
                }
            ),
            "a non-ACP signature commits to the input vector"
        );
    }
    for kind in [all_acp(), none_acp(), single_acp()] {
        assert!(matches!(
            super::verdict_for(kind, super::SigEra::Legacy, others, 0),
            SignatureVerdict::Unaffected { .. }
        ));
    }
    let own = EditKind::InputSetEdited {
        changed_outpoint_index: Some(0),
    };
    for kind in [all_acp(), none_acp(), single_acp()] {
        assert!(matches!(
            super::verdict_for(kind, super::SigEra::Legacy, own, 0),
            SignatureVerdict::Invalidated {
                reason: CommitmentBreak::OwnOutpointChanged
            }
        ));
        // ANOTHER ACP input's removal leaves this signature standing.
        assert!(matches!(
            super::verdict_for(kind, super::SigEra::Legacy, own, 1),
            SignatureVerdict::Unaffected { .. }
        ));
    }
}

#[test]
fn a_version_edit_invalidates_every_signature_in_every_era() {
    // Every era's preimage serializes nVersion (the legacy preimage is
    // the modified full serialization; BIP 143 and BIP 341 hash the
    // version explicitly), so no type in any era survives the edit.
    let edit = EditKind::VersionEdited;
    for kind in [all(), none(), single(), all_acp(), none_acp(), single_acp()] {
        assert!(
            matches!(
                super::verdict_for(kind, super::SigEra::Legacy, edit, 0),
                SignatureVerdict::Invalidated { .. }
            ),
            "the legacy preimage serializes the version"
        );
    }
    for era in [
        super::SigEra::Legacy,
        super::SigEra::SegwitV0,
        super::SigEra::Taproot,
    ] {
        assert!(matches!(
            super::verdict_for(taproot_default_kind(), era, edit, 0),
            SignatureVerdict::Invalidated { .. }
        ));
    }
}

#[test]
fn another_inputs_sequence_edit_frees_segwit_none_and_single_but_not_taproot() {
    let edit = EditKind::SequenceEdited { edited_index: 1 };
    // BIP 143 zeroes hash_sequences under NONE and SINGLE: another
    // input's sequence is free (the probe pinned it against
    // rust-bitcoin's own signing encoder).
    for kind in [none(), single(), none_acp(), single_acp()] {
        assert!(
            matches!(
                super::verdict_for(kind, super::SigEra::SegwitV0, edit, 0),
                SignatureVerdict::Unaffected { .. }
            ),
            "kind {kind:?}: BIP 143 commits only the own sequence under NONE and SINGLE"
        );
    }
    // BIP 341 commits all four input arrays under every non-ACP type:
    // the divergence the era distinction exists for.
    for kind in [none(), single()] {
        assert!(matches!(
            super::verdict_for(kind, super::SigEra::Taproot, edit, 0),
            SignatureVerdict::Invalidated { .. }
        ));
    }
    // And ALL breaks in every era.
    for era in [
        super::SigEra::Legacy,
        super::SigEra::SegwitV0,
        super::SigEra::Taproot,
    ] {
        assert!(matches!(
            super::verdict_for(all(), era, edit, 0),
            SignatureVerdict::Invalidated { .. }
        ));
    }
}

#[test]
fn a_locktime_edit_invalidates_every_signature() {
    let edit = EditKind::LockTimeEdited;
    for kind in [
        all(),
        none(),
        single(),
        all_acp(),
        none_acp(),
        single_acp(),
        taproot_default_kind(),
    ] {
        assert!(matches!(
            super::verdict_for(kind, super::SigEra::Legacy, edit, 0),
            SignatureVerdict::Invalidated {
                reason: CommitmentBreak::FieldChanged { field: "locktime" }
            }
        ));
    }
}

#[test]
fn a_sequence_edit_invalidates_even_none_and_single_their_own() {
    let edit = EditKind::SequenceEdited { edited_index: 0 };
    for kind in [all(), none(), single(), taproot_default_kind()] {
        assert!(matches!(
            super::verdict_for(kind, super::SigEra::Legacy, edit, 0),
            SignatureVerdict::Invalidated {
                reason: CommitmentBreak::OwnSequenceChanged
            }
        ));
    }
    for kind in [all_acp(), none_acp(), single_acp()] {
        assert!(
            matches!(
                super::verdict_for(kind, super::SigEra::Legacy, edit, 1),
                SignatureVerdict::Unaffected { .. }
            ),
            "another input's sequence is invisible to ANYONECANPAY"
        );
    }
}

#[test]
fn the_unaffected_verdict_names_the_commitment() {
    let verdict = super::verdict_for(
        none(),
        super::SigEra::Legacy,
        EditKind::OutputsEdited {
            shape: OutputEditShape::Appended,
        },
        0,
    );
    let SignatureVerdict::Unaffected { commitment } = verdict else {
        panic!("NONE survives an append");
    };
    assert_eq!(commitment.outputs, "no outputs");
    assert_eq!(
        commitment.inputs,
        "the whole input vector (every outpoint, in order)"
    );
    let verdict = super::verdict_for(
        single_acp(),
        super::SigEra::Legacy,
        EditKind::OutputsEdited {
            shape: OutputEditShape::Appended,
        },
        0,
    );
    let SignatureVerdict::Unaffected {
        commitment:
            Commitment {
                inputs,
                outputs: _,
                also: _,
            },
    } = verdict
    else {
        panic!("SINGLE|ANYONECANPAY survives an append");
    };
    assert_eq!(inputs, "only this input's outpoint, script and amount");
}
