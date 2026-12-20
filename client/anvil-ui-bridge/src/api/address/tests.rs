//! Bridge-level tests for the address and chain tools.

use super::{
    AddressPayloadFrb, AddressVerdictFrb, address_compare, address_decode, address_from_pubkey,
};
use crate::api::BridgeError;

#[test]
fn decode_of_a_mainnet_p2pkh_address_reports_kind_and_payload() {
    let report = address_decode(
        "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH".to_owned(),
        crate::api::ChainProfileFrb::Mainnet,
    )
    .unwrap();
    assert_eq!(report.profile, crate::api::ChainProfileFrb::Mainnet);
    assert!(matches!(report.kind, super::AddressKindFrb::P2pkh));
    match report.payload {
        AddressPayloadFrb::PubkeyHash { hash160_hex } => {
            // hash160 of the compressed generator key; its P2WPKH twin
            // is BIP 173's bech32 example (asserted next test).
            assert_eq!(hash160_hex, "751e76e8199196d454941c45d1b3a323f1433bd6");
        }
        other => panic!("expected a pubkey-hash payload, got {other:?}"),
    }
    assert_eq!(report.original, "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH");
}

#[test]
fn decode_of_a_bech32_address_carries_version_and_program() {
    let report = address_decode(
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4".to_owned(),
        crate::api::ChainProfileFrb::Mainnet,
    )
    .unwrap();
    assert!(matches!(report.kind, super::AddressKindFrb::P2wpkh));
    match report.payload {
        AddressPayloadFrb::Witness {
            version,
            program_hex,
        } => {
            assert_eq!(version, 0);
            assert_eq!(program_hex, "751e76e8199196d454941c45d1b3a323f1433bd6");
        }
        other => panic!("expected a witness payload, got {other:?}"),
    }
}

#[test]
fn decode_names_both_sides_on_a_wrong_network() {
    let error = address_decode(
        "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH".to_owned(),
        crate::api::ChainProfileFrb::Testnet3,
    )
    .unwrap_err();
    match error {
        BridgeError::Rejected { detail } => {
            assert!(
                detail.contains("Testnet3") && detail.contains("Mainnet"),
                "the error names both sides: {detail}"
            );
        }
    }
}

#[test]
fn compare_of_two_spellings_of_one_address_is_same_recipient() {
    // Same 20-byte payload: the P2PKH base58 form and nothing else
    // encodes it under one profile; compare the address against
    // itself to pin the identical-payload arm.
    let verdict = address_compare(
        "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH".to_owned(),
        "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH".to_owned(),
        crate::api::ChainProfileFrb::Mainnet,
    )
    .unwrap();
    match verdict {
        AddressVerdictFrb::SameRecipient { kind, payload_hex } => {
            assert!(matches!(kind, super::AddressKindFrb::P2pkh));
            assert_eq!(payload_hex, "751e76e8199196d454941c45d1b3a323f1433bd6");
        }
        other => panic!("expected SameRecipient, got {other:?}"),
    }
}

#[test]
fn compare_of_two_distinct_addresses_reports_the_difference_typed() {
    let other =
        anvil_keys::address::p2pkh_from_pubkey_hash([2u8; 20], anvil_chain::ChainProfile::Mainnet)
            .to_string();
    let verdict = address_compare(
        "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH".to_owned(),
        other,
        crate::api::ChainProfileFrb::Mainnet,
    )
    .unwrap();
    match verdict {
        AddressVerdictFrb::SameKindDifferentPayload { kind } => {
            assert!(matches!(kind, super::AddressKindFrb::P2pkh));
        }
        AddressVerdictFrb::DifferentKind { kind_a, kind_b } => {
            panic!("both are P2PKH; got {kind_a:?} vs {kind_b:?}")
        }
        other @ AddressVerdictFrb::SameRecipient {
            kind: _,
            payload_hex: _,
        } => {
            panic!("unexpected verdict {other:?}")
        }
    }
}

#[test]
fn from_pubkey_derives_every_form_of_the_generator_key() {
    // The generator key's compressed form: its hash160 is BIP 173's
    // witness program, its P2PKH the base58 address of the same hash,
    // and its P2WPKH BIP 173's example address. Four independently
    // published pairings, one bridge call.
    let report = address_from_pubkey(
        "0279BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798".to_owned(),
        crate::api::ChainProfileFrb::Mainnet,
    )
    .unwrap();
    assert_eq!(
        report.hash160_hex,
        "751e76e8199196d454941c45d1b3a323f1433bd6"
    );
    assert_eq!(report.p2pkh, "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH");
    assert_eq!(report.p2wpkh, "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
    assert!(report.p2sh_p2wpkh.starts_with('3'));
    assert!(report.p2tr.starts_with("bc1p"));
}

#[test]
fn from_pubkey_rejects_an_uncompressed_key_with_the_engine_reason() {
    // The same key, uncompressed: segwit forms do not exist for it.
    let error = address_from_pubkey(
        "0450863ad64a87ae8a2fe83c1af1a8403cb53f53e486d8511dad8a04887e5b23522cd470243453a299fa9e77237716103abc11a1df38855ed6f2ee187e9c582ba6".to_owned(),
        crate::api::ChainProfileFrb::Mainnet,
    )
    .unwrap_err();
    match error {
        BridgeError::Rejected { detail } => {
            assert!(
                detail.contains("uncompressed"),
                "the engine's reason survives: {detail}"
            );
        }
    }
}
