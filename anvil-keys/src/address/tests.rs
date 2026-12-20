use super::{AddressError, AddressKind, AddressPayload, decode_address};
use super::{p2pkh_from_pubkey_hash, p2sh_from_script, p2sh_from_script_hash, p2wsh_from_script};
use crate::pubkey;
use crate::test_util::{random_seed, rng_from};
use anvil_chain::ChainProfile;
use bitcoin::ScriptBuf;
use bitcoin::hex::FromHex;
use randomness::distributions::uniform::SampleRange;
use rstest::rstest;
use strum::IntoEnumIterator;

// BIP 173 official test vectors
// (https://github.com/bitcoin/bips/blob/master/bip-0173.mediawiki, MIT).
#[rstest]
#[trace]
#[case::p2wpkh_upper(
    "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",
    "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
    "751e76e8199196d454941c45d1b3a323f1433bd6",
    AddressKind::P2wpkh
)]
#[case::p2wsh(
    "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3",
    "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3",
    "1863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262",
    AddressKind::P2wsh
)]
fn bip173_vectors_decode_and_round_trip(
    #[case] input: &str,
    #[case] canonical: &str,
    #[case] program_hex: &str,
    #[case] kind: AddressKind,
) {
    let decoded = decode_address(input, ChainProfile::Mainnet).unwrap();
    assert_eq!(decoded.address_kind(), kind);
    assert_eq!(decoded.witness_version(), Some(0));
    let expected_program: Vec<u8> = Vec::<u8>::from_hex(program_hex).unwrap();
    assert_eq!(decoded.witness_program(), Some(expected_program.as_slice()));
    assert_eq!(decoded.original, input);
    // Uppercase input is valid but the canonical encoding is lowercase.
    assert_eq!(decoded.to_address().to_string(), canonical);
}

// BIP 350 official P2TR vector
// (https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki, MIT).
#[test]
fn bip350_p2tr_vector_decodes_and_round_trips() {
    let input = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0";
    let decoded = decode_address(input, ChainProfile::Mainnet).unwrap();
    assert_eq!(decoded.address_kind(), AddressKind::P2tr);
    assert_eq!(decoded.witness_version(), Some(1));
    assert_eq!(decoded.witness_program().unwrap().len(), 32);
    assert_eq!(decoded.original, input);
    assert_eq!(decoded.to_address().to_string(), input);
}

// BIP 350: witness v1+ requires bech32m, so the BIP 173 bech32 v1 string
// must not decode.
#[test]
fn bech32_checksum_on_v1_program_is_rejected() {
    let input = "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd7y";
    assert!(matches!(
        decode_address(input, ChainProfile::Mainnet),
        Err(AddressError::Parse { .. })
    ));
}

// Coinbin key/address vectors, MIT, (c) 2014 OutCast3k
// (https://github.com/OutCast3k/coinbin).
#[test]
fn coinbin_genesis_hash160_encodes_to_the_genesis_address() {
    // hash160 of the genesis block's coinbase pubkey.
    let hash = <[u8; 20]>::from_hex("62E907B15CBF27D5425399EBF6F0FB50EBB88F18").unwrap();
    let address = p2pkh_from_pubkey_hash(hash, ChainProfile::Mainnet);
    assert_eq!(address.to_string(), "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa");
    let decoded =
        decode_address("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", ChainProfile::Mainnet).unwrap();
    assert_eq!(decoded.address_kind(), AddressKind::P2pkh);
    assert_eq!(decoded.witness_version(), None);
    assert_eq!(decoded.witness_program(), None);
    assert_eq!(decoded.payload, AddressPayload::PubkeyHash(hash));
}

// Coinbin vector: the famous early forum-faucet address.
#[test]
fn coinbin_hash160_vector_matches_the_pinned_address() {
    let decoded =
        decode_address("12c6DSiU4Rq3P4ZxziKxzrL5LmMBrzjrJX", ChainProfile::Mainnet).unwrap();
    assert_eq!(
        decoded.payload,
        AddressPayload::PubkeyHash(
            <[u8; 20]>::from_hex("119b098e2e980a229e139a9ed01a469e518e6f26").unwrap()
        )
    );
}

// Coinbin vectors: privkey 0x...01 addresses (compressed and uncompressed
// pubkey forms).
#[rstest]
#[trace]
#[case(
    "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH",
    "751e76e8199196d454941c45d1b3a323f1433bd6"
)]
#[case(
    "1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm",
    "91b24bf9f5288532960ac687abb035127b1d28a5"
)]
fn coinbin_privkey_one_addresses_match_their_hash160(
    #[case] address: &str,
    #[case] hash_hex: &str,
) {
    let decoded = decode_address(address, ChainProfile::Mainnet).unwrap();
    assert_eq!(
        decoded.payload,
        AddressPayload::PubkeyHash(<[u8; 20]>::from_hex(hash_hex).unwrap())
    );
}

// Coinbin vectors: the same script encoded as P2SH on testnet and P2WSH on
// regtest.
#[test]
fn coinbin_script_935587_addresses() {
    let script = ScriptBuf::from_hex("935587").unwrap();
    let p2sh = p2sh_from_script(&script, ChainProfile::Testnet3).unwrap();
    assert_eq!(p2sh.to_string(), "2N7WfHK1ftrTdhWej8rnFNR7guhvhfGWwFR");
    let p2wsh = p2wsh_from_script(&script, ChainProfile::Regtest);
    assert_eq!(
        p2wsh.to_string(),
        "bcrt1qpt7c23c0wep9e8up4ywn070w3tqz3828ngy34aj8slsfxrh08ddq2d2pyu"
    );
}

// Coinbin vector: bech32 address of the L3GzRAGw... WIF (the WIF side of the
// original vector is not reproducible in full; the address side is pinned).
#[test]
fn coinbin_p2wpkh_vector_decodes() {
    let decoded = decode_address(
        "bc1qhmc0vk4xzr37ayv7tlyhns7x4dk04tyvflk8ey",
        ChainProfile::Mainnet,
    )
    .unwrap();
    assert_eq!(decoded.address_kind(), AddressKind::P2wpkh);
    assert_eq!(
        decoded.payload,
        AddressPayload::Witness {
            version: 0,
            program: <[u8; 20]>::from_hex("bef0f65aa610e3ee919e5fc979c3c6ab6cfaac8c")
                .unwrap()
                .to_vec(),
        }
    );
}

#[test]
fn oversized_redeem_script_is_rejected_structured() {
    let script = ScriptBuf::from_hex(&"60".repeat(521)).unwrap();
    assert_eq!(
        p2sh_from_script(&script, ChainProfile::Mainnet),
        Err(AddressError::OversizedScript)
    );
}

/// One address per kind, encoded with this crate's own APIs.
fn address_on(profile: ChainProfile, kind: AddressKind) -> String {
    let g = pubkey::from_hex("0279BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798")
        .unwrap();
    let script = ScriptBuf::from_hex("935587").unwrap();
    let hash = <[u8; 20]>::from_hex("62E907B15CBF27D5425399EBF6F0FB50EBB88F18").unwrap();
    match kind {
        AddressKind::P2pkh => p2pkh_from_pubkey_hash(hash, profile).to_string(),
        AddressKind::P2sh => p2sh_from_script_hash(hash, profile).to_string(),
        AddressKind::P2wpkh => pubkey::p2wpkh_address(&g, profile).unwrap().to_string(),
        AddressKind::P2wsh => p2wsh_from_script(&script, profile).to_string(),
        AddressKind::P2tr => pubkey::p2tr_address(&g, profile).to_string(),
        AddressKind::UnknownWitness => panic!("unknown witness has no encoder"),
    }
}

/// Whether two profiles share the identity (base58 version or HRP) a kind is
/// encoded with; if they share it, the address decodes on both.
fn same_address_identity(origin: ChainProfile, target: ChainProfile, kind: AddressKind) -> bool {
    let (a, b) = (origin.params(), target.params());
    match kind {
        AddressKind::P2pkh => a.p2pkh_address_version == b.p2pkh_address_version,
        AddressKind::P2sh => a.p2sh_address_version == b.p2sh_address_version,
        AddressKind::P2wpkh | AddressKind::P2wsh | AddressKind::P2tr => {
            a.bech32_hrp == b.bech32_hrp
        }
        AddressKind::UnknownWitness => false,
    }
}

#[test]
fn wrong_network_is_rejected_exactly_where_identity_differs() {
    let kinds = [
        AddressKind::P2pkh,
        AddressKind::P2sh,
        AddressKind::P2wpkh,
        AddressKind::P2wsh,
        AddressKind::P2tr,
    ];
    for origin in ChainProfile::iter() {
        for target in ChainProfile::iter() {
            for kind in kinds {
                let address = address_on(origin, kind);
                match decode_address(&address, target) {
                    Ok(decoded) => {
                        assert!(
                            same_address_identity(origin, target, kind),
                            "{origin} {target} {kind}"
                        );
                        assert_eq!(decoded.profile, target);
                        assert_eq!(decoded.original, address);
                    }
                    Err(AddressError::WrongNetwork {
                        expected,
                        valid_for,
                    }) => {
                        assert!(
                            !same_address_identity(origin, target, kind),
                            "{origin} {target} {kind}"
                        );
                        assert_eq!(expected, target);
                        assert!(valid_for.contains(&origin));
                    }
                    Err(e) => panic!("unexpected error for {origin} {target} {kind}: {e}"),
                }
            }
        }
    }
}

#[test]
fn every_profile_decodes_and_reencodes_its_own_addresses() {
    for profile in ChainProfile::iter() {
        for kind in [
            AddressKind::P2pkh,
            AddressKind::P2sh,
            AddressKind::P2wpkh,
            AddressKind::P2wsh,
            AddressKind::P2tr,
        ] {
            let address = address_on(profile, kind);
            let decoded = decode_address(&address, profile).unwrap();
            assert_eq!(decoded.profile, profile);
            assert_eq!(decoded.original, address);
            assert_eq!(decoded.address_kind(), kind);
            assert_eq!(decoded.to_address().to_string(), address);
        }
    }
}

#[rstest]
#[trace]
fn invalid_inputs_give_structured_errors(#[from(random_seed)] seed: u64) {
    let mut rng = rng_from(seed);
    let valid = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
    // Empty and truncated data.
    for bad in ["", "1", "bc1q", "1A1zP1eP"] {
        assert!(
            decode_address(bad, ChainProfile::Mainnet).is_err(),
            "{bad:?}"
        );
    }
    // A single-character corruption breaks the checksum.
    let corrupted: String = valid
        .chars()
        .map(|c| if c == 'z' { 'y' } else { c })
        .collect();
    assert_ne!(corrupted, valid);
    assert!(matches!(
        decode_address(&corrupted, ChainProfile::Mainnet),
        Err(AddressError::Parse { .. })
    ));
    // A WIF string is not an address (unknown base58 version for addresses).
    let wif = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";
    assert!(matches!(
        decode_address(wif, ChainProfile::Mainnet),
        Err(AddressError::Parse { .. })
    ));
    // Random printable garbage never panics; success implies lossless re-encode.
    for _ in 0..128 {
        let len = (0u8..=60).sample_single(&mut rng).unwrap();
        let candidate: String = (0..len)
            .map(|_| char::from((b'!'..=b'~').sample_single(&mut rng).unwrap()))
            .collect();
        match decode_address(&candidate, ChainProfile::Mainnet) {
            Ok(decoded) => assert_eq!(decoded.to_address().to_string(), candidate),
            Err(AddressError::Parse {
                input: _,
                source: _,
            }) => {}
            Err(e) => panic!("unexpected error class {e} for {candidate:?}"),
        }
    }
}

#[test]
fn decoded_address_serializes_with_canonical_profile_names() {
    let decoded =
        decode_address("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", ChainProfile::Mainnet).unwrap();
    let json = serde_json::to_value(&decoded).unwrap();
    assert_eq!(json["profile"], "Mainnet");
    let expected_hash = <[u8; 20]>::from_hex("62E907B15CBF27D5425399EBF6F0FB50EBB88F18").unwrap();
    assert_eq!(
        json["payload"]["PubkeyHash"],
        serde_json::to_value(expected_hash).unwrap()
    );
    assert_eq!(json["original"], "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa");
    // Serialize-only round trip: decode is the only producer of these
    // report types, so they carry no `Deserialize`; the JSON output must
    // still round-trip through serde_json without loss.
    let reparsed: serde_json::Value = serde_json::from_value(json.clone()).unwrap();
    assert_eq!(reparsed, json);
    let reserialized = serde_json::to_value(&reparsed).unwrap();
    assert_eq!(reserialized, json);
    let decoded_back = serde_json::from_value::<serde_json::Value>(reserialized).unwrap();
    assert_eq!(decoded_back, json);
}
