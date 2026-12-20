use super::{PubkeyError, from_bytes, from_hex, from_secret, hash160};
use super::{
    p2pkh_address, p2sh_p2wpkh_address, p2sh_p2wpkh_redeem_script, p2tr_address, p2wpkh_address,
};
use crate::address::{AddressKind, decode_address};
use crate::test_util::{random_secret, random_seed, rng_from};
use anvil_chain::ChainProfile;
use bitcoin::hashes::Hash;
use bitcoin::hex::DisplayHex;
use bitcoin::hex::FromHex;
use rstest::rstest;
use strum::IntoEnumIterator;

// The generator point G of secp256k1, derived from the Coinbin vector key
// privkey 0x...01 (MIT, (c) 2014 OutCast3k); both serializations pinned.
const G_COMPRESSED: &str = "0279BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798";
const G_UNCOMPRESSED: &str = "0479BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8";

#[rstest]
#[trace]
fn parses_both_serializations_and_round_trips_bytes(#[values(true, false)] compressed: bool) {
    let hex_str = if compressed {
        G_COMPRESSED
    } else {
        G_UNCOMPRESSED
    };
    let pk = from_hex(hex_str).unwrap();
    let expected: Vec<u8> = if compressed {
        <[u8; 33]>::from_hex(G_COMPRESSED).unwrap().to_vec()
    } else {
        <[u8; 65]>::from_hex(G_UNCOMPRESSED).unwrap().to_vec()
    };
    assert_eq!(pk.to_bytes(), expected);
    let bytes = from_bytes(&expected).unwrap();
    assert_eq!(bytes.to_bytes(), expected);
}

// Length, prefix, and curve-point validation all surface as structured errors.
#[rstest]
#[trace]
#[case::empty(&[][..])]
#[case::too_short(&[0x02, 0x79, 0x66][..])]
#[case::bad_prefix(&[0x05; 33][..])]
#[case::x_beyond_field_order(&[0x02, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff][..])]
#[case::oversized(&[0x04; 66][..])]
fn invalid_pubkey_bytes_give_structured_errors(#[case] bytes: &[u8]) {
    assert!(matches!(
        from_bytes(bytes),
        Err(PubkeyError::FromBytes { .. })
    ));
}

#[rstest]
#[trace]
#[case::odd_length("abc")]
#[case::bad_character("zz0000000000000000000000000000000000000000000000000000000000000000")]
fn invalid_pubkey_hex_gives_structured_errors(#[case] hex_str: &str) {
    assert!(matches!(
        from_hex(hex_str),
        Err(PubkeyError::InvalidHex { .. })
    ));
}

// Even-length hex of a non-key length (including empty) decodes to bytes
// that the key parser then rejects.
#[rstest]
#[trace]
#[case::empty("")]
#[case::thirty_one_bytes("02020202020202020202020202020202020202020202020202020202020202")]
#[case::thirty_four_bytes("02020202020202020202020202020202020202020202020202020202020202020202")]
fn wrong_length_pubkey_bytes_are_rejected_by_the_key_parser(#[case] hex_str: &str) {
    assert!(matches!(
        from_hex(hex_str),
        Err(PubkeyError::FromBytes { .. })
    ));
}

// Coinbin vector: privkey 0x...01 derives G in both serializations.
#[test]
fn secret_one_derives_the_generator_point() {
    let secret = crate::wif::secret_from_privkey_hex(
        "0000000000000000000000000000000000000000000000000000000000000001",
    )
    .unwrap();
    let compressed = from_secret(&secret, true);
    let uncompressed = from_secret(&secret, false);
    assert_eq!(compressed.to_string(), G_COMPRESSED.to_lowercase());
    assert_eq!(
        uncompressed.to_bytes(),
        <[u8; 65]>::from_hex(G_UNCOMPRESSED).unwrap()
    );
}

// hash160 of compressed G is the BIP 173 P2WPKH vector hash; hash160 of
// uncompressed G is the Coinbin 1EHNa6Q4... vector hash.
#[rstest]
#[trace]
#[case::compressed(G_COMPRESSED, "751e76e8199196d454941c45d1b3a323f1433bd6")]
#[case::uncompressed(G_UNCOMPRESSED, "91b24bf9f5288532960ac687abb035127b1d28a5")]
fn hash160_matches_pinned_vectors(#[case] key_hex: &str, #[case] expected_hex: &str) {
    let pk = from_hex(key_hex).unwrap();
    assert_eq!(
        hash160(&pk).to_byte_array(),
        <[u8; 20]>::from_hex(expected_hex).unwrap()
    );
}

// Coinbin + BIP 173 vectors: every script type for the same key on mainnet.
// P2SH-P2WPKH and P2TR strings captured from the engine for this pinned key.
#[test]
fn address_derivation_matches_pinned_mainnet_vectors() {
    let g = from_hex(G_COMPRESSED).unwrap();
    assert_eq!(
        p2pkh_address(&g, ChainProfile::Mainnet).to_string(),
        "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"
    );
    assert_eq!(
        p2wpkh_address(&g, ChainProfile::Mainnet)
            .unwrap()
            .to_string(),
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
    );
    assert_eq!(
        p2sh_p2wpkh_address(&g, ChainProfile::Mainnet)
            .unwrap()
            .to_string(),
        "3JvL6Ymt8MVWiCNHC7oWU6nLeHNJKLZGLN"
    );
    assert_eq!(
        p2tr_address(&g, ChainProfile::Mainnet).to_string(),
        "bc1pmfr3p9j00pfxjh0zmgp99y8zftmd3s5pmedqhyptwy6lm87hf5sspknck9"
    );
}

// The P2SH-P2WPKH redeem script is OP_0 PUSH20 <wpubkey hash>.
#[test]
fn p2sh_p2wpkh_redeem_script_is_pinned() {
    let g = from_hex(G_COMPRESSED).unwrap();
    let script = p2sh_p2wpkh_redeem_script(&g).unwrap();
    assert_eq!(
        script.as_bytes().as_hex().to_string(),
        "0014751e76e8199196d454941c45d1b3a323f1433bd6"
    );
}

// Uncompressed keys cannot fund segwit outputs (BIP 141).
#[test]
fn uncompressed_key_is_rejected_for_segwit() {
    let g = from_hex(G_UNCOMPRESSED).unwrap();
    assert_eq!(
        p2wpkh_address(&g, ChainProfile::Mainnet),
        Err(PubkeyError::UncompressedKey)
    );
    assert_eq!(
        p2sh_p2wpkh_address(&g, ChainProfile::Mainnet),
        Err(PubkeyError::UncompressedKey)
    );
    // Legacy and taproot accept uncompressed keys; P2PKH hashes the
    // uncompressed serialization.
    assert_eq!(
        p2pkh_address(&g, ChainProfile::Mainnet).to_string(),
        "1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm"
    );
    let _ = p2tr_address(&g, ChainProfile::Mainnet);
}

// All five profiles derive decodable addresses for the same key; the four
// testnet-family profiles share every encoding (same versions and HRP).
#[test]
fn same_key_across_all_five_profiles() {
    let g = from_hex(G_COMPRESSED).unwrap();
    for profile in ChainProfile::iter() {
        for (address, kind) in [
            (p2pkh_address(&g, profile).to_string(), AddressKind::P2pkh),
            (
                p2wpkh_address(&g, profile).unwrap().to_string(),
                AddressKind::P2wpkh,
            ),
            (p2tr_address(&g, profile).to_string(), AddressKind::P2tr),
        ] {
            let decoded = decode_address(&address, profile).unwrap();
            assert_eq!(decoded.address_kind(), kind);
            let hrp = profile.params().bech32_hrp;
            match kind {
                AddressKind::P2wpkh | AddressKind::P2tr => {
                    assert!(address.starts_with(hrp));
                }
                AddressKind::P2pkh
                | AddressKind::P2sh
                | AddressKind::P2wsh
                | AddressKind::UnknownWitness => {}
            }
        }
    }
    let testnet = ChainProfile::Testnet3;
    assert_ne!(
        p2pkh_address(&g, ChainProfile::Mainnet).to_string(),
        p2pkh_address(&g, testnet).to_string()
    );
    // Base58 versions are shared by all four testnet-family profiles.
    for family in [
        ChainProfile::Testnet3,
        ChainProfile::Testnet4,
        ChainProfile::Signet,
        ChainProfile::Regtest,
    ] {
        assert_eq!(
            p2pkh_address(&g, testnet).to_string(),
            p2pkh_address(&g, family).to_string()
        );
    }
    // The bech32 HRP is shared by testnet3/testnet4/signet ("tb"), not regtest.
    for family in [
        ChainProfile::Testnet3,
        ChainProfile::Testnet4,
        ChainProfile::Signet,
    ] {
        assert_eq!(
            p2wpkh_address(&g, testnet).unwrap().to_string(),
            p2wpkh_address(&g, family).unwrap().to_string()
        );
    }
    assert_ne!(
        p2wpkh_address(&g, testnet).unwrap().to_string(),
        p2wpkh_address(&g, ChainProfile::Regtest)
            .unwrap()
            .to_string()
    );
}

#[rstest]
#[trace]
fn randomized_derivation_round_trips_through_decode(#[from(random_seed)] seed: u64) {
    let mut rng = rng_from(seed);
    for _ in 0..32 {
        let secret = random_secret(&mut rng);
        let compressed = from_secret(&secret, true);
        let uncompressed = from_secret(&secret, false);
        assert_ne!(
            hash160(&compressed).to_byte_array(),
            hash160(&uncompressed).to_byte_array()
        );
        for profile in ChainProfile::iter() {
            let address = p2tr_address(&compressed, profile).to_string();
            let decoded = decode_address(&address, profile).unwrap();
            assert_eq!(decoded.address_kind(), AddressKind::P2tr);
            assert_eq!(decoded.to_address().to_string(), address);
        }
    }
}
