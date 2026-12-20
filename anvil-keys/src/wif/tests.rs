use super::{DecodedWif, WifError, decode, encode, privkey_hex, secret_from_privkey_hex};
use crate::pubkey;
use crate::test_util::{random_secret, random_seed, rng_from};
use anvil_chain::ChainProfile;
use bitcoin::base58;
use randomness::distributions::uniform::SampleRange;
use rstest::rstest;
use strum::IntoEnumIterator;

// The four WIF forms of the Coinbin vector key privkey 0x...01
// (Coinbin, MIT, (c) 2014 OutCast3k; strings cross-checked against the
// engine's `PrivateKey::from_wif`).
#[rstest]
#[trace]
#[case::mainnet_uncompressed(
    ChainProfile::Mainnet,
    false,
    "5HpHagT65TZzG1PH3CSu63k8DbpvD8s5ip4nEB3kEsreAnchuDf"
)]
#[case::mainnet_compressed(
    ChainProfile::Mainnet,
    true,
    "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"
)]
#[case::testnets_uncompressed(
    ChainProfile::Testnet3,
    false,
    "91avARGdfge8E4tZfYLoxeJ5sGBdNJQH4kvjJoQFacbgwmaKkrx"
)]
#[case::testnets_compressed(
    ChainProfile::Testnet3,
    true,
    "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA"
)]
fn coinbin_key_zero_one_wif_forms(
    #[case] profile: ChainProfile,
    #[case] compressed: bool,
    #[case] wif: &str,
) {
    let secret_hex = "0000000000000000000000000000000000000000000000000000000000000001";
    // hex -> WIF.
    let encoded = encode(
        &secret_from_privkey_hex(secret_hex).unwrap(),
        compressed,
        profile,
    );
    assert_eq!(encoded, wif);
    // WIF -> hex, with the compression flag recovered.
    let decoded = decode(wif, profile).unwrap();
    assert_eq!(privkey_hex(&decoded.secret), secret_hex);
    assert_eq!(decoded.compressed, compressed);
    // The engine independently accepts the same string with the same key.
    let engine = bitcoin::PrivateKey::from_wif(wif).unwrap();
    assert_eq!(engine.inner, decoded.secret);
    assert_eq!(engine.compressed, compressed);
}

// Same key, wrong profile: every version-byte mismatch is a structured error
// naming both sides (testnets share 0xEF, mainnet is 0x80).
#[test]
fn wrong_network_wif_names_both_sides() {
    let secret =
        secret_from_privkey_hex("0000000000000000000000000000000000000000000000000000000000000001")
            .unwrap();
    for origin in ChainProfile::iter() {
        for target in ChainProfile::iter() {
            let wif = encode(&secret, true, origin);
            match decode(&wif, target) {
                Ok(_) => assert_eq!(origin.params().wif_version, target.params().wif_version),
                Err(WifError::VersionMismatch {
                    expected_profile,
                    expected_version,
                    found_version,
                }) => {
                    assert_eq!(expected_profile, target);
                    assert_eq!(expected_version, target.params().wif_version);
                    assert_eq!(found_version, origin.params().wif_version);
                }
                Err(e) => panic!("unexpected error class {e} for {origin} {target}"),
            }
        }
    }
}

#[rstest]
#[trace]
fn truncated_and_corrupted_wifs_give_structured_errors(#[from(random_seed)] seed: u64) {
    let mut rng = rng_from(seed);
    let secret = random_secret(&mut rng);
    let wif = encode(&secret, true, ChainProfile::Mainnet);
    // Truncated data breaks the checksum first.
    assert!(matches!(
        decode(&wif[..wif.len() - 1], ChainProfile::Mainnet),
        Err(WifError::Parse { .. })
    ));
    // A corrupted character breaks the checksum.
    let first = wif.chars().next().expect("non-empty WIF");
    let replacement = if first == 'z' { 'y' } else { 'z' };
    let corrupted: String = wif
        .chars()
        .enumerate()
        .map(|(i, c)| if i == 0 { replacement } else { c })
        .collect();
    assert_ne!(corrupted, wif);
    assert!(matches!(
        decode(&corrupted, ChainProfile::Mainnet),
        Err(WifError::Parse { .. })
    ));
    // Empty data.
    assert!(matches!(
        decode("", ChainProfile::Mainnet),
        Err(WifError::Parse { .. })
    ));
    // Valid checksum but neither a 33- nor 34-byte payload.
    let short = base58::encode_check(&[0x80u8, 0x01, 0x02]);
    assert!(matches!(
        decode(&short, ChainProfile::Mainnet),
        Err(WifError::InvalidLength { length: 3 })
    ));
    // Compression flag byte must be 0x01.
    let mut bad_flag = vec![0x80u8];
    bad_flag.extend_from_slice(&[2u8; 32]);
    bad_flag.push(0x00);
    let bad_flag_wif = base58::encode_check(&bad_flag);
    assert!(matches!(
        decode(&bad_flag_wif, ChainProfile::Mainnet),
        Err(WifError::InvalidCompressionFlag { found: 0x00 })
    ));
    // Random printable garbage never panics; success implies a re-encodable key.
    for _ in 0..128 {
        let len = (0u8..=60).sample_single(&mut rng).unwrap();
        let candidate: String = (0..len)
            .map(|_| char::from((b'!'..=b'~').sample_single(&mut rng).unwrap()))
            .collect();
        match decode(&candidate, ChainProfile::Mainnet) {
            Ok(decoded) => assert_eq!(
                encode(&decoded.secret, decoded.compressed, ChainProfile::Mainnet),
                candidate
            ),
            Err(WifError::Parse { source: _ }) | Err(WifError::InvalidLength { length: _ }) => {}
            Err(e) => panic!("unexpected error class {e} for {candidate:?}"),
        }
    }
}

// Invalid private-key hex: empty, odd-length, bad characters, wrong length.
#[rstest]
#[trace]
#[case::empty("")]
#[case::odd_length("abc")]
#[case::bad_character("zz00000000000000000000000000000000000000000000000000000000000001")]
#[case::too_short("01")]
#[case::too_long("000000000000000000000000000000000000000000000000000000000000000001")]
fn invalid_privkey_hex_gives_structured_errors(#[case] hex_str: &str) {
    assert!(matches!(
        secret_from_privkey_hex(hex_str),
        Err(WifError::InvalidHex { .. })
    ));
}

// Zero and above-the-order secrets are rejected as invalid keys.
#[rstest]
#[trace]
#[case::zero("0000000000000000000000000000000000000000000000000000000000000000")]
#[case::order("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141")]
#[case::max("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")]
fn out_of_range_secret_gives_invalid_secret_key(#[case] hex_str: &str) {
    assert!(matches!(
        secret_from_privkey_hex(hex_str),
        Err(WifError::InvalidSecretKey { .. })
    ));
}

// The full conversion chain privkey hex <-> WIF <-> pubkey <-> address, each
// step a separate typed function; pinned against the Coinbin vector pair.
#[rstest]
#[trace]
#[case::compressed(
    true,
    "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH",
    "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"
)]
#[case::uncompressed(
    false,
    "1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm",
    "5HpHagT65TZzG1PH3CSu63k8DbpvD8s5ip4nEB3kEsreAnchuDf"
)]
fn conversion_chain_privkey_hex_wif_pubkey_address(
    #[case] compressed: bool,
    #[case] expected_address: &str,
    #[case] expected_wif: &str,
) {
    let hex_str = "0000000000000000000000000000000000000000000000000000000000000001";
    let secret = secret_from_privkey_hex(hex_str).unwrap();
    let wif = encode(&secret, compressed, ChainProfile::Mainnet);
    assert_eq!(wif, expected_wif);
    let DecodedWif {
        secret: back,
        compressed: flag,
    } = decode(&wif, ChainProfile::Mainnet).unwrap();
    assert_eq!(privkey_hex(&back), hex_str);
    assert_eq!(flag, compressed);
    let pk = pubkey::from_secret(&back, flag);
    let address = pubkey::p2pkh_address(&pk, ChainProfile::Mainnet);
    assert_eq!(address.to_string(), expected_address);
}

#[rstest]
#[trace]
fn randomized_wif_round_trips_across_profiles(#[from(random_seed)] seed: u64) {
    let mut rng = rng_from(seed);
    for _ in 0..64 {
        let secret = random_secret(&mut rng);
        for profile in anvil_chain::ChainProfile::iter() {
            for compressed in [false, true] {
                let wif = encode(&secret, compressed, profile);
                let decoded = decode(&wif, profile).unwrap();
                assert_eq!(decoded.secret, secret);
                assert_eq!(decoded.compressed, compressed);
                assert_eq!(encode(&decoded.secret, decoded.compressed, profile), wif);
                let engine = bitcoin::PrivateKey::from_wif(&wif).unwrap();
                assert_eq!(engine.inner, secret);
                assert_eq!(engine.compressed, compressed);
            }
        }
    }
}

// Hex parsing is case-insensitive.
#[test]
fn uppercase_privkey_hex_parses() {
    let lower = "e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35";
    assert_eq!(
        secret_from_privkey_hex(lower).unwrap(),
        secret_from_privkey_hex(&lower.to_uppercase()).unwrap()
    );
}

// The engine and this crate agree on testnet-family WIFs (shared 0xEF byte).
#[test]
fn testnet_family_wif_is_valid_on_every_testnet_profile() {
    let hex_str = "0000000000000000000000000000000000000000000000000000000000000001";
    let secret = secret_from_privkey_hex(hex_str).unwrap();
    let wif = encode(&secret, true, ChainProfile::Testnet4);
    for profile in [
        ChainProfile::Testnet3,
        ChainProfile::Testnet4,
        ChainProfile::Signet,
        ChainProfile::Regtest,
    ] {
        assert_eq!(decode(&wif, profile).unwrap().secret, secret);
    }
    assert!(decode(&wif, ChainProfile::Mainnet).is_err());
}
