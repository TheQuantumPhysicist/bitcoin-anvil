//! The Seed QR lane's tests: the reference signer's golden vectors
//! (SamSigner, MIT-licensed, hid-wallet/src/seed - the provenance
//! comment sits on each fixture), the full variant matrix per word
//! count round-tripping encode -> decode, the dual compact decode,
//! the UR single-part and the multi-part refusal, the checksum
//! rejections, the all-short-words pin, and the image-import leg
//! (the rendered matrix rasterized to a luminance plane for rqrr).

use super::{
    MAX_IMAGE_SIDE, SeedQrPayload, SeedQrRefusal, SeedQrSource, SeedQrVariant,
    canonical_compact_payload, compact_entropy_payload, decode_seed_qr_image_typed,
    decode_seed_qr_typed, downscaled_dimensions, full_words_payload, luma_plane, numeric_payload,
    payload_for, render_seed_qr_typed, standard_words_payload,
};
use bip39::{Language, Mnemonic};
use bitcoin::hex::FromHex;
use qrcodegen::{QrCode, QrCodeEcc};
use rstest::rstest;
use zeroize::Zeroizing;

// Fresh-entropy seed drawn each run; feeds the deterministic stream
// for the randomized test variants (the workspace's randomized-testing
// idiom).
#[rstest::fixture]
fn random_seed() -> u64 {
    use randomness::Rng as _;
    randomness::make_true_rng().next_u64()
}

// The full-words QR form: the QR text is the words space-joined and
// it decodes back through the same chain as a typed phrase (the
// source names the full-words form).
#[test]
fn full_words_qr_round_trips_through_the_decode_chain() {
    // The published all-abandon vector: a VALID checksum by
    // construction.
    let words12 = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let mnemonic =
        Mnemonic::parse_in_normalized(Language::English, words12).expect("the words parse");
    let payload = full_words_payload(&mnemonic);
    let SeedQrPayload::Text(text) = payload else {
        panic!("the full-words form is text");
    };
    assert_eq!(text.as_str(), words12);
    let decoded = decode_seed_qr_typed(&text).expect("the full-words text decodes");
    assert!(matches!(decoded.source, SeedQrSource::Words));
    assert_eq!(decoded.mnemonic_words.join(" "), words12);
}

// Uniform random value from an inclusive range (the workspace's
// randomized-test idiom; the trait method needs the uniform seam).
fn random_range<T>(
    rng: &mut impl randomness::Rng,
    range: impl randomness::distributions::uniform::SampleRange<T>,
) -> T {
    range.sample_single(rng).unwrap()
}

/// The SamSigner golden fixture set (hid-wallet/src/seed/decoders/
/// words_seed.rs, basic_12 .. basic_24): one entropy per word count
/// and its exact phrase. Reproduced verbatim; the entropy hexes are
/// the fixtures' authoritative form.
const GOLDEN: [(&str, &str); 5] = [
    (
        "c7098580125e2ab0981253468b2dbc52",
        "shove equip gas caution tired flame gate engine educate floor humor place",
    ),
    (
        "c7098580125e2ab0981253468b2dbc52dadf2dfa",
        "shove equip gas caution tired flame gate engine educate floor humor pizza pupil notice twin",
    ),
    (
        "c7098580125e2ab0981253468b2dbc52dadf2dfa3fea2f6b",
        "shove equip gas caution tired flame gate engine educate floor humor pizza pupil notice trophy wool control fork",
    ),
    (
        "c7098580125e2ab0981253468b2dbc52dadf2dfa3fea2f6ba3be35df",
        "shove equip gas caution tired flame gate engine educate floor humor pizza pupil notice trophy wool control fringe usage hill zoo",
    ),
    (
        "c7098580125e2ab0981253468b2dbc52dadf2dfa3fea2f6ba3be35dfaafb2df7",
        "shove equip gas caution tired flame gate engine educate floor humor pizza pupil notice trophy wool control fringe usage hill wide laugh result type",
    ),
];

fn hex_bytes(hex: &str) -> Vec<u8> {
    Vec::<u8>::from_hex(hex).unwrap()
}

fn words_vec(phrase: &str) -> Vec<String> {
    phrase.split_whitespace().map(str::to_owned).collect()
}

#[rstest]
#[case(b"ur:abcdefghijklm")]
#[case(b"Ur:abcdefghijklm")]
#[case(b"a b c d e f g h i j k l ")]
fn compact_export_refuses_text_syntax(#[case] entropy: &[u8]) {
    let words = super::decode_bytes(entropy)
        .unwrap()
        .unwrap()
        .mnemonic_words;
    assert_eq!(
        render_seed_qr_typed(&words, SeedQrVariant::CompactEntropy).err(),
        Some(SeedQrRefusal::AmbiguousCompact)
    );
    assert!(render_seed_qr_typed(&words, SeedQrVariant::StandardWords).is_ok());
}

fn mnemonic_of(phrase: &str) -> Mnemonic {
    Mnemonic::parse_in_normalized(Language::English, phrase).unwrap()
}

/// The QR matrix of one payload (the render door's core, for the
/// byte payloads the render door reaches through the variant).
fn matrix_of(payload: &SeedQrPayload) -> super::SeedQrMatrix {
    let qr = match payload {
        SeedQrPayload::Text(text) => QrCode::encode_text(text, QrCodeEcc::Medium),
        SeedQrPayload::Bytes(bytes) => QrCode::encode_binary(bytes, QrCodeEcc::Medium),
    }
    .unwrap();
    super::SeedQrMatrix {
        side: u32::try_from(qr.size()).unwrap(),
        modules: Zeroizing::new(
            (0..qr.size())
                .flat_map(|y| (0..qr.size()).map(move |x| (x, y)))
                .map(|(x, y)| if qr.get_module(x, y) { '1' } else { '0' })
                .collect(),
        ),
    }
}

#[test]
fn golden_numeric_12() {
    // SamSigner hid-wallet/src/seed/decoders.rs basic(), seed1.
    let decoded = decode_seed_qr_typed("121802020768124106400009195602431595117715840445").unwrap();
    assert_eq!(decoded.source, SeedQrSource::Numeric);
    assert_eq!(
        decoded.mnemonic_words.join(" "),
        "obscure bone gas open exotic abuse virus bunker shuffle nasty ship dash"
    );
}

#[test]
fn golden_ur_12() {
    // SamSigner hid-wallet/src/seed/decoders.rs basic(), seed2: the
    // single-part ur:seed QR (bytewords-minimal body, CBOR map).
    let decoded =
        decode_seed_qr_typed("ur:seed/oeadgdstaslplabghydrpfmkbggufgludprfgmaotpiecffltnlpqdenos")
            .unwrap();
    assert_eq!(decoded.source, SeedQrSource::UrSeed);
    assert_eq!(
        decoded.mnemonic_words.join(" "),
        "shove equip gas caution tired flame gate engine educate floor humor place"
    );
}

#[test]
fn golden_compact_entropy_24() {
    // SamSigner hid-wallet/src/seed/decoders.rs basic(), seed4: the
    // entropy-only compact bytes ride in as raw bytes.
    let decoded = super::decode_chain(&hex_bytes(
        "c7098580125e2ab0981253468b2dbc52dadf2dfa3fea2f6ba3be35dfaafb2df7",
    ))
    .unwrap();
    assert_eq!(decoded.source, SeedQrSource::CompactEntropy);
    assert_eq!(decoded.mnemonic_words.join(" "), GOLDEN[4].1);
}

#[test]
fn paste_budget_precedes_bytewords() {
    let oversized = format!("ur:seed/{}", "ae".repeat(super::MAX_PASTE_BYTES));
    assert_eq!(
        super::decode_seed_qr_typed(&oversized).err(),
        Some(SeedQrRefusal::PasteTooLong)
    );
    assert!(super::decode_seed_qr_typed(&format!("{}0003", "0000".repeat(11))).is_ok());
}

#[test]
fn paste_never_falls_through_to_bytes() {
    for text in [
        "abcdefghijklmnop",
        "abcdefabcdefabcd",
        "1234567890123456",
        "abcdefghijklmnopq",
    ] {
        let SeedQrRefusal::Unrecognized { detail } = decode_seed_qr_typed(text).unwrap_err() else {
            panic!("expected unsupported paste syntax")
        };
        assert!(detail.contains("BIP 39 words, 4-digit word indexes or ur:seed/"));
    }
}

#[rstest]
#[case(12)]
#[case(15)]
#[case(18)]
#[case(21)]
#[case(24)]
fn roundtrip_all_variants(#[case] count: usize) {
    let (entropy_hex, phrase) = GOLDEN[(count - 12) / 3];
    // The linter's name tripwire: the entropy is the GOLDEN fixture's
    // own pinned hex (a fixed value, nothing drawn), the sanctioned
    // BIP 39 mapping, the same shape seed/mod.rs's exemption carries.
    #[cfg_attr(
        samlinter,
        expect(
            direct_rng,
            reason = "not randomness construction: the BIP 39 entropy-to-words mapping over the pinned fixture entropy"
        )
    )]
    let mnemonic = Mnemonic::from_entropy(&hex_bytes(entropy_hex)).unwrap();
    let words = words_vec(phrase);
    assert_eq!(
        mnemonic.words().map(str::to_owned).collect::<Vec<_>>(),
        words
    );

    // The two text payloads: the paste door takes them verbatim.
    let SeedQrPayload::Text(abbreviated) = standard_words_payload(&mnemonic) else {
        panic!("the words encoders return text");
    };
    let decoded = decode_seed_qr_typed(&abbreviated).unwrap();
    assert_eq!(decoded.source, SeedQrSource::Abbreviated);
    assert_eq!(decoded.mnemonic_words, words);

    let SeedQrPayload::Text(numeric) = numeric_payload(&mnemonic) else {
        panic!("the numeric encoder returns text");
    };
    assert_eq!(numeric.len(), count * 4);
    let decoded = decode_seed_qr_typed(&numeric).unwrap();
    assert_eq!(decoded.source, SeedQrSource::Numeric);
    assert_eq!(decoded.mnemonic_words, words);

    // The two byte payloads: the chain takes them as bytes (the paste
    // door's string cannot carry binary; the image door's raw decode
    // feeds the same chain).
    let SeedQrPayload::Bytes(entropy) = compact_entropy_payload(&mnemonic) else {
        panic!("the compact encoders return bytes");
    };
    assert_eq!(entropy.len(), super::entropy_bytes(count).unwrap());
    let decoded = super::decode_chain(&entropy).unwrap();
    assert_eq!(decoded.source, SeedQrSource::CompactEntropy);
    assert_eq!(decoded.mnemonic_words, words);

    let SeedQrPayload::Bytes(canonical) = canonical_compact_payload(&mnemonic) else {
        panic!("the compact encoders return bytes");
    };
    assert_eq!(
        canonical.len(),
        super::canonical_bytes(super::entropy_bytes(count).unwrap()).unwrap()
    );
    let decoded = super::decode_chain(&canonical).unwrap();
    assert_eq!(decoded.source, SeedQrSource::CompactCanonical);
    assert_eq!(decoded.mnemonic_words, words);
}

#[test]
fn compact_dual_decode_agrees() {
    // The 12-word fixture's entropy-only bytes and its canonical
    // compact bytes both decode to the SAME phrase, named by their
    // own sources (the dual decode).
    let (entropy_hex, phrase) = GOLDEN[0];
    let entropy = hex_bytes(entropy_hex);
    let words = words_vec(phrase);

    let decoded = super::decode_chain(&entropy).unwrap();
    assert_eq!(decoded.source, SeedQrSource::CompactEntropy);
    assert_eq!(decoded.mnemonic_words, words);

    let SeedQrPayload::Bytes(canonical) = canonical_compact_payload(&mnemonic_of(phrase)) else {
        panic!("the canonical encoder returns bytes");
    };
    let decoded = super::decode_chain(&canonical).unwrap();
    assert_eq!(decoded.source, SeedQrSource::CompactCanonical);
    assert_eq!(decoded.mnemonic_words, words);
}

#[test]
fn full_words_decode() {
    let (entropy_hex, phrase) = GOLDEN[1];
    let decoded = decode_seed_qr_typed(phrase).unwrap();
    assert_eq!(decoded.source, SeedQrSource::Words);
    assert_eq!(
        decoded.mnemonic_words.join(" "),
        Mnemonic::from_entropy(&hex_bytes(entropy_hex))
            .unwrap()
            .to_string()
    );
}

#[test]
fn abbreviated_all_short_words_pin() {
    // The dispatch's pinned sentinel: a phrase whose EVERY token is
    // at most 4 letters is treated as the 4-letter abbreviated form
    // and completed by prefix - exactly the reference signer's
    // from_words sentinel. The 4-letter payload loads the SAME seed
    // as the full words.
    let full_words = GOLDEN[0].1;
    let abbreviated: String = full_words
        .split_whitespace()
        .map(|word| word.chars().take(4).collect::<String>())
        .collect::<Vec<_>>()
        .join(" ");
    assert_ne!(abbreviated, full_words);
    let decoded = decode_seed_qr_typed(&abbreviated).unwrap();
    assert_eq!(decoded.source, SeedQrSource::Abbreviated);
    assert_eq!(decoded.mnemonic_words.join(" "), full_words);
}

#[test]
fn only_unique_abbreviations_complete() {
    assert_eq!(
        decode_seed_qr_typed(&format!("{}about", "a ".repeat(11))).unwrap_err(),
        SeedQrRefusal::WordsUnreadable {
            detail: "the abbreviation is ambiguous; give the full word".to_owned(),
        }
    );
    for (token, source) in [
        ("aban", SeedQrSource::Abbreviated),
        ("abandon", SeedQrSource::Words),
    ] {
        let phrase = format!("{}about", format!("{token} ").repeat(11));
        assert_eq!(decode_seed_qr_typed(&phrase).unwrap().source, source);
    }
}

#[test]
fn unknown_word_redacted() {
    let refusal = decode_seed_qr_typed(
        "zorp equip gas caution tired flame gate engine educate floor humor zoo",
    )
    .unwrap_err();
    let SeedQrRefusal::WordsUnreadable { detail } = refusal else {
        panic!("expected a word refusal");
    };
    assert_eq!(
        detail,
        "a word at position 0 is not in the BIP 39 English word list"
    );
}

#[test]
fn words_checksum_rejection() {
    // Every word known, the count valid, the checksum wrong: the
    // phrase's last word replaced with another wordlist word.
    let refusal = decode_seed_qr_typed(
        "shove equip gas caution tired flame gate engine educate floor humor zoo",
    )
    .unwrap_err();
    assert!(matches!(refusal, SeedQrRefusal::WordsUnreadable { .. }));
}

#[test]
fn numeric_checksum_rejection() {
    // The golden numeric form with its LAST index bumped by one: the
    // index is valid, the checksum it spells is not (BIP 39's
    // checksum rides the last word's index bits).
    let bumped = "121802020768124106400009195602431595117715840446";
    let refusal = decode_seed_qr_typed(bumped).unwrap_err();
    assert!(matches!(refusal, SeedQrRefusal::NumericChecksum { .. }));
}

#[test]
fn numeric_index_above_wordlist_refused() {
    // A 4-digit group above the word list's 2048 entries.
    let refusal =
        decode_seed_qr_typed("999902020768124106400009195602431595117715840445").unwrap_err();
    assert_eq!(refusal, SeedQrRefusal::NumericIndex { position: 0 });
    assert!(!refusal.to_string().contains("9999"));
}

#[test]
fn ur_multi_part_refused_with_honest_sentence() {
    // The multi-part shape (the fountain part carries a sequence
    // path): refused, the sentence names the limitation.
    let refusal =
        decode_seed_qr_typed("ur:seed/12-3/lpadbbcsiecyvdidatkpfeghihjtcxiabdfevlms").unwrap_err();
    assert_eq!(
        refusal.to_string(),
        "Multi-part QRs are not supported - use a single-part QR."
    );
}

#[test]
fn ur_refusals_redact_secrets() {
    for text in ["ur:xprvSyntheticSecret/body", "ur:xprvSyntheticSecret"] {
        assert_eq!(
            decode_seed_qr_typed(text).unwrap_err().to_string(),
            "this is a UR of an unexpected form, not a seed QR (expected ur:seed/...)"
        );
    }
    assert!(
        !decode_seed_qr_typed("ur:seed/ZZZZZZZZZZ")
            .unwrap_err()
            .to_string()
            .contains("ZZ")
    );
}

#[test]
fn ur_type_case_insensitive_body_not() {
    // The scheme and type compare case-insensitively; the bytewords
    // body is strictly lowercase (an uppercase body fails the pair
    // lookup).
    let uppercase_type = "ur:SEED/oeadgdstaslplabghydrpfmkbggufgludprfgmaotpiecffltnlpqdenos";
    assert_eq!(
        decode_seed_qr_typed(uppercase_type).unwrap().mnemonic_words,
        words_vec(GOLDEN[0].1)
    );
    let uppercase_body = "ur:seed/OEADGDSTASLPLABGHYDRPFMKBGGUfGLUDPRFGMAOTPIECFFLTNLPQDENOS";
    assert!(matches!(
        decode_seed_qr_typed(uppercase_body),
        Err(SeedQrRefusal::UrBody { .. })
    ));
}

#[test]
fn ur_checksum_refused() {
    // A valid-shape bytewords body whose CRC does not match: the last
    // (checksum) pair swapped for another valid pair.
    let refusal =
        decode_seed_qr_typed("ur:seed/oeadgdstaslplabghydrpfmkbggufgludprfgmaotpiecffltnlpqdenod")
            .unwrap_err();
    assert!(matches!(refusal, SeedQrRefusal::UrBody { .. }));
}

#[test]
fn unrecognized_shape_composes_honest_sentence() {
    // Digit strings of shapes no branch claims land in the composed
    // final refusal (the reference signer's None).
    let refusal = decode_seed_qr_typed("1234567890").unwrap_err();
    let SeedQrRefusal::Unrecognized { detail } = refusal else {
        panic!("the final refusal composes the facts");
    };
    assert!(detail.contains("1 whitespace-separated token"), "{detail}");
    assert!(detail.contains("10 bytes"), "{detail}");
}

#[test]
fn ur_body_not_a_seed_map_refused() {
    // A valid UR whose body decodes (the `ur` crate's doc vector,
    // one zero byte) but is not the seed map.
    let refusal = decode_seed_qr_typed("ur:seed/aetdaowslg").unwrap_err();
    assert!(matches!(refusal, SeedQrRefusal::UrCbor { .. }));
}

// --- the CBOR walk (hand-built maps, definite and indefinite) ---------

#[test]
fn cbor_extreme_lengths_refused() {
    assert_eq!(
        decode_seed_qr_typed("ur:seed/oyadhtzmzmzmzmcwwkcnlo").unwrap_err(),
        SeedQrRefusal::UrCbor {
            detail: "the byte string runs past the payload's end".into()
        }
    );
    for (key, header) in [(1, 0x5b), (3, 0x7b), (5, 0x5b)] {
        let mut map = vec![0xa1, key, header];
        map.extend(u64::MAX.to_be_bytes());
        let SeedQrRefusal::UrCbor { detail } = super::qr_cbor::seed_entropy(&map).unwrap_err()
        else {
            panic!("expected CBOR refusal")
        };
        assert!(detail.contains("runs past the payload's end"));
    }
}

#[test]
fn cbor_limits_extensions_and_entropy() {
    let mut map = vec![0xa2, 1, 0x41, 0, 5];
    map.extend([0xc0; 20]);
    map.push(0);
    assert_eq!(
        super::qr_cbor::seed_entropy(&map).unwrap_err(),
        SeedQrRefusal::UrCbor {
            detail: "CBOR nesting exceeds 8 levels".into()
        }
    );
    for key in [1, 5] {
        let mut map = vec![0xa1, key, 0x58, 129];
        map.extend([0; 129]);
        assert_eq!(
            super::qr_cbor::seed_entropy(&map).unwrap_err(),
            SeedQrRefusal::UrCbor {
                detail: "a byte string exceeds 128 bytes".into()
            }
        );
    }
}

#[rstest]
#[trace]
fn cbor_depth_is_per_branch(#[from(random_seed)] seed: u64) {
    let mut rng = randomness::test_rng(seed);
    for depth in 0..=9 {
        let mut map = vec![0xa2, 1, 0x41, 0, 5, 0x82];
        for _ in 0..2 {
            for _ in 0..depth {
                map.push(if random_range(&mut rng, 0..=1u8) == 0 {
                    0xc0
                } else {
                    0x81
                });
            }
            map.push(0);
        }
        assert_eq!(super::qr_cbor::seed_entropy(&map).is_ok(), depth < 8);
    }
}

#[test]
fn cbor_duplicate_keys_are_ambiguous() {
    for map in [
        &[0xa2, 1, 0x41, 0, 1, 0x41, 1][..],
        &[0xbf, 5, 0, 0x18, 5, 1, 0xff],
        &[0xa2, 1, 0x41, 0, 5, 0xa2, 1, 0, 0x18, 1, 1],
        &[0xa2, 1, 0x41, 0, 5, 0x81, 0xa2, 0x61, 65, 0, 0x61, 65, 1],
    ] {
        assert_eq!(
            super::qr_cbor::seed_entropy(map).unwrap_err(),
            SeedQrRefusal::UrCbor {
                detail: "a repeated key makes the seed map ambiguous".into()
            }
        );
    }
}

#[test]
fn cbor_definite_map_with_unknown_key_skipped() {
    // map(2): 1 -> bytes("AB"), 9 -> "abc" (an unknown key, skipped).
    let entropy = super::qr_cbor::seed_entropy(&Zeroizing::new(vec![
        0xa2, 0x01, 0x42, 0x41, 0x42, 0x09, 0x63, 0x61, 0x62, 0x63,
    ]))
    .unwrap();
    assert_eq!(&*entropy, b"AB");
}

#[test]
fn cbor_validates_two_byte_simple_extensions() {
    for value in 0..=u8::MAX {
        let mut map = Zeroizing::new(vec![0xa2, 1, 0x50]);
        map.extend([0; 16]);
        map.extend([5, 0xf8, value]);
        let result = super::qr_cbor::seed_entropy(&map);
        if value < 32 {
            assert_eq!(
                result.unwrap_err(),
                SeedQrRefusal::UrCbor {
                    detail: "a two-byte simple value must be at least 32".into(),
                }
            );
        } else {
            assert_eq!(result.unwrap().as_slice(), &[0; 16]);
        }
    }
}

#[test]
fn cbor_validates_text_but_not_entropy_as_utf8() {
    let malformed = Zeroizing::new(vec![0xa2, 1, 0x41, 0xff, 3, 0x61, 0xff]);
    assert_eq!(
        super::qr_cbor::seed_entropy(&malformed).unwrap_err(),
        SeedQrRefusal::UrCbor {
            detail: "a text string contains invalid UTF-8".into(),
        }
    );
    let valid = Zeroizing::new(vec![0xa2, 1, 0x41, 0xff, 3, 0x62, 0xc3, 0xa9]);
    assert_eq!(
        super::qr_cbor::seed_entropy(&valid).unwrap().as_slice(),
        &[0xff]
    );
}

#[test]
fn cbor_protocol_fields_read_and_dropped() {
    // map(4): 1 -> bytes("AB"), 2 -> tag(0)1234 (the creation date),
    // 3 -> "nn" (the name), 4 -> "nt" (the note). Only the entropy
    // persists.
    let entropy = super::qr_cbor::seed_entropy(&Zeroizing::new(vec![
        0xa4, 0x01, 0x42, 0x41, 0x42, 0x02, 0xc1, 0x19, 0x04, 0xd2, 0x03, 0x62, 0x6e, 0x6e, 0x04,
        0x62, 0x6e, 0x74,
    ]))
    .unwrap();
    assert_eq!(&*entropy, b"AB");
}

#[test]
fn cbor_requires_one_complete_map() {
    let mut map = vec![0xbf, 1, 0x50];
    map.extend([0; 16]);
    assert_eq!(
        super::qr_cbor::seed_entropy(&map).unwrap_err(),
        SeedQrRefusal::UrCbor {
            detail: "the indefinite seed map is missing its break byte".to_owned(),
        }
    );
    map[0] = 0xa1;
    assert_eq!(
        super::qr_cbor::seed_entropy(&map).unwrap().as_slice(),
        &[0; 16]
    );
    map.extend([0xa1, 1, 0x50]);
    map.extend([1; 16]);
    assert_eq!(
        super::qr_cbor::seed_entropy(&map).unwrap_err(),
        SeedQrRefusal::UrCbor {
            detail: "trailing material after the seed map".to_owned(),
        }
    );
}

#[test]
fn cbor_indefinite_map_walked_to_break() {
    // The indefinite map 0xbf 01 42 41 42 0xff: entries until the
    // break byte.
    let entropy =
        super::qr_cbor::seed_entropy(&Zeroizing::new(vec![0xbf, 0x01, 0x42, 0x41, 0x42, 0xff]))
            .unwrap();
    assert_eq!(&*entropy, b"AB");
}

#[test]
fn cbor_missing_entropy_refused() {
    // map(1): 2 -> tag(0): no entropy payload (key 1).
    let refusal =
        super::qr_cbor::seed_entropy(&Zeroizing::new(vec![0xa1, 0x02, 0xc1, 0x00])).unwrap_err();
    assert!(matches!(refusal, SeedQrRefusal::UrCbor { .. }));
}

#[test]
fn cbor_not_a_map_refused() {
    // A lone integer is not a map.
    assert!(matches!(
        super::qr_cbor::seed_entropy(&Zeroizing::new(vec![0x01])),
        Err(SeedQrRefusal::UrCbor { .. })
    ));
}

// --- the canonical compact's corrupt-payload refusals ------------------

#[test]
fn canonical_padding_bits_refused() {
    // The canonical form's trailing padding bits set nonzero: corrupt.
    let SeedQrPayload::Bytes(mut bytes) = canonical_compact_payload(&mnemonic_of(GOLDEN[0].1))
    else {
        panic!("the canonical encoder returns bytes");
    };
    let last = bytes.len() - 1;
    bytes[last] |= 0x01;
    let refusal = super::decode_chain(&bytes).unwrap_err();
    assert!(matches!(refusal, SeedQrRefusal::CompactPadding));
}

#[test]
fn canonical_checksum_bits_refused() {
    // A bit flipped in the second-to-last byte (inside the last
    // word's checksum bits, padding untouched): the indexes unpack,
    // the phrase fails its checksum.
    let SeedQrPayload::Bytes(mut bytes) = canonical_compact_payload(&mnemonic_of(GOLDEN[0].1))
    else {
        panic!("the canonical encoder returns bytes");
    };
    let last_data = bytes.len() - 2;
    bytes[last_data] ^= 0x01;
    let refusal = super::decode_chain(&bytes).unwrap_err();
    assert!(matches!(refusal, SeedQrRefusal::CompactChecksum { .. }));
}

#[test]
fn byte_length_refused() {
    // A byte length in neither compact form's set.
    let refusal = super::decode_chain(&[0u8; 18]).unwrap_err();
    let SeedQrRefusal::Unrecognized { detail } = refusal else {
        panic!("the final refusal names the length");
    };
    assert!(detail.contains("18 bytes"), "{detail}");
}

// --- the image-import leg (matrix -> luminance plane -> rqrr) ----------

/// The QR matrix's luminance plane: each module as a `scale x scale`
/// block (0 dark, 255 light), wrapped in a `quiet`-module white
/// border - the quiet zone the QR spec requires for detection.
fn rasterize(matrix: &super::SeedQrMatrix, scale: usize, quiet: usize) -> (u32, u32, Vec<u8>) {
    let side = usize::try_from(matrix.side).unwrap();
    let total = (side + 2 * quiet) * scale;
    let mut luma = vec![255u8; total * total];
    let mut offset = 0;
    for row in 0..side {
        for column in 0..side {
            if matrix.modules.as_bytes()[offset] == b'1' {
                let base_y = (row + quiet) * scale;
                let base_x = (column + quiet) * scale;
                for y in base_y..base_y + scale {
                    for x in base_x..base_x + scale {
                        luma[y * total + x] = 0;
                    }
                }
            }
            offset += 1;
        }
    }
    (
        u32::try_from(total).unwrap(),
        u32::try_from(total).unwrap(),
        luma,
    )
}

#[test]
fn malformed_ur_never_becomes_compact_entropy() {
    let refusal = decode_seed_qr_typed("ur:seed/abcdefgh").unwrap_err();
    for scheme in ["UR", "Ur", "uR", "ur"] {
        let text = format!("{scheme}:SEED/ABCDEFGH");
        assert_eq!(decode_seed_qr_typed(&text).unwrap_err(), refusal);
        let matrix = matrix_of(&SeedQrPayload::Text(Zeroizing::new(text)));
        let (width, height, luma) = rasterize(&matrix, 8, 4);
        assert_eq!(
            decode_seed_qr_image_typed(width, height, &luma).unwrap_err(),
            refusal
        );
    }
}

#[test]
fn image_import_roundtrip() {
    // Render the 4-letter words QR for the 12-word fixture, rasterize
    // it (scale 8, quiet zone 4 - the same shape the e2e's fixture
    // PNG carries), and load it through the image decode door.
    let phrase = GOLDEN[0].1;
    let matrix = render_seed_qr_typed(&words_vec(phrase), SeedQrVariant::StandardWords).unwrap();
    let (width, height, luma) = rasterize(&matrix, 8, 4);
    let decoded = decode_seed_qr_image_typed(width, height, &luma).unwrap();
    assert_eq!(decoded.source, SeedQrSource::Abbreviated);
    assert_eq!(
        decode_seed_qr_image_typed(width, height * 2, &luma.repeat(2)).unwrap_err(),
        SeedQrRefusal::MultipleQrCodes
    );
    assert_eq!(decoded.mnemonic_words.join(" "), phrase);
}

#[rstest]
#[case(SeedQrVariant::CompactEntropy, SeedQrSource::CompactEntropy)]
#[case(SeedQrVariant::CompactCanonical, SeedQrSource::CompactCanonical)]
fn image_import_compact_roundtrip(#[case] variant: SeedQrVariant, #[case] source: SeedQrSource) {
    let phrase = GOLDEN[0].1;
    let words = words_vec(phrase);
    let payload = payload_for(&mnemonic_of(phrase), variant);
    let (width, height, luma) = rasterize(&matrix_of(&payload), 8, 4);
    let decoded = decode_seed_qr_image_typed(width, height, &luma).unwrap();
    assert_eq!(decoded.source, source);
    assert_eq!(decoded.mnemonic_words, words);
}

#[test]
fn image_without_qr_refused() {
    // A plain white plane: no QR pattern, the honest sentence.
    let refusal = decode_seed_qr_image_typed(400, 400, &vec![255u8; 400 * 400]).unwrap_err();
    assert_eq!(refusal.to_string(), "No QR code found in this image.");
}

#[test]
fn image_plane_shape_refused() {
    for (width, height, plane) in [
        (10, 10, &[255u8; 99][..]),
        (u32::MAX, 0, &[]),
        (u32::MAX, u32::MAX, &[]),
    ] {
        let SeedQrRefusal::ImageShape { detail } =
            decode_seed_qr_image_typed(width, height, plane).unwrap_err()
        else {
            panic!("expected image shape refusal")
        };
        assert!(!detail.is_empty());
    }
}

// --- the render door and the hygiene surfaces ---------------------------

#[test]
fn render_all_variants_matrix_shape() {
    let words = words_vec(GOLDEN[0].1);
    for variant in [
        SeedQrVariant::StandardWords,
        SeedQrVariant::Numeric,
        SeedQrVariant::CompactEntropy,
        SeedQrVariant::CompactCanonical,
    ] {
        let matrix = render_seed_qr_typed(&words, variant).unwrap();
        let side = usize::try_from(matrix.side).unwrap();
        assert_eq!(matrix.modules.len(), side * side);
        assert!(matrix.modules.chars().all(|c| c == '0' || c == '1'));
    }
}

#[test]
fn render_refuses_unknown_words() {
    let refusal =
        render_seed_qr_typed(&words_vec("zorp yorp"), SeedQrVariant::Numeric).unwrap_err();
    assert!(matches!(refusal, SeedQrRefusal::WordsUnreadable { .. }));
}

#[test]
fn render_variant_names_parse() {
    // The UI sends the variant as its snake_case name (strum's wire
    // form); every name round-trips through the parse.
    use strum::IntoEnumIterator as _;
    for variant in SeedQrVariant::iter() {
        let name: &'static str = variant.into();
        let parsed: SeedQrVariant = name.parse().unwrap();
        assert_eq!(parsed, variant);
    }
}

#[test]
fn secret_types_debug_redacted() {
    // The three secret-carrying types must never print their payload.
    let phrase = GOLDEN[0].1;
    let first_word = phrase.split_whitespace().next().unwrap();

    let decoded = decode_seed_qr_typed(phrase).unwrap();
    let debug = format!("{decoded:?}");
    assert!(debug.contains("<redacted>"), "{debug}");
    assert!(!debug.contains(first_word), "{debug}");

    let payload = standard_words_payload(&mnemonic_of(phrase));
    let debug = format!("{payload:?}");
    assert!(debug.contains("<redacted>"), "{debug}");
    assert!(!debug.contains(first_word), "{debug}");

    let matrix = render_seed_qr_typed(&words_vec(phrase), SeedQrVariant::Numeric).unwrap();
    let debug = format!("{matrix:?}");
    assert!(debug.contains("<redacted>"), "{debug}");
    assert!(!debug.contains("111"), "{debug}");
}

// --- the image leg's pixel math (the UI's canvas companions) -----------

// PROVENANCE: hand-computed integer BT.601 (luma = (299R + 587G + 114B)
// / 1000, floored) with the alpha-over-white blend
// ((luma x A + 255 x (255 - A)) / 255, floored). A 2x2 plane covers
// each weight, the floor, and the transparency flatten.
#[test]
fn luma_plane_hand_computed_2x2() {
    // Pixel 1: pure red, opaque -> (255x299)/1000 = 76.245 -> 76.
    // Pixel 2: pure green, opaque -> (255x587)/1000 = 149.685 -> 149.
    // Pixel 3: pure blue, opaque -> (255x114)/1000 = 29.07 -> 29.
    // Pixel 4: fully transparent black -> 0 over white -> 255.
    let rgba = [
        255, 0, 0, 255, //
        0, 255, 0, 255, //
        0, 0, 255, 255, //
        0, 0, 0, 0,
    ];
    assert_eq!(luma_plane(&rgba), vec![76, 149, 29, 255]);
}

// The alpha blend's half coverage: a black pixel at alpha 128 blends
// over white to (0x128 + 255x127)/255 = 32385/255 = 127. An opaque
// gray is its own value (299 + 587 + 114 = 1000).
#[test]
fn luma_plane_blends_and_grays() {
    let rgba = [
        0, 0, 0, 128, //  -> 127 (half over white)
        128, 128, 128, 255, // -> 128 (an opaque gray is itself)
        255, 255, 255, 255, // -> 255
        1, 2, 3, 255, // -> 1815/1000 -> 1 (the floor)
    ];
    assert_eq!(luma_plane(&rgba), vec![127, 128, 255, 1]);
}

// A realistic gradient: 256 opaque gray steps map identically (the
// weights sum to 1000), and the plane length is the pixel count.
#[test]
fn luma_plane_opaque_gray_gradient_is_identity() {
    let rgba: Vec<u8> = (0..=255u8).flat_map(|v| [v, v, v, 255]).collect();
    let luma = luma_plane(&rgba);
    assert_eq!(luma.len(), 256);
    assert_eq!(luma, (0..=255u8).collect::<Vec<u8>>());
}

// The downscale: sides at or below the cap pass through; a larger
// image shrinks to the cap, aspect kept (exact integer round half up).
#[rstest]
#[trace]
fn downscale_keeps_the_aspect_at_the_cap(
    #[values(
        (1600u32, 1600u32, 1600u32, 1600u32),
        (800, 600, 800, 600),
        (4000, 3000, 1600, 1200),
        (3000, 4000, 1200, 1600),
        (1601, 1601, 1600, 1600),
        (4032, 1908, 1600, 757),
        (1908, 4032, 757, 1600),
        // The rounded-down corner: a sliver keeps one pixel, never zero.
        (6664, 1, 1600, 1),
        (1, 6664, 1, 1600)
    )]
    vector: (u32, u32, u32, u32),
) {
    let (width, height, want_w, want_h) = vector;
    assert_eq!(downscaled_dimensions(width, height), (want_w, want_h));
}

// Random large images: both scaled sides at most the cap, both
// nonzero, and the aspect within one rounding step per side.
#[rstest]
#[trace]
fn downscale_of_random_sizes_stays_bounded_and_proportional(#[from(random_seed)] seed: u64) {
    let mut rng = randomness::test_rng(seed);
    for _ in 0..64 {
        let width = random_range(&mut rng, 1..=8000u32);
        let height = random_range(&mut rng, 1..=8000u32);
        let (scaled_w, scaled_h) = downscaled_dimensions(width, height);
        assert!(scaled_w > 0 && scaled_h > 0, "{width}x{height}");
        assert!(scaled_w <= MAX_IMAGE_SIDE && scaled_h <= MAX_IMAGE_SIDE);
        // |scaled_w/width - scaled_h/height| <= one rounding unit:
        // cross-multiplied, twice the residual stays below the sum
        // of the two rounding bounds.
        let residual = (u64::from(scaled_w) * u64::from(height))
            .abs_diff(u64::from(scaled_h) * u64::from(width));
        let bound = u64::from(width) + u64::from(height);
        assert!(
            residual <= bound,
            "{width}x{height} -> {scaled_w}x{scaled_h}"
        );
    }
}
