use super::*;
use bitcoin::hex::DisplayHex as _;
use rstest::rstest;

#[rstest]
#[trace]
fn passphrase_identity_uses_nfkd(#[from(random_seed)] seed: u64) {
    assert!(!passphrase_changes_wallet("e\u{301}", "é"));
    assert!(passphrase_changes_wallet("wallet ", "wallet"));
    assert!(!passphrase_changes_wallet(
        &format!("{seed}e\u{301}"),
        &format!("{seed}é")
    ));
}

// Fresh-entropy seed drawn each run; feeds the deterministic stream for
// the randomized test variants (the workspace's randomized-testing
// idiom).
#[rstest::fixture]
fn random_seed() -> u64 {
    use randomness::Rng as _;
    randomness::make_true_rng().next_u64()
}

// PROVENANCE: the entropy vectors below are the official BIP 39
// deterministic test set (trezor-crypto's vectors.json, published in
// the BIP 39 reference material): all-00 / all-7f / all-ff entropy at
// each of the five published lengths (the set carries 12/18/24 rows;
// the 15/21 rows are cross-computed with the independent Python
// reference, see the pins below -- no official 15/21 vectors are
// published).
const OFFICIAL_VECTORS_12: [(&str, &str); 3] = [
    (
        "00000000000000000000000000000000",
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    ),
    (
        "7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
        "legal winner thank year wave sausage worth useful legal winner thank yellow",
    ),
    (
        "ffffffffffffffffffffffffffffffff",
        "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
    ),
];
const OFFICIAL_VECTORS_15: [(&str, &str); 3] = [
    (
        "0000000000000000000000000000000000000000",
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon address",
    ),
    (
        "7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
        "legal winner thank year wave sausage worth useful legal winner thank year wave sausage wise",
    ),
    (
        "ffffffffffffffffffffffffffffffffffffffff",
        "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrist",
    ),
];
const OFFICIAL_VECTORS_18: [(&str, &str); 3] = [
    (
        "000000000000000000000000000000000000000000000000",
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon agent",
    ),
    (
        "7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
        "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal will",
    ),
    (
        "ffffffffffffffffffffffffffffffffffffffffffffffff",
        "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo when",
    ),
];
const OFFICIAL_VECTORS_21: [(&str, &str); 3] = [
    (
        "00000000000000000000000000000000000000000000000000000000",
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon admit",
    ),
    (
        "7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
        "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year viable",
    ),
    (
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo veteran",
    ),
];
const OFFICIAL_VECTORS_24: [(&str, &str); 3] = [
    (
        "0000000000000000000000000000000000000000000000000000000000000000",
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
    ),
    (
        "7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
        "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title",
    ),
    (
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote",
    ),
];

// The five official tables by word count (12, 15, 18, 21, 24): the
// table index is the strength's position in the list.

// The official table for one word count, with the count's bits.
fn official_table(word_count: usize) -> (&'static [(&'static str, &'static str); 3], u32) {
    match word_count {
        12 => (&OFFICIAL_VECTORS_12, 128),
        15 => (&OFFICIAL_VECTORS_15, 160),
        18 => (&OFFICIAL_VECTORS_18, 192),
        21 => (&OFFICIAL_VECTORS_21, 224),
        24 => (&OFFICIAL_VECTORS_24, 256),
        other => panic!("no official table for {other} words"),
    }
}

// The 12-word mnemonic of the official vector, as a word list.
fn words12() -> Vec<String> {
    OFFICIAL_VECTORS_12[0]
        .1
        .split(' ')
        .map(str::to_owned)
        .collect()
}

// Uniform random value from an inclusive range (the workspace's
// randomized-test idiom; the trait method needs the uniform seam).
fn random_range<T>(
    rng: &mut impl randomness::Rng,
    range: impl randomness::distributions::uniform::SampleRange<T>,
) -> T {
    range.sample_single(rng).unwrap()
}

#[rstest]
#[trace]
fn bip39_official_entropy_vectors(
    #[values(0, 1, 2)] vector: usize,
    #[values(12, 15, 18, 21, 24)] word_count: usize,
) {
    let (table, bits) = official_table(word_count);
    let (entropy_hex, expected_words) = table[vector];
    let entropy: Vec<u8> =
        bitcoin::hex::FromHex::from_hex(entropy_hex).expect("vector entropy is hex");
    let spec = entropy_spec_typed(u32::try_from(entropy.len()).unwrap() * 8).unwrap();
    assert_eq!(spec.bits, bits, "the word count's own strength");
    let generated = generate_mnemonic_from_parts(&entropy, &[], &spec);
    assert_eq!(
        generated.mnemonic_words.join(" "),
        expected_words,
        "official BIP 39 vector (entropy {entropy_hex})"
    );
    assert_eq!(generated.mnemonic_words.len(), word_count);
    assert_eq!(generated.entropy_bits, bits);
}

// PROVENANCE: BIP 39 seed = PBKDF2-HMAC-SHA512(mnemonic-NFKD,
// "mnemonic" + passphrase, 2048 rounds). Expected values cross-computed
// with an independent Python reference (hashlib.pbkdf2_hmac); the empty-
// passphrase 12-word value matches the vector published with the BIP 39
// test set (5eb00bbd...) and the TREZOR one matches the official
// trezor-crypto vector (c55257c3...).
#[rstest]
#[case(
    words12(),
    None,
    "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4"
)]
#[case(
    words12(),
    Some("TREZOR".to_string()),
    "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04"
)]
#[case(
    OFFICIAL_VECTORS_24[0].1.split(' ').map(str::to_owned).collect::<Vec<String>>(),
    None,
    "408b285c123836004f4b8842c89324c1f01382450c0d439af345ba7fc49acf705489c6fc77dbd4e3dc1dd8cc6bc9f043db8ada1e243c4a0eafb290d399480840"
)]
fn bip39_official_seed_vectors(
    #[case] words: Vec<String>,
    #[case] passphrase: Option<String>,
    #[case] expected_seed_hex: &str,
) {
    let seed = mnemonic_seed(&words, passphrase.as_deref()).expect("official vectors parse");
    use bitcoin::hex::DisplayHex as _;
    assert_eq!(seed.as_slice().to_lower_hex_string(), expected_seed_hex);
}

// The seed-hex door reproduces the same official vectors through the
// typed boundary, and an unreadable phrase refuses by name.
#[rstest]
#[case(
    words12(),
    None,
    "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4"
)]
#[case(
    words12(),
    Some("TREZOR".to_string()),
    "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04"
)]
// BIP 39 zero-entropy mnemonic, independently computed with Python
// hashlib.pbkdf2_hmac('sha512', words, b'mnemonic' + passphrase, 2048).
#[case(words12(), Some(" TREZOR ".to_owned()), "c3e2744f57e3f6e362753a4a240fa209988f367d09b2d77b05b62ced64c7f175ebebd7bfa2d424260697eafa26991241992d6627d64f4b4eba2d178db20a0275")]
#[case(words12(), Some("   ".to_owned()), "9deec7f3335232f327db724e57876a300d7f50f514421bfa21529341c96d2d03f30a298e2bec5ad47441a987e610e939ef78296211fbfd655f67a1099302e0f5")]
fn the_seed_hex_door_reproduces_the_reference_vectors(
    #[case] words: Vec<String>,
    #[case] passphrase: Option<String>,
    #[case] expected_seed_hex: &str,
) {
    let seed_hex = bip39_seed_hex_typed(words, passphrase).expect("official vectors parse");
    assert_eq!(seed_hex, expected_seed_hex);
}

#[test]
fn the_seed_hex_door_refuses_an_unreadable_phrase() {
    let error = bip39_seed_hex_typed(vec!["not".to_string(), "words".to_string()], None)
        .expect_err("an unreadable phrase refuses");
    assert!(
        matches!(error, SeedRefusal::MnemonicUnreadable { .. }),
        "{error}"
    );
}

// PROVENANCE: the same official vector set, exercised from the words
// side: the correct phrases must parse, and each corrupted phrase must
// fail (trezor-crypto negative vectors + count defects).
#[rstest]
#[trace]
fn mnemonic_check_accepts_official(
    #[values(0, 1, 2)] vector: usize,
    #[values(12, 15, 18, 21, 24)] word_count: usize,
) {
    let (table, _bits) = official_table(word_count);
    let words: Vec<String> = table[vector].1.split(' ').map(str::to_owned).collect();
    let check = mnemonic_check_typed(words.clone());
    assert!(
        check.valid,
        "official vector must parse: {}",
        table[vector].1
    );
    assert!(check.checksum_ok, "official vector checksum passes");
    assert_eq!(check.word_count, u64::try_from(word_count).unwrap());
    // The engine checks the phrase as submitted (word list words are
    // lowercase; case folding is the submitting layer's business).
    let check2 = mnemonic_check_typed(words.iter().map(|w| w.to_uppercase()).collect());
    assert!(!check2.valid);
    assert_eq!(check2.word_count, u64::try_from(word_count).unwrap());
}

#[rstest]
#[case(
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon",
    12
)] // the checksum the official vector expects is "about", not a 12th "abandon"
#[case("zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo", 12)] // official checksum expects "wrong" as the 12th word
#[case(
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon",
    11
)] // bad count
#[case(
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about about",
    13
)] // bad count
#[case(
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon notaword",
    12
)] // unknown word
fn mnemonic_check_rejects(#[case] phrase: &str, #[case] expected_count: u64) {
    let words: Vec<String> = phrase.split(' ').map(str::to_owned).collect();
    let check = mnemonic_check_typed(words);
    assert!(!check.valid, "{phrase:?} must not parse");
    assert!(
        !check.checksum_ok,
        "{phrase:?} must not pass the checksum layer"
    );
    assert_eq!(check.word_count, expected_count);
}

#[test]
fn mnemonic_inspection_distinguishes_failures_without_echoing_words() {
    let mut unknown = vec!["abandon".to_owned(); 11];
    unknown.push("aboutt".into());
    for (words, badge, conclusion, reason, action, row_count) in [
        (
            words12(),
            "Checksum valid",
            "valid BIP 39 mnemonic of 12 words",
            "verified locally",
            "derives",
            1,
        ),
        (
            vec!["abandon".into()],
            "Not a valid mnemonic",
            "phrase holds 1.",
            "could not be checked",
            "in order",
            1,
        ),
        (
            unknown,
            "Not a valid mnemonic",
            "1 word(s)",
            "word list first",
            "Review words",
            2,
        ),
        (
            vec!["abandon".into(); 12],
            "Not a valid mnemonic",
            "checksum fails",
            "whole phrase",
            "order and spelling",
            1,
        ),
    ] {
        let count = words.len();
        let report = mnemonic_inspection_typed(words);
        assert_eq!(report.heading, "Mnemonic check");
        assert_eq!(report.badge.label, badge);
        assert_eq!(report.rows.len(), row_count);
        assert_eq!(report.rows.first().unwrap().value, count.to_string());
        assert!(report.verdict.conclusion.contains(conclusion));
        assert!(report.verdict.reason.contains(reason));
        assert!(report.verdict.next_action.contains(action));
        assert!(!format!("{report:?}").contains("aboutt"));
    }
}

#[test]
fn mnemonic_check_empty_list() {
    let check = mnemonic_check_typed(Vec::new());
    assert!(!check.valid);
    assert!(!check.checksum_ok);
    assert_eq!(check.word_count, 0);
}

// --- the canonical entropy encoding and the domain-separated mask -------

// PROVENANCE: the encoding is this module's own spec (module doc): the
// 24-byte tag, then two bytes per observation (source byte, outcome
// byte). The pins below are the byte-exact streams; the mask hashes
// were cross-computed with an independent Python reference
// (hashlib.sha256) and are pinned so any reimplementation reproduces
// the mask bit for bit.
#[rstest]
#[case("coin heads", &[0x00u8, 0x00][..], "d4816118bc67906ae0cbd0760372505a7c8c04f3164b6aa204e31157da62c42e")]
#[case("coin tails", &[0x00u8, 0x01][..], "f4df322ee3ad918827c37d45eb65ce3f44ac9d8475580fcf225072be9f59e4bf")]
#[case("dice 1", &[0x01u8, 0x01][..], "ef23d34876d4887e195294ea3a99f7e1d67aa749f60d895eb156904b7a65fdcb")]
#[case("dice 6", &[0x01u8, 0x06][..], "ed5a51f005290a9f281940756c28c91d8df7f87deb14963c44f84c21d7027e5a")]
fn canonical_stream_and_mask_known_answers(
    #[case] _label: &str,
    #[case] expected_tail: &[u8],
    #[case] expected_mask_hex: &str,
) {
    use bitcoin::hex::DisplayHex as _;
    let observations = observations_from_tail(expected_tail);
    let stream = canonical_stream(&observations);
    assert_eq!(&stream[..ENTROPY_DOMAIN_TAG.len()], ENTROPY_DOMAIN_TAG);
    assert_eq!(&stream[ENTROPY_DOMAIN_TAG.len()..], expected_tail);
    assert_eq!(
        supplemental_mask(&observations).to_lower_hex_string(),
        expected_mask_hex
    );
}

// Rebuilds the observation list whose canonical two-bytes-per-entry
// tail is `tail` (the masks' test helper).
fn observations_from_tail(tail: &[u8]) -> Vec<Observation> {
    tail.as_chunks::<2>()
        .0
        .iter()
        .map(|pair| match (pair[0], pair[1]) {
            (0x00, 0x00) => Observation::Coin {
                outcome: CoinOutcome::Heads,
            },
            (0x00, 0x01) => Observation::Coin {
                outcome: CoinOutcome::Tails,
            },
            (0x01, face) => Observation::Dice { outcome: face },
            _ => panic!("test tail bytes must be canonical"),
        })
        .collect()
}

// PROVENANCE: the four-observation mixed transcript's mask, again
// cross-computed with hashlib.sha256 over
// tag || 00 00 || 01 03 || 00 01 || 01 06.
#[test]
fn mixed_transcript_mask_known_answer() {
    use bitcoin::hex::DisplayHex as _;
    let json = r#"[
        {"source":"coin","outcome":"heads"},
        {"source":"dice","outcome":3},
        {"source":"coin","outcome":"tails"},
        {"source":"dice","outcome":6}
    ]"#;
    let observations = parse_observations(json).expect("mixed transcript parses");
    assert_eq!(
        supplemental_mask(&observations).to_lower_hex_string(),
        "50c5debb693eb690ab803f81a9e4262f9f714df6c15bdebf33f115e67325530a"
    );
}

// PROVENANCE: end-to-end known answer with a FIXED OS draw R and a
// fixed transcript U: R = 00*16, U = the mixed transcript above. The
// mask's first 16 bytes XOR to entropy 50c5debb693eb690ab803f81a9e4262f,
// whose 12 words were derived with the official word list (the BIP 39
// English list) and the BIP 39 checksum rule.
#[test]
fn entropy_xor_known_answer_fixed_r_and_u() {
    let json = r#"[
        {"source":"coin","outcome":"heads"},
        {"source":"dice","outcome":3},
        {"source":"coin","outcome":"tails"},
        {"source":"dice","outcome":6}
    ]"#;
    let observations = parse_observations(json).expect("mixed transcript parses");
    let spec = entropy_spec_typed(128).expect("128 is a strength");
    let generated = generate_mnemonic_from_parts(&[0u8; 16], &observations, &spec);
    assert_eq!(
        generated.mnemonic_words.join(" "),
        "express confirm put sponsor twin embark puppy among like execute another garage"
    );
    // The entropy reveal's fields, byte-exact: the mixed entropy is
    // the mask's first 16 bytes (R = 00*16), the canonical form is the
    // domain tag plus the four observations' two-byte entries (the
    // mask pin above is its SHA-256, cross-computed independently).
    assert_eq!(generated.entropy_hex, "50c5debb693eb690ab803f81a9e4262f");
    assert_eq!(
        generated.supplemental_hex,
        "626974636f696e2d616e76696c2f656e74726f70792f76310000010300010106"
    );
}

// With no observations the reveal's facts are the OS draw's own bytes
// and an empty canonical form (nothing supplemental rode the draw).
#[test]
fn entropy_reveal_without_supplement_is_the_os_draw_itself() {
    let spec = entropy_spec_typed(128).expect("128 is a strength");
    let generated = generate_mnemonic_from_parts(&[0xab_u8; 16], &[], &spec);
    assert_eq!(generated.entropy_hex, "abababababababababababababababab");
    assert_eq!(generated.supplemental_hex, "");
}

// PROVENANCE: the same construction with R = ff*16 and a single heads
// toss: the mask (d4816118...) XORed with ff*16 gives
// 2b7e9ee743986f951f342f89fc8dafa5, whose words were derived with the
// official word list (same method as the vector above).
#[test]
fn entropy_xor_known_answer_second_vector() {
    let observations = vec![Observation::Coin {
        outcome: CoinOutcome::Heads,
    }];
    let spec = entropy_spec_typed(128).expect("128 is a strength");
    let generated = generate_mnemonic_from_parts(&[0xff_u8; 16], &observations, &spec);
    assert_eq!(
        generated.mnemonic_words.join(" "),
        "clock visual right mango manage skin lamp magnet measure tongue hip enhance"
    );
}

// Empty observations add no bytes and no XOR: the words are the OS
// draw's own official vector.
#[rstest]
#[trace]
fn empty_observations_xor_nothing(
    #[values(0, 1, 2)] vector: usize,
    #[values(12, 15, 18, 21, 24)] word_count: usize,
) {
    let (table, bits) = official_table(word_count);
    let (entropy_hex, expected_words) = table[vector];
    let entropy: Vec<u8> =
        bitcoin::hex::FromHex::from_hex(entropy_hex).expect("vector entropy is hex");
    let spec = entropy_spec_typed(u32::try_from(entropy.len()).unwrap() * 8).unwrap();
    let generated = generate_mnemonic_from_parts(&entropy, &[], &spec);
    assert_eq!(generated.mnemonic_words.join(" "), expected_words);
    assert_eq!(generated.entropy_bits, bits);
}

// --- nominal entropy progress (fixed-point centipoints) -----------------

#[rstest]
#[trace]
fn entropy_spec_reference_targets(#[values(128, 160, 192, 224, 256)] bits: u32) {
    let spec = entropy_spec_typed(bits).expect("all five strengths are legal");
    assert_eq!(spec.bits, bits);
    // One fair toss carries exactly 1.0 nominal bits.
    assert_eq!(spec.coins_required, bits);
}

#[test]
fn entropy_spec_dice_counts_are_the_reference_ceilings() {
    // Each strength's die count reaches the target nominally, and the
    // count one below does not (log2(6) = 2.5849... per roll).
    for (bits, rolls) in [(128u32, 50u32), (160, 62), (192, 75), (224, 87), (256, 100)] {
        assert_eq!(entropy_spec_typed(bits).unwrap().dice_required, rolls);
        let roll_microbits = u128::from(rolls) * 2_584_962;
        assert!(
            roll_microbits >= u128::from(bits) * 1_000_000,
            "{rolls} rolls reach {bits} bits"
        );
        let one_below = u128::from(rolls - 1) * 2_584_962;
        assert!(
            one_below < u128::from(bits) * 1_000_000,
            "{} rolls do not reach {bits} bits",
            rolls - 1
        );
    }
}

#[rstest]
#[case(0)]
#[case(1)]
#[case(64)]
#[case(127)]
#[case(129)]
#[case(161)]
#[case(223)]
#[case(225)]
#[case(512)]
fn entropy_spec_refuses_other_strengths(#[case] strength: u32) {
    let error = entropy_spec_typed(strength).expect_err("only the five BIP 39 strengths are legal");
    assert!(matches!(error, SeedRefusal::Strength { provided } if provided == strength));
    // The refusal copy names all five legal strengths.
    assert!(error.to_string().contains("128, 160, 192, 224 or 256"));
}

#[rstest]
#[trace]
fn progress_targets_in_centipoints(#[values(128, 160, 192, 224, 256)] bits: u32) {
    let spec = entropy_spec_typed(bits).unwrap();
    let coins: String = serde_json::to_string(
        &(0..spec.coins_required)
            .map(|_| serde_json::json!({"source": "coin", "outcome": "heads"}))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let progress = entropy_progress_typed(&coins).unwrap();
    assert_eq!(progress.theoretical_bits, u64::from(bits) * 100);
    assert_eq!(progress.observations_count, u64::from(bits));
    let dice: String = serde_json::to_string(
        &(0..spec.dice_required)
            .map(|i| serde_json::json!({"source": "dice", "outcome": i % 6 + 1}))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let progress = entropy_progress_typed(&dice).unwrap();
    assert!(
        progress.theoretical_bits >= u64::from(bits) * 100,
        "the reference counts must reach the target nominally"
    );
    assert_eq!(progress.reference_bits, REFERENCE_CENTIPOINTS);
}

#[rstest]
#[case(r#"[]"#, 0, 0)]
#[case(r#"[{"source":"coin","outcome":"heads"}]"#, 1, 100)]
#[case(r#"[{"source":"coin","outcome":"tails"}]"#, 1, 100)]
#[case(r#"[{"source":"dice","outcome":1}]"#, 1, 258)] // 2.5849... floored once: 2_584_962/10_000
#[case(r#"[{"source":"dice","outcome":6}]"#, 1, 258)]
#[case(
    r#"[{"source":"coin","outcome":"heads"},{"source":"coin","outcome":"tails"}]"#,
    2,
    200
)]
fn progress_single_observations(#[case] json: &str, #[case] count: u64, #[case] centipoints: u64) {
    let progress = entropy_progress_typed(json).unwrap();
    assert_eq!(progress.observations_count, count);
    assert_eq!(progress.theoretical_bits, centipoints);
}

// 50 die rolls: 50 x 2_584_962 = 129_248_100 microbits = 12_924
// centipoints (129.24 bits); the once-floored conversion.
#[test]
fn progress_fifty_rolls_exact_centipoints() {
    let json: String = (0..50)
        .map(|i| format!(r#"{{"source":"dice","outcome":{}}}"#, i % 6 + 1))
        .collect::<Vec<_>>()
        .join(",");
    let progress = entropy_progress_typed(&format!("[{json}]")).unwrap();
    assert_eq!(progress.theoretical_bits, 12_924);
    assert_eq!(progress.observations_count, 50);
}

// 128 tosses + 50 rolls: 12_800 + 12_924 = 25_724 centipoints.
#[test]
fn progress_mixed_transcript_sums_both_rates() {
    let mut entries: Vec<String> = (0..128)
        .map(|_| r#"{"source":"coin","outcome":"heads"}"#.to_string())
        .collect();
    for i in 0..50 {
        entries.push(format!(r#"{{"source":"dice","outcome":{}}}"#, i % 6 + 1));
    }
    let progress = entropy_progress_typed(&format!("[{}]", entries.join(","))).unwrap();
    assert_eq!(progress.theoretical_bits, 25_724);
    assert_eq!(progress.observations_count, 178);
}

// Randomized variant: an arbitrary transcript's centipoints equal the
// hand-computed sum of its per-source rates (the same once-floored
// formula, computed independently of the code under test).
#[rstest]
#[trace]
fn progress_randomized_transcripts_match_the_formula(#[from(random_seed)] seed: u64) {
    let mut rng = randomness::test_rng(seed);
    for _ in 0..32 {
        let coins = random_range(&mut rng, 0..=60u32);
        let dice = random_range(&mut rng, 0..=60u32);
        let mut entries: Vec<String> = (0..coins)
            .map(|i| {
                format!(
                    r#"{{"source":"coin","outcome":"{}"}}"#,
                    if i % 2 == 0 { "heads" } else { "tails" }
                )
            })
            .collect();
        for i in 0..dice {
            entries.push(format!(r#"{{"source":"dice","outcome":{}}}"#, i % 6 + 1));
        }
        let json = format!("[{}]", entries.join(","));
        let expected = (u128::from(coins) * 1_000_000 + u128::from(dice) * 2_584_962) / 10_000;
        let progress = entropy_progress_typed(&json).unwrap();
        assert_eq!(progress.theoretical_bits, u64::try_from(expected).unwrap());
        assert_eq!(progress.observations_count, u64::from(coins + dice));
    }
}

#[rstest]
#[case("not json at all")]
#[case(r#"{"source":"coin","outcome":"heads"}"#)] // a bare object, not a list
#[case(r#"[{"source":"rain","outcome":1}]"#)] // unknown source
#[case(r#"[{"source":"dice","outcome":0}]"#)] // impossible face
#[case(r#"[{"source":"dice","outcome":7}]"#)] // impossible face
#[case(r#"[{"source":"dice","outcome":"three"}]"#)] // outcome not an integer
#[case(r#"[{"source":"coin","outcome":"sides"}]"#)] // unknown face word
#[case(r#"[{"source":"dice","outcome":1,"weight":3}]"#)] // unknown field refused
fn progress_refuses_malformed_transcripts(#[case] json: &str) {
    assert!(
        entropy_progress_typed(json).is_err(),
        "{json:?} must be refused"
    );
}

// --- derivation over the engine's BIP 32 seam ---------------------------

// PROVENANCE: mnemonic "abandon ... about" (the official 12-word
// vector) with an empty passphrase. Expected xprv/xpub/address values
// were cross-computed with an independent Python BIP 32 reference
// (HMAC-SHA512 CKD, base58check); the master xprv
// (xprv9s21ZrQH143K3GJpoapnV8SFfukcVBSfeCficPSGfubmSFDxo1ku...) and the
// m/44'/0'/0'/0/0 address 1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA are the
// values published with the BIP 44 example material, and the
// m/84'/0'/0'/0/0 address bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu is
// the address published in the BIP 173 reference.
const V12: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

fn derive_view(
    phrase: &str,
    passphrase: Option<&str>,
    paths: &[&str],
    profile: ChainProfile,
) -> Result<SeedView, SeedRefusal> {
    let words: Vec<String> = phrase.split(' ').map(str::to_owned).collect();
    derive_from_mnemonic_typed(
        words,
        passphrase.map(str::to_owned),
        paths.iter().map(|p| (*p).to_string()).collect(),
        profile,
    )
}

// The success-path wrapper: official vectors must always derive.
fn derive_view_ok(
    phrase: &str,
    passphrase: Option<&str>,
    paths: &[&str],
    profile: ChainProfile,
) -> SeedView {
    derive_view(phrase, passphrase, paths, profile).expect("official-vector derivation")
}

#[rstest]
#[trace]
fn derive_official_vectors_12_words(
    #[values(
        ("m/44'/0'/0'/0",
        "xprvA1Lvv1qpvx3f8iuRHfaEG45fyvDc3h7Ur5afz5SyRfkAsZ2765KfFfmg6Q9oEJDgf4UdYHphzzJybLykZfznUMKL2KNUU8pLRQgstN5kmFe",
        "xpub6ELHKXNimKbxMCytPh7EdC2QXx46T9qLDJWGnTraz1H9kMMFdcduoU69wh9cxP12wDxqAAfbaESWGYt5rREsX1J8iR2TEunvzvddduAPYcY",
        "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA"),
        ("m/84'/0'/0'/0",
        "xprvA2QSadFjJwjeeNWJ9NBKVWwir4xdPeanNWpJhJMXdePLDMP1L8FcusxxzpeaNvaK9upaxnZzye9y6qz1oQTK5kUjxnqFhCLEcLQmQ2dgadt",
        "xpub6FPnz8nd9KHwrramFPiKretTQ6o7o7JdjjjuVgm9ByvK69i9sfZsTgHSr59PqHcg5E4CmCDbpZ1azNws6XaVNs4Tc9cUwgKQqZmUBoK3xUt",
        "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"),
        ("m/49'/0'/0'/0",
        "xprv9zyKEwDXPVajvTzmCCKqUpf1ejUkmpMvaXTzXegQ6SQh5dysi86VPfjrzFqok9nVNay4qRVe5eiFjs4RGNdkWt2JdicTB4Xry3fJmZ97UhF",
        "xpub6DxfeSkRDs938x5EJDrqqxbkCmKFBH5mwkPbL361emwfxSK2FfQjwU4LqYLrnT7M5j4zjoQeuZXr9kGrLqqCdD8qcC3KLxtsWUs9zk51VcK",
        "37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf"),
        ("m/86'/0'/0'/0",
        "xprvA1n4fAv8WWZbfAECqqZsPxRCCaBUqLXF9VdqK1RMAhcyyAoM3fGx6ytPfVrTHMhqLqGLJP4pgLBsQKYb53tnM3vSDPS6U756uWfrF2TpcXS",
        "xpub6EmR4gT2Lt7tseJfws6sm6Mvkc1yEoF6WiZS7Ppxj39xqy8VbCbCenCsWmFnwupZoq1Mq1EnAQtq38bb8RnwAE5epc965k8cjqKpi8NNGZY",
        "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr")
    )]
    vector: (&str, &str, &str, &str),
) {
    let (path, expected_xprv, expected_xpub, expected_address) = vector;
    let view = derive_view_ok(V12, None, &[path], ChainProfile::Mainnet);
    assert_eq!(view.profile, "Mainnet");
    assert_eq!(view.chain_paths.len(), 1);
    let derivation = &view.chain_paths[0];
    assert_eq!(derivation.path, path);
    assert_eq!(derivation.xprv, expected_xprv, "xprv at {path}");
    assert_eq!(derivation.xpub, expected_xpub, "xpub at {path}");
    assert_eq!(derivation.fingerprint_hex.len(), 8);
    // The published first address comes from the address door along
    // the same path (the keys door renders no addresses itself).
    let page = derive_addresses_typed(words12(), None, path, ChainProfile::Mainnet, 0, 1)
        .expect("official-vector address page");
    assert_eq!(page[0].address, expected_address, "address at {path}");
}

// The all-kinds door: one page carries all four standard purposes at
// once, and each column matches the single-kind door's own output
// (the official BIP 84 vector pins the native-segwit column; the
// cross-computed reference pins the rest).
#[test]
fn address_kinds_table_matches_the_single_kind_door() {
    let table = derive_address_kinds_typed(words12(), None, 0, 0, 0, 2, ChainProfile::Mainnet)
        .expect("the all-kinds page");
    assert_eq!(table.len(), 2);
    for (offset, row) in table.iter().enumerate() {
        let index = offset as u32;
        for purpose in [44u32, 49, 84, 86] {
            let slot = match purpose {
                44 => 0,
                49 => 1,
                84 => 2,
                _ => 3,
            };
            let path = format!("m/{purpose}'/0'/0'/0/{index}");
            let page =
                derive_addresses_typed(words12(), None, &path, ChainProfile::Mainnet, index, 1)
                    .expect("the single-kind page");
            assert_eq!(row.addresses[slot], page[0].address, "address {path}");
            assert_eq!(row.pubkeys[slot], page[0].pubkey_hex, "pubkey {path}");
            assert!(!row.wifs[slot].is_empty());
        }
    }
    // The kinds differ per column (the paths differ, so the keys do).
    let distinct: std::collections::HashSet<&str> =
        table[0].addresses.iter().map(String::as_str).collect();
    assert_eq!(
        distinct.len(),
        4,
        "the four kinds name four distinct addresses"
    );
}

// The entropy-paste door: the BIP 84 vector's own entropy maps back
// to its words (the published "abandon...about" 128-bit vector), and
// a wrong length or non-hex reads the honest refusal.
#[test]
fn entropy_hex_maps_to_the_words_with_the_checksum() {
    let entropy = "00000000000000000000000000000000";
    let derived = mnemonic_from_entropy_hex_typed(entropy).expect("the 16-byte paste maps");
    assert_eq!(derived.entropy_bits, 128);
    assert_eq!(derived.words.len(), 12);
    assert_eq!(derived.words[0], "abandon");
    assert_eq!(derived.words[11], "about");
    // The words pass the gate the import field runs.
    assert!(mnemonic_check_typed(derived.words).valid);
    for bad in [
        "00",                                 // too short
        "00000000000000000000000000",         // 13 bytes, not a spec length
        "zz00000000000000000000000000000000", // not hex
    ] {
        assert!(mnemonic_from_entropy_hex_typed(bad).is_err(), "{bad}");
    }
}

// The passphrase path: the official TREZOR passphrase changes every key.
// PROVENANCE: same cross-computed reference as above (Python PBKDF2 +
// BIP 32); the BIP 39 seed itself (c55257c3...) is the official
// trezor-crypto vector.
#[rstest]
#[trace]
fn derive_official_vectors_trezor_passphrase(
    #[values(
        ("m/44'/0'/0'/0", "1PEha8dk5Me5J1rZWpgqSt5F4BroTBLS5y"),
        ("m/84'/0'/0'/0", "bc1qv5rmq0kt9yz3pm36wvzct7p3x6mtgehjul0feu"),
        ("m/49'/0'/0'/0", "3Aho3kS7vgVWKTpRHjcqBoPXiCujiSuTaZ"),
        ("m/86'/0'/0'/0", "bc1p3ryfth56dp058avv97ppn065ctsk263puvwp4rcka3wpg6cudp9qd3jsuu")
    )]
    vector: (&str, &str),
) {
    let (path, expected_address) = vector;
    let view = derive_view_ok(V12, Some("TREZOR"), &[path], ChainProfile::Mainnet);
    let page = derive_addresses_typed(
        words12(),
        Some("TREZOR".to_string()),
        path,
        ChainProfile::Mainnet,
        0,
        1,
    )
    .expect("official-vector address page");
    assert_eq!(page[0].address, expected_address, "address at {path}");
    // The passphrase must have changed the key material entirely.
    let no_passphrase = derive_view_ok(V12, None, &[path], ChainProfile::Mainnet);
    assert_ne!(view.chain_paths[0].xprv, no_passphrase.chain_paths[0].xprv);
}

// The 24-word official vector derives its own published chains.
// PROVENANCE: same cross-computed reference; the BIP 39 seed
// (3f0b3bd1...) is the published empty-passphrase value for this
// mnemonic.
#[rstest]
#[trace]
fn derive_official_vectors_24_words(
    #[values(
        ("m/44'/0'/0'/0", "1KBdbBJRVYffWHWWZ1moECfdVBSEnDpLHi"),
        ("m/84'/0'/0'/0", "bc1qzmtrqsfuaf6l6kkcsseumq26ukaphfj9skkug6"),
        ("m/49'/0'/0'/0", "3D9piUVfmbS7UzNsFYad9YRmGjuEshvrWH"),
        ("m/86'/0'/0'/0", "bc1p68a8a3vuv2cxzs7e2gjc5v3qy3zdnfaxwftyqe9k9nquvm6r4w2ssldtzp")
    )]
    vector: (&str, &str),
) {
    let (path, expected_address) = vector;
    let words: Vec<String> = OFFICIAL_VECTORS_24[0]
        .1
        .split(' ')
        .map(str::to_owned)
        .collect();
    let view = derive_view_ok(
        OFFICIAL_VECTORS_24[0].1,
        None,
        &[path],
        ChainProfile::Mainnet,
    );
    let page = derive_addresses_typed(words, None, path, ChainProfile::Mainnet, 0, 1)
        .expect("official-vector address page");
    assert_eq!(page[0].address, expected_address, "address at {path}");
    // The 24-word master differs from the 12-word one.
    assert_ne!(
        view.chain_paths[0].xprv,
        derive_view_ok(V12, None, &[path], ChainProfile::Mainnet).chain_paths[0].xprv
    );
}

// The same mnemonic on the XBT profile: byte-identical addresses by
// design (the profile shares mainnet's identity bytes).
#[test]
fn derive_xbt_profile_matches_mainnet_identity() {
    let mainnet = derive_addresses_typed(
        words12(),
        None,
        "m/84'/0'/0'/0",
        ChainProfile::Mainnet,
        0,
        1,
    )
    .expect("mainnet page");
    let xbt = derive_addresses_typed(words12(), None, "m/84'/0'/0'/0", ChainProfile::Xbt, 0, 1)
        .expect("XBT page");
    assert_eq!(mainnet[0].address, xbt[0].address);
    let mainnet_view = derive_view_ok(V12, None, &["m/84'/0'/0'/0"], ChainProfile::Mainnet);
    let xbt_view = derive_view_ok(V12, None, &["m/84'/0'/0'/0"], ChainProfile::Xbt);
    assert_eq!(
        xbt_view.chain_paths[0].xpub,
        mainnet_view.chain_paths[0].xpub
    );
}

// Multiple requested paths keep request order.
#[test]
fn derive_keeps_request_order() {
    let view = derive_view_ok(
        V12,
        None,
        &["m/84'/0'/0'/0", "m/44'/0'/0'/0", "m/86'/0'/0'/0"],
        ChainProfile::Mainnet,
    );
    let paths: Vec<&str> = view.chain_paths.iter().map(|d| d.path.as_str()).collect();
    assert_eq!(paths, ["m/84'/0'/0'/0", "m/44'/0'/0'/0", "m/86'/0'/0'/0"]);
}

// An unreadable mnemonic is refused by both derive doors (the valid
// 4-component chain path proves the refusal is the words', not the
// path's).
#[test]
fn derive_refuses_invalid_mnemonic() {
    let words: Vec<String> = "not a seed phrase".split(' ').map(str::to_owned).collect();
    let error = derive_from_mnemonic_typed(
        words.clone(),
        None,
        vec!["m/84'/0'/0'/0".to_string()],
        ChainProfile::Mainnet,
    )
    .expect_err("invalid words refused");
    assert_eq!(
        error.to_string(),
        SeedRefusal::MnemonicUnreadable {
            detail:
                "mnemonic has an invalid word count: 4. Word count must be 12, 15, 18, 21, or 24"
                    .to_string()
        }
        .to_string()
    );
    let error = derive_addresses_typed(words, None, "m/84'/0'/0'/0", ChainProfile::Mainnet, 0, 1)
        .expect_err("invalid words refused");
    assert!(matches!(error, SeedRefusal::MnemonicUnreadable { .. }));
}

// --- path validation (exhaustive refusals) ------------------------------

// The keys door accepts ANY valid BIP 32 path and refuses only
// MALFORMED ones, each named (D-2-6): bad charset, empty components,
// a component index outside BIP 32's 31-bit space (hardened or not).
#[rstest]
#[trace]
fn derive_refuses_malformed_paths(
    #[values(
        ("m/44'/0'/0'/x", "Mainnet"),
        ("garbage", "Mainnet"),
        ("", "Mainnet"),
        ("m/44'/0'/'", "Mainnet"),
        ("m//0", "Mainnet"),
        ("m/0/", "Mainnet"),
        ("m/2147483648", "Mainnet"),
        ("m/2147483648'", "Mainnet"),
        ("m/44'/0'/0'/0/x", "Mainnet")
    )]
    vector: (&str, &str),
) {
    let (path, profile_id) = vector;
    let profile: ChainProfile = profile_id.parse().expect("the test profile parses");
    let error = derive_view(V12, None, &[path], profile).expect_err("the path must be refused");
    assert!(
        matches!(error, SeedRefusal::PathShape { .. }),
        "{path:?} refuses as a shape"
    );
    // The refusal names the offending path (D-2-6).
    assert!(
        error.to_string().contains(path),
        "the sentence names the path: {}",
        error
    );
}

// PROVENANCE: the door sits on the engine's BIP 32 seam
// (anvil_sign::derive_xprv), whose chains are pinned against the
// official BIP 32 test vector 1's published xprvs
// (anvil-sign/src/derive/tests.rs: m/0', m/0'/1, m/0'/1/2'/2, ...).
// The door's contract on top of that seam is pass-through: for any
// valid path, the xprv it returns is exactly the seam's derivation
// there, and the shapes below are the vector-1 chain shapes plus a
// deeper mixed-hardening leaf, driven through the mnemonic door.
#[test]
fn door_passes_arbitrary_paths_to_the_bip32_seam_exactly() {
    use std::str::FromStr as _;
    let master = derive_view_ok(V12, None, &["m"], ChainProfile::Mainnet)
        .chain_paths
        .pop()
        .expect("one path was requested");
    for path in [
        "m/0'",
        "m/0'/1",
        "m/0'/1/2'/2",
        "m/0'/1/2'/2/1000000000",
        "m/44'/0'/0'/0/0/1/2'",
    ] {
        let view = derive_view_ok(V12, None, &[path], ChainProfile::Mainnet);
        let expected = derive_xprv(
            &master.xprv,
            &DerivationPath::from_str(path).expect("a published BIP 32 path"),
        )
        .expect("the seam derives every valid path");
        assert_eq!(view.chain_paths[0].xprv, expected.to_string(), "at {path}");
    }
}

// Any depth, mixed hardening, any coin type or account number: the
// keys door derives exactly the path asked. The old preset-only door
// refused these; iancoleman-style arbitrary derivation is the point.
#[rstest]
#[trace]
fn arbitrary_paths_derive_as_asked(
    #[values(
    ("m/44'/0", "Mainnet"),
    ("m/44'/1'/0'/0", "Mainnet"),
    ("m/44'/0'/0'/2", "Mainnet"),
    ("m/84'/1'/0'", "Mainnet"),
    ("m/84'/0'/0'/0/5", "Mainnet"),
    ("m/84'/0'/0'/0'", "Mainnet"),
    ("m/0/0", "Testnet3")
)]
    vector: (&str, &str),
) {
    let (path, profile_id) = vector;
    let profile: ChainProfile = profile_id.parse().expect("the test profile parses");
    let view = derive_view(V12, None, &[path], profile).expect(path);
    assert_eq!(view.chain_paths[0].path, path);
    assert_eq!(view.chain_paths[0].xprv.len(), 111, "an xprv at {path}");
    assert_eq!(view.chain_paths[0].xpub.len(), 111, "an xpub at {path}");
}

// What a path ENDS at decides what the UI renders: a non-hardened
// last component is an address chain (its children are addresses); a
// hardened one (or the bare master) is an account node (keys only).
#[rstest]
#[trace]
fn path_class_follows_the_last_component(
    #[values(
        ("m", PathClass::AccountLevel),
        ("m/84'/0'/0'", PathClass::AccountLevel),
        ("m/0'", PathClass::AccountLevel),
        ("m/84'/0'/0'/0", PathClass::AddressChain),
        ("m/0/0", PathClass::AddressChain),
        ("m/84'/0'/0'/0/5", PathClass::AddressChain)
    )]
    vector: (&str, PathClass),
) {
    let (path, expected) = vector;
    assert_eq!(
        path_class_typed(path).expect("the path is valid"),
        expected,
        "{path}"
    );
}

#[rstest]
#[case("")]
#[case("garbage")]
#[case("m/2147483648")]
fn path_class_refuses_malformed_paths(#[case] path: &str) {
    assert!(path_class_typed(path).is_err(), "{path:?} must be refused");
}

// The master fingerprint is the wallet's root id: identical across
// every derivation, distinct from the derived node's own fingerprint
// (they agree only at the master itself).
#[test]
fn master_fingerprint_is_the_root_id() {
    let at_84 = derive_view_ok(V12, None, &["m/84'/0'/0'/0"], ChainProfile::Mainnet);
    let at_44 = derive_view_ok(V12, None, &["m/44'/0'/0'/0"], ChainProfile::Mainnet);
    let master = derive_view_ok(V12, None, &["m"], ChainProfile::Mainnet);
    assert_eq!(at_84.master_fingerprint_hex, at_44.master_fingerprint_hex);
    assert_eq!(
        master.master_fingerprint_hex, master.chain_paths[0].fingerprint_hex,
        "at the master the node's fingerprint IS the root id"
    );
    assert_ne!(
        at_84.master_fingerprint_hex, at_84.chain_paths[0].fingerprint_hex,
        "a derived node's fingerprint is not the root id"
    );
    assert_eq!(at_84.master_fingerprint_hex.len(), 8);
}

// The word-list door: exact, lowercase membership (the phrase parser
// folds no case, and neither does this).
#[rstest]
#[case("abandon", true)]
#[case("about", true)]
#[case("aband0n", false)]
#[case("aboutt", false)]
#[case("About", false)]
#[case("", false)]
fn word_known_follows_the_bip39_english_list(#[case] word: &str, #[case] expected: bool) {
    assert_eq!(word_known_typed(word), expected, "{word:?}");
}

// The ADDRESS door renders in the profile's encoding whatever the
// path: the same path lists tb1 addresses on a test profile and bc1
// addresses on mainnet. Keeping the coin type consistent with the
// profile is the presets' business (the UI builds them), not the
// door's: an arbitrary path derives exactly as asked.
#[test]
fn address_encoding_follows_the_profile() {
    let mainnet = derive_addresses_typed(
        words12(),
        None,
        "m/84'/0'/0'/0",
        ChainProfile::Mainnet,
        0,
        1,
    )
    .expect("mainnet page");
    let testnet = derive_addresses_typed(
        words12(),
        None,
        "m/84'/0'/0'/0",
        ChainProfile::Testnet3,
        0,
        1,
    )
    .expect("testnet page");
    assert!(mainnet[0].address.starts_with("bc1q"), "p2wpkh mainnet");
    assert!(testnet[0].address.starts_with("tb1q"), "p2wpkh testnet");
}

// --- pagination bounds ---------------------------------------------------

#[rstest]
#[case(0)]
#[case(21)]
#[case(100)]
#[case(u32::MAX)]
fn pagination_refuses_out_of_bound_counts(#[case] count: u32) {
    let error = derive_addresses_typed(
        words12(),
        None,
        "m/84'/0'/0'/0",
        ChainProfile::Mainnet,
        0,
        count,
    )
    .expect_err("count must be 1..=20");
    assert!(matches!(error, SeedRefusal::PaginationCount { count: c } if c == count));
}

#[test]
fn pagination_window_must_stay_in_non_hardened_space() {
    // The last index may touch 2^31 - 1 exactly.
    derive_addresses_typed(
        words12(),
        None,
        "m/84'/0'/0'/0",
        ChainProfile::Mainnet,
        (1 << 31) - 20,
        20,
    )
    .expect("the page ends exactly at the last non-hardened index");
    // One index further is refused, whatever the count.
    for (start, count) in [((1 << 31) - 19, 20u32), (1 << 31, 1), (u32::MAX, 1)] {
        let error = derive_addresses_typed(
            words12(),
            None,
            "m/84'/0'/0'/0",
            ChainProfile::Mainnet,
            start,
            count,
        )
        .expect_err("the page crosses into hardened space");
        assert!(matches!(error, SeedRefusal::PageIndexRange { .. }));
    }
}

// PROVENANCE: page contents at indexes 0..3 of the official vector's
// m/84' chain, cross-computed with the independent Python reference
// (index 0's address is the published BIP 173 example).
#[rstest]
#[trace]
fn pagination_page_contents(
    #[values(
        (0u32, "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu", "0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c"),
        (1u32, "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g", "03e775fd51f0dfb8cd865d9ff1cca2a158cf651fe997fdc9fee9c1d3b5e995ea77"),
        (2u32, "bc1qp59yckz4ae5c4efgw2s5wfyvrz0ala7rgvuz8z", "038ffea936b2df76bf31220ebd56a34b30c6b86f40d3bd92664e2f5f98488dddfa")
    )]
    vector: (u32, &str, &str),
) {
    let (index, expected_address, expected_pubkey) = vector;
    let page = derive_addresses_typed(
        words12(),
        None,
        "m/84'/0'/0'/0",
        ChainProfile::Mainnet,
        index,
        1,
    )
    .expect("single-address page");
    assert_eq!(page.len(), 1);
    assert_eq!(page[0].index, index);
    assert_eq!(page[0].address, expected_address);
    assert_eq!(page[0].pubkey_hex, expected_pubkey);
}

// A page carries sequential indexes in order and public material only.
#[test]
fn passphrase_change_restarts_pagination_with_disjoint_addresses() -> Result<(), SeedRefusal> {
    let addresses = |passphrase: Option<String>| {
        let page = |start, count| {
            derive_addresses_typed(
                words12(),
                passphrase.clone(),
                "m/84'/0'/0'/0",
                ChainProfile::Mainnet,
                start,
                count,
            )
        };
        let mut rows = page(0, 1)?;
        rows.extend(page(1, 20)?);
        Ok::<_, SeedRefusal>(rows)
    };
    let old = addresses(None)?;
    let new = addresses(Some("TREZOR".to_string()))?;
    assert_eq!(old.len(), 21);
    assert_eq!(new.len(), 21);
    assert!(
        new.iter()
            .all(|row| old.iter().all(|prior| prior.address != row.address))
    );
    Ok(())
}

#[test]
fn pagination_page_is_sequential_public_only() {
    let page = derive_addresses_typed(
        words12(),
        None,
        "m/84'/0'/0'/0",
        ChainProfile::Mainnet,
        0,
        3,
    )
    .expect("three-address page");
    assert_eq!(page.len(), 3);
    for (position, entry) in page.iter().enumerate() {
        assert_eq!(entry.index, u32::try_from(position).unwrap());
        assert!(
            entry.address.starts_with("bc1q"),
            "a mainnet p2wpkh address"
        );
        assert_eq!(entry.pubkey_hex.len(), 66, "a compressed pubkey, hex");
    }
    // The page must not carry any secret material (it is a plain struct
    // with exactly these three fields, so this pins the shape).
    let DerivedAddress {
        index: _,
        address: _,
        pubkey_hex: _,
    } = &page[0];
}

// The pagination path is validated like the derive paths, plus its
// own two: the path must END non-hardened (an account node's children
// are not addresses) and a standard purpose must name the address
// kind.
#[rstest]
#[case("m/0'/0'/0'/0")] // a valid BIP 32 path, but no standard purpose: no address kind
#[case("m/84'/0'/0'")] // an account node: its children are not addresses
#[case("m")] // the master itself
#[case("garbage")]
#[case("")]
fn pagination_refuses_invalid_paths(#[case] path: &str) {
    assert!(
        derive_addresses_typed(words12(), None, path, ChainProfile::Mainnet, 0, 1).is_err(),
        "{path:?} must be refused"
    );
}

// --- generation through the OS-CSPRNG door ------------------------------

#[test]
fn generate_without_observations_produces_the_requested_strength() {
    let generated = generate_mnemonic_typed(128, "[]").expect("the OS entropy source is available");
    assert_eq!(generated.mnemonic_words.len(), 12);
    assert_eq!(generated.entropy_bits, 128);
    assert!(
        generated
            .supplemental_note
            .contains("No supplemental observations")
    );

    let generated = generate_mnemonic_typed(256, "[]").expect("the OS entropy source is available");
    assert_eq!(generated.mnemonic_words.len(), 24);
    assert_eq!(generated.entropy_bits, 256);

    // Every generation parses and re-checks clean.
    let check = mnemonic_check_typed(generated.mnemonic_words.clone());
    assert!(check.valid && check.checksum_ok);

    // Two generations differ (fresh OS draws, no reuse).
    let again = generate_mnemonic_typed(256, "[]").expect("the OS entropy source is available");
    assert_ne!(generated.mnemonic_words, again.mnemonic_words);
}

#[test]
fn generate_with_observations_names_them_in_the_note() {
    let json = r#"[{"source":"coin","outcome":"heads"},{"source":"dice","outcome":3}]"#;
    let generated = generate_mnemonic_typed(128, json).expect("the OS entropy source is available");
    assert_eq!(generated.mnemonic_words.len(), 12);
    assert!(generated.supplemental_note.contains("1 coin toss(es)"));
    assert!(generated.supplemental_note.contains("1 dice roll(s)"));
    assert!(generated.supplemental_note.contains("358 centipoints")); // 100 + 258
    assert!(
        generated
            .supplemental_note
            .contains("never a quality measure")
    );

    // The same transcript's progress door reports the same figures.
    let progress = entropy_progress_typed(json).unwrap();
    assert_eq!(progress.theoretical_bits, 358);
}

#[test]
fn generate_refuses_bad_strength_and_bad_transcripts() {
    assert!(matches!(
        generate_mnemonic_typed(129, "[]"),
        Err(SeedRefusal::Strength { provided: 129 })
    ));
    assert!(matches!(
        generate_mnemonic_typed(128, r#"[{"source":"dice","outcome":9}]"#),
        Err(SeedRefusal::ObservationOutcome { position: 0, .. })
    ));
    assert!(matches!(
        generate_mnemonic_typed(128, "}{"),
        Err(SeedRefusal::ObservationsUnreadable { .. })
    ));
}

// Round-18 finding: the no-observation transcript must generate, not
// error. The UI sends `[]`; the door ALSO accepts the bare empty (or
// whitespace) string as the empty list at the trust boundary, so no
// caller can turn "no observations" into a randomness-source blame.
// Both doors (progress and generation) read the same parse.
#[rstest]
#[case("")]
#[case("   ")]
#[case("\n\t ")]
fn empty_and_whitespace_transcripts_mean_no_observations(#[case] transcript: &str) {
    let progress =
        entropy_progress_typed(transcript).expect("an empty transcript is the empty list");
    assert_eq!(progress.observations_count, 0);
    assert_eq!(progress.theoretical_bits, 0);
    assert_eq!(progress.reference_bits, REFERENCE_CENTIPOINTS);

    let generated =
        generate_mnemonic_typed(128, transcript).expect("the OS entropy source is available");
    assert_eq!(generated.mnemonic_words.len(), 12);
    assert_eq!(generated.entropy_bits, 128);
    assert!(
        generated
            .supplemental_note
            .contains("No supplemental observations")
    );

    let generated =
        generate_mnemonic_typed(256, transcript).expect("the OS entropy source is available");
    assert_eq!(generated.mnemonic_words.len(), 24);
    assert_eq!(generated.entropy_bits, 256);
    let check = mnemonic_check_typed(generated.mnemonic_words.clone());
    assert!(check.valid && check.checksum_ok);
}

// A nonzero transcript must change the words the same OS draw produces
// (the mask is actually applied, not ignored).
#[test]
fn observations_change_the_words_for_a_fixed_draw() {
    let spec = entropy_spec_typed(128).unwrap();
    let plain = generate_mnemonic_from_parts(&[7u8; 16], &[], &spec);
    let mixed =
        generate_mnemonic_from_parts(&[7u8; 16], &observations_from_tail(&[0x00, 0x00]), &spec);
    assert_ne!(plain.mnemonic_words, mixed.mnemonic_words);
    assert_eq!(plain.entropy_bits, mixed.entropy_bits);
}

// --- the hex supplemental source (never a standalone seed) --------------

// PROVENANCE: the canonical encoding gains the hex source (module doc):
// source byte 0x02, the byte length as two big-endian bytes, then the
// paste's bytes. The masks below are cross-computed with an
// independent Python reference (hashlib.sha256) over exactly that
// stream.
#[rstest]
#[trace]
fn hex_paste_mask_known_answers(
    #[values(
        ("ab", "2886711640ed4fad0583eb3e617d1ec518b7c9e05416d597277bfeb0ddfb7052"),
        ("deadbeef", "ab98af721c425168ed3666ba75a85aa89e629fa50109fc1194184445cd41aa2e"),
        ("", "e199240e61c8a868d6693f595e527dea3c3abdfb1dc1c7104cbd480489b4ab36")
    )]
    vector: (&str, &str),
) {
    let (paste, expected_mask) = vector;
    let json = format!(r#"[{{"source":"hex","hex":"{paste}"}}]"#);
    let observations = parse_observations(&json).expect("the paste parses");
    assert_eq!(
        supplemental_mask(&observations).to_lower_hex_string(),
        expected_mask
    );
}

// The canonical form is the BYTES: an uppercase paste hashes exactly
// like its lowercase twin (the case cannot survive the parse).
#[test]
fn hex_paste_case_cannot_change_the_mask() {
    let lower = parse_observations(r#"[{"source":"hex","hex":"deadbeef"}]"#).unwrap();
    let upper = parse_observations(r#"[{"source":"hex","hex":"DEADBEEF"}]"#).unwrap();
    assert_eq!(supplemental_mask(&lower), supplemental_mask(&upper));
}

// Mixed contributions: a coin toss then a hex paste hash in list
// order (cross-computed with the Python reference).
#[test]
fn mixed_coin_and_hex_mask_known_answer() {
    let json = r#"[{"source":"coin","outcome":"heads"},{"source":"hex","hex":"ab"}]"#;
    let observations = parse_observations(json).expect("the transcript parses");
    assert_eq!(
        supplemental_mask(&observations).to_lower_hex_string(),
        "d929bfc30a9c7fb20b756d6d4d8789793926590a388910e8039cd8bb87823458"
    );
}

// The end-to-end KAT with a FIXED OS draw: R = 00*16, U = one hex
// paste "ab": the entropy is the mask's first 16 bytes (the XOR of
// equal bytes), whose 12 words the official word list derives.
#[test]
fn hex_paste_entropy_xor_known_answer() {
    let json = r#"[{"source":"hex","hex":"ab"}]"#;
    let observations = parse_observations(json).expect("the paste parses");
    let spec = entropy_spec_typed(128).expect("128 is a strength");
    let generated = generate_mnemonic_from_parts(&[0u8; 16], &observations, &spec);
    // The mask's first 16 bytes: 2886711640ed4fad0583eb3e617d1ec5.
    let expected_entropy = "2886711640ed4fad0583eb3e617d1ec5";
    let entropy: Vec<u8> =
        bitcoin::hex::FromHex::from_hex(expected_entropy).expect("the pin is hex");
    // The words of that entropy (the official mapping).
    let expected = generate_mnemonic_from_parts(&entropy, &[], &spec)
        .mnemonic_words
        .join(" ");
    assert_eq!(generated.mnemonic_words.join(" "), expected);
}

// Hex bytes account at their nominal ceiling (800 centipoints per
// byte) and count as one observation per paste entry.
#[rstest]
#[case(r#"[{"source":"hex","hex":"ab"}]"#, 1, 800)]
#[case(r#"[{"source":"hex","hex":"deadbeef"}]"#, 1, 3200)]
#[case(r#"[{"source":"hex","hex":""}]"#, 1, 0)]
#[case(
    r#"[{"source":"hex","hex":"ab"},{"source":"hex","hex":"cd"}]"#,
    2,
    1600
)]
fn hex_pastes_account_at_the_nominal_ceiling(
    #[case] json: &str,
    #[case] count: u64,
    #[case] centipoints: u64,
) {
    let progress = entropy_progress_typed(json).expect("the transcript parses");
    assert_eq!(progress.observations_count, count);
    assert_eq!(progress.theoretical_bits, centipoints);
}

// Mixed contributions in the progress door: 100 cp per toss, 258 per
// roll, 800 per hex byte (100 + 258 + 2 x 800 = 1958).
#[test]
fn progress_sums_all_three_sources() {
    let json = r#"[
        {"source":"coin","outcome":"heads"},
        {"source":"dice","outcome":3},
        {"source":"hex","hex":"ab"},
        {"source":"hex","hex":"cd"}
    ]"#;
    let progress = entropy_progress_typed(json).unwrap();
    assert_eq!(progress.theoretical_bits, 100 + 258 + 2 * 800);
    assert_eq!(progress.observations_count, 4);
}

// The supplemental note names the hex bytes and carries the
// insufficiency sentence: the paste never replaces the OS draw.
#[test]
fn note_names_the_hex_bytes_and_their_insufficiency() {
    let json = r#"[{"source":"hex","hex":"ab"}]"#;
    let generated = generate_mnemonic_typed(128, json).expect("the OS entropy source is available");
    assert!(generated.supplemental_note.contains("0 coin toss(es)"));
    assert!(generated.supplemental_note.contains("0 dice roll(s)"));
    assert!(generated.supplemental_note.contains("1 hex byte(s)"));
    assert!(
        generated
            .supplemental_note
            .contains("a hex paste alone never generates a mnemonic")
    );
    assert!(
        generated
            .supplemental_note
            .contains("never a quality measure")
    );
    // The generation still succeeded (the paste is a legal
    // SUPPLEMENT): its words parse and checksum clean.
    let check = mnemonic_check_typed(generated.mnemonic_words);
    assert!(check.valid && check.checksum_ok);
}

// The pure-deterministic generation is refused BY CONSTRUCTION (the
// documented iancoleman-parity exception): there is no door that
// turns a hex paste into a mnemonic without the OS draw, and the
// generation door's note says so. The refusal copy below pins the
// sentence the UI renders beside the hex field.
#[test]
fn hex_paste_alone_is_never_sufficient_by_copy() {
    let generated = generate_mnemonic_typed(128, r#"[{"source":"hex","hex":"ab"}]"#)
        .expect("the OS entropy source is available");
    assert!(
        generated
            .supplemental_note
            .contains("never replaces the OS CSPRNG"),
        "the copy never claims the hex is sufficient"
    );
}

#[rstest]
#[case(r#"[{"source":"hex","hex":"abc"}]"#)] // odd length
#[case(r#"[{"source":"hex","hex":"zz"}]"#)] // not hex characters
#[case(r#"[{"source":"hex","hex":"ab cd"}]"#)] // whitespace is not hex
fn hex_paste_shape_refusals(#[case] json: &str) {
    let error = entropy_progress_typed(json).expect_err("{json:?} must be refused");
    assert!(
        matches!(error, SeedRefusal::HexPasteUnreadable { .. }),
        "{error}"
    );
    // The refusal copy says what a paste must be.
    assert!(
        error
            .to_string()
            .contains("even-length string of hex characters")
    );
}

// The wire-shape defects (a missing or unknown FIELD) refuse at the
// serde layer, the same class as any other unreadable transcript.
#[rstest]
#[case(r#"[{"source":"hex"}]"#)] // the paste field missing
#[case(r#"[{"source":"hex","hex":"ab","extra":1}]"#)] // unknown field
fn hex_wire_shape_refusals(#[case] json: &str) {
    let error = entropy_progress_typed(json).expect_err("{json:?} must be refused");
    assert!(
        matches!(error, SeedRefusal::ObservationsUnreadable { .. }),
        "{error}"
    );
}

// At the cap exactly, the paste is legal; one byte more refuses.
#[test]
fn hex_paste_over_the_cap_refuses() {
    let json = |bytes: usize| format!(r#"[{{"source":"hex","hex":"{}"}}]"#, "ab".repeat(bytes));
    let error = entropy_progress_typed(&json(1025)).expect_err("the paste is over the cap");
    assert!(
        matches!(error, SeedRefusal::HexPasteTooLong { provided } if provided == 1025),
        "{error}"
    );
    let progress = entropy_progress_typed(&json(1024)).expect("the cap is inclusive");
    assert_eq!(progress.theoretical_bits, 1024 * 800);
}

// The generation door reads the same parse: a malformed paste refuses
// there too, before the OS draw is consumed.
#[test]
fn generation_refuses_malformed_hex_paste() {
    assert!(matches!(
        generate_mnemonic_typed(128, r#"[{"source":"hex","hex":"abc"}]"#),
        Err(SeedRefusal::HexPasteUnreadable { .. })
    ));
}

// --- the BIP 48 preset doors (paths only) --------------------------------

#[rstest]
#[trace]
fn bip48_doors_resolve_sparrow_conventions(
    #[values(
        (0u32, 0u32, 0u32, "m/48'/0'/0'/0'", "P2SH-P2WSH"),
        (0, 0, 1, "m/48'/0'/0'/1'", "P2WSH"),
        (0, 0, 2, "m/48'/0'/0'/2'", "P2WSH"),
        (1, 3, 2, "m/48'/1'/3'/2'", "P2WSH")
    )]
    vector: (u32, u32, u32, &str, &str),
) {
    let (coin, account, script_version, expected_path, expected_script) = vector;
    let view = bip48_path_typed(coin, account, script_version).expect("the preset resolves");
    assert_eq!(view.path, expected_path);
    assert_eq!(view.script, expected_script);
    // The level's registered account versions (SLIP-0132's multisig
    // registry): script 0' the capital Y family, 1'/2' the capital Z.
    let expected_versions: &[&str] = match script_version {
        0 => &["Yprv", "Ypub", "Uprv", "Upub"],
        _ => &["Zprv", "Zpub", "Vprv", "Vpub"],
    };
    let expected: Vec<String> = expected_versions
        .iter()
        .map(|name| name.to_string())
        .collect();
    assert_eq!(view.account_versions, expected);
    // The parse door resolves the same string to the same view.
    let parsed = bip48_path_parse_typed(expected_path).expect("the rendered path parses");
    assert_eq!(parsed, view);
}

#[rstest]
#[case("m/48'/0'/0'")] // the script level missing
#[case("m/48'/0'/0'/3'")] // the level outside 0'..=2'
#[case("m/44'/0'/0'/0'")] // the wrong purpose
#[case("m/48/0/0/0")] // unhardened
#[case("48'/0'/0'/0'")] // no root
fn bip48_doors_refuse_malformed_paths(#[case] path: &str) {
    let error = bip48_path_parse_typed(path).expect_err("{path:?} must be refused");
    assert!(matches!(error, SeedRefusal::Bip48Path { .. }), "{error}");
}

// The component door refuses script versions outside 0..=2 by name.
#[rstest]
#[case(3)]
#[case(9)]
#[case(u32::MAX)]
fn bip48_component_door_refuses_outside_0_to_2(#[case] script_version: u32) {
    let error = bip48_path_typed(0, 0, script_version).expect_err("the level is outside 0'..=2'");
    assert!(matches!(error, SeedRefusal::Bip48Path { .. }), "{error}");
}

// --- the preset home: composed paths and version names -----------------

// The UI's old composed preview EQUALS the engine's derive (the
// audit's untested claim, pinned): the standard preset paths the
// preset home composes derive through the derive door, and the door
// returns the path spelling unchanged; the chain path classifies as
// an address chain, the account node as account level.
#[rstest]
#[trace]
fn composed_standard_presets_derive_as_displayed(
    #[values(44u32, 49, 84, 86)] purpose: u32,
    #[values(ChainProfile::Mainnet, ChainProfile::Testnet3)] profile: ChainProfile,
    #[values(0u32, 3)] account: u32,
) {
    let paths = preset::standard_preset_paths(purpose, profile, account, 0);
    let view = derive_from_mnemonic_typed(
        words12(),
        None,
        vec![paths.chain.clone(), paths.account_node.clone()],
        profile,
    )
    .expect("the composed preset paths derive");
    assert_eq!(view.chain_paths[0].path, paths.chain);
    assert_eq!(view.chain_paths[1].path, paths.account_node);
    assert_eq!(
        path_class_typed(&paths.chain).expect("the composed chain path classifies"),
        PathClass::AddressChain
    );
    assert_eq!(
        path_class_typed(&paths.account_node).expect("the composed node path classifies"),
        PathClass::AccountLevel
    );
}

// The composed m/84'/0'/0'/0 chain at the official 12-word vector
// lists the published BIP 173 first address: the composition the UI
// previews derives to the published vector.
#[test]
fn composed_84_preset_reaches_the_published_address() {
    let paths = preset::standard_preset_paths(84, ChainProfile::Mainnet, 0, 0);
    let page = derive_addresses_typed(words12(), None, &paths.chain, ChainProfile::Mainnet, 0, 1)
        .expect("the composed chain lists addresses");
    assert_eq!(
        page[0].address,
        "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
    );
}

// The preset home's account version names serialize through the
// account-versions door, and the door echoes the name it accepted.
#[rstest]
#[trace]
fn account_version_names_serialize_through_the_door(
    #[values(49u32, 84)] purpose: u32,
    #[values(ChainProfile::Mainnet, ChainProfile::Testnet3)] profile: ChainProfile,
) {
    let (priv_name, pub_name) =
        preset::standard_account_versions(purpose, profile).expect("the purpose registers");
    let view = derive_from_mnemonic_typed(
        words12(),
        None,
        vec![format!("m/{purpose}'/0'/0'")],
        profile,
    )
    .expect("the account node derives");
    let derivation = &view.chain_paths[0];
    let node_path = &derivation.path;
    let private = crate::key::account_key_serialize_typed(&derivation.xprv, priv_name, node_path)
        .expect("the registered private name serializes");
    let public = crate::key::account_key_serialize_typed(&derivation.xpub, pub_name, node_path)
        .expect("the registered public name serializes");
    assert_eq!(private.version, priv_name);
    assert_eq!(public.version, pub_name);
    // The re-encodings really changed the version bytes (a different
    // serialization, not a copy).
    assert_ne!(private.key, derivation.xprv);
    assert_ne!(public.key, derivation.xpub);
}

// The BIP 48 line rides the engine's own door: the coin type the
// preset home names feeds the door, and the door's path IS the
// template the UI used to hand-format.
#[test]
fn bip48_line_rides_the_engine_door() {
    for (profile, coin) in [
        (ChainProfile::Mainnet, 0u32),
        (ChainProfile::Xbt, 0),
        (ChainProfile::Testnet3, 1),
        (ChainProfile::Regtest, 1),
    ] {
        assert_eq!(preset::coin_type_component(profile), coin);
        let view = bip48_path_typed(coin, 0, 1).expect("the level resolves");
        assert_eq!(view.path, format!("m/48'/{coin}'/0'/1'"));
    }
}

// The handoff path: the leaf key's full path is the chain path plus
// the protocol index (the derivation page's Sign handoff).
#[test]
fn leaf_handoff_path_appends_the_protocol_index() {
    assert_eq!(
        preset::leaf_handoff_path("m/84'/0'/0'/0", 0),
        "m/84'/0'/0'/0/0"
    );
    assert_eq!(
        preset::leaf_handoff_path("m/84'/0'/0'/0", 2147483647),
        "m/84'/0'/0'/0/2147483647"
    );
}

// --- the progress line (the exact display copy, engine-rendered) ------

// The line's exact copy: the counts (tosses, rolls, bytes pasted,
// zero counts dropped), then the centipoints against the reference
// at one decimal.
#[rstest]
#[trace]
fn progress_line_pins(
    #[values(
        (100u64, 128u64, 1u64, 0, 0, "1 toss \u{b7} ~1.0 theoretical bits of a 128-bit reference"),
        (200, 128, 2, 0, 0, "2 tosses \u{b7} ~2.0 theoretical bits of a 128-bit reference"),
        (258, 128, 0, 1, 0, "1 roll \u{b7} ~2.6 theoretical bits of a 128-bit reference"),
        (516, 128, 0, 2, 0, "2 rolls \u{b7} ~5.2 theoretical bits of a 128-bit reference"),
        (800, 128, 0, 0, 1, "1 bytes pasted \u{b7} ~8.0 theoretical bits of a 128-bit reference"),
        (1600, 128, 0, 0, 2, "2 bytes pasted \u{b7} ~16.0 theoretical bits of a 128-bit reference"),
        (1158, 128, 1, 1, 1, "1 toss \u{b7} 1 roll \u{b7} 1 bytes pasted \u{b7} ~11.6 theoretical bits of a 128-bit reference"),
        (0, 128, 1, 0, 0, "1 toss \u{b7} ~0.0 theoretical bits of a 128-bit reference")
    )]
    vector: (u64, u64, u64, u64, u64, &str),
) {
    let (centipoints, reference, coins, dice, hex_bytes, expected) = vector;
    assert_eq!(
        progress_line_text(
            centipoints,
            reference,
            ObservationCounts {
                coins,
                dice,
                hex_bytes
            }
        ),
        expected
    );
}

// The centipoints round HALF UP to the line's one decimal: the
// remainder's place decides the digit.
#[rstest]
#[trace]
fn progress_line_rounds_half_up(
    #[values(
        (995u64, "10.0"),
        (994, "9.9"),
        (5, "0.1"),
        (4, "0.0"),
        (12924, "129.2")
    )]
    vector: (u64, &str),
) {
    let (centipoints, expected) = vector;
    let line = progress_line_text(
        centipoints,
        128,
        ObservationCounts {
            coins: 0,
            dice: 0,
            hex_bytes: 0,
        },
    );
    assert!(
        line.ends_with(&format!(
            "~{expected} theoretical bits of a 128-bit reference"
        )),
        "{line}"
    );
}

// The line's figures track a random transcript's counts and
// centipoints: each nonzero count named in order, the half-up
// decibits.
#[rstest]
#[trace]
fn progress_line_tracks_a_random_transcript(#[from(random_seed)] seed: u64) {
    let mut rng = randomness::test_rng(seed);
    let coins = random_range(&mut rng, 0..=40u64);
    let dice = random_range(&mut rng, 0..=40u64);
    let hex_bytes = random_range(&mut rng, 0..=200u64);
    let centipoints = coins * 100 + dice * 258 + hex_bytes * 800;
    let line = progress_line_text(
        centipoints,
        128,
        ObservationCounts {
            coins,
            dice,
            hex_bytes,
        },
    );
    let decibits = (centipoints + 5) / 10;
    let expected_tail = format!(
        "~{}.{} theoretical bits of a 128-bit reference",
        decibits / 10,
        decibits % 10
    );
    assert!(line.ends_with(&expected_tail), "{line}");
    // Each nonzero count is named, in order, with the copy's nouns.
    let tosses = (coins > 0).then(|| format!("{coins} toss{}", if coins == 1 { "" } else { "es" }));
    let rolls = (dice > 0).then(|| format!("{dice} roll{}", if dice == 1 { "" } else { "s" }));
    let pasted = (hex_bytes > 0).then(|| format!("{hex_bytes} bytes pasted"));
    let expected_named = usize::try_from(
        u64::from(tosses.is_some()) + u64::from(rolls.is_some()) + u64::from(pasted.is_some()),
    )
    .expect("three counts fit usize");
    let segments: Vec<&str> = line.split(" \u{b7} ").collect();
    assert_eq!(segments.len(), expected_named + 1, "{line}");
    for expected in [tosses, rolls, pasted].into_iter().flatten() {
        assert!(
            segments[..expected_named].contains(&expected.as_str()),
            "{line}"
        );
    }
}

// --- the shared validation laws (the UI's live predicates) -------------

// The hex paste's shape law, exactly the door's: an even number of
// hex characters within the byte cap.
#[rstest]
#[case("ab", true)]
#[case("DEADBEEF", true)]
#[case("abab", true)]
#[case("abc", false)]
#[case("zz", false)]
#[case("ab cd", false)]
#[case("a b", false)]
#[case("ab;", false)]
fn hex_paste_shape_law(#[case] paste: &str, #[case] expected: bool) {
    assert_eq!(hex_paste_shaped(paste), expected, "{paste:?}");
}

#[test]
fn hex_paste_shape_law_cap() {
    let at_cap = "ab".repeat(MAX_HEX_PASTE_BYTES);
    assert!(hex_paste_shaped(&at_cap), "the cap is inclusive");
    let over_cap = "ab".repeat(MAX_HEX_PASTE_BYTES + 1);
    assert!(
        !hex_paste_shaped(&over_cap),
        "one byte past the cap refuses"
    );
}

// The BIP 39 word-count law: 12, 15, 18, 21 or 24.
#[rstest]
#[case(0, false)]
#[case(11, false)]
#[case(12, true)]
#[case(13, false)]
#[case(15, true)]
#[case(18, true)]
#[case(21, true)]
#[case(24, true)]
#[case(25, false)]
#[case(u64::MAX, false)]
fn bip39_word_count_law(#[case] count: u64, #[case] expected: bool) {
    assert_eq!(is_bip39_word_count(count), expected, "{count}");
}

// --- the typed observation doors (no caller hand-formats the JSON) -----

// The typed entries serialize to the boundary shape the JSON doors
// parse (the UI's old hand-built string, byte for byte) and re-parse
// to themselves.
#[test]
fn observation_entries_round_trip_the_wire_shape() {
    let entries = vec![
        ObservationEntry::Coin {
            outcome: CoinOutcome::Heads,
        },
        ObservationEntry::Coin {
            outcome: CoinOutcome::Tails,
        },
        ObservationEntry::Dice { outcome: 6 },
        ObservationEntry::Hex {
            hex: "deadbeef".to_owned(),
        },
    ];
    let text = serde_json::to_string(&entries).unwrap();
    assert_eq!(
        text,
        r#"[{"source":"coin","outcome":"heads"},{"source":"coin","outcome":"tails"},{"source":"dice","outcome":6},{"source":"hex","hex":"deadbeef"}]"#
    );
    let reparsed: Vec<ObservationEntry> = serde_json::from_str(&text).unwrap();
    assert_eq!(reparsed, entries);
}

// The typed doors and the JSON text doors agree figure for figure and
// word for word on the same transcript.
#[test]
fn typed_entries_drive_the_same_mask_and_progress() {
    let json = r#"[{"source":"coin","outcome":"heads"},{"source":"dice","outcome":3},{"source":"hex","hex":"ab"}]"#;
    let observations = parse_observations(json).expect("the transcript parses");
    let entries: Vec<ObservationEntry> = observations
        .iter()
        .map(|observation| match observation {
            Observation::Coin { outcome } => ObservationEntry::Coin { outcome: *outcome },
            Observation::Dice { outcome } => ObservationEntry::Dice { outcome: *outcome },
            Observation::Hex { bytes } => ObservationEntry::Hex {
                hex: bitcoin::hex::DisplayHex::as_hex(bytes).to_string(),
            },
        })
        .collect();
    assert_eq!(
        entropy_progress_typed(json).unwrap(),
        entropy_progress_from_entries(&entries).unwrap()
    );
    let spec = entropy_spec_typed(128).unwrap();
    let validated = validate_entries(&entries).expect("the entries validate");
    assert_eq!(
        generate_mnemonic_from_parts(&[7u8; 16], &observations, &spec),
        generate_mnemonic_from_parts(&[7u8; 16], &validated, &spec)
    );
}

// The typed doors refuse the boundary defects by name, like the JSON
// doors: an impossible die outcome by position, a malformed paste.
#[test]
fn typed_entries_refuse_the_boundary_defects() {
    let entries = [ObservationEntry::Dice { outcome: 9 }];
    let error = entropy_progress_from_entries(&entries).expect_err("the outcome is impossible");
    assert!(matches!(
        error,
        SeedRefusal::ObservationOutcome { position: 0, .. }
    ));
    let entries = [ObservationEntry::Hex {
        hex: "abc".to_owned(),
    }];
    assert!(matches!(
        entropy_progress_from_entries(&entries),
        Err(SeedRefusal::HexPasteUnreadable { .. })
    ));
    assert!(matches!(
        generate_mnemonic_from_entries(128, &entries),
        Err(SeedRefusal::HexPasteUnreadable { .. })
    ));
}
