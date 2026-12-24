//! The lock-time and sequence semantics behind the transaction
//! builder's fields: the absolute lock time's two consensus encodings
//! and its version dependence (BIP 65/68), and one sequence value's
//! decomposition into BIP 68's bits plus BIP 125's replaceability
//! verdict. Pure classification over the consensus numbers, shared by
//! the editor's live teaching lines and the build report's verdict,
//! so the two surfaces can never disagree; no DOM, no state.

use crate::support::grouped;
use bitcoin::absolute::LockTime;

/// The consensus boundary between the lock time's two encodings:
/// below it a block height, at or above it a Unix timestamp (the
/// consensus library's own threshold; re-declared here only as the
/// tests' pin).
pub const LOCK_TIME_THRESHOLD: u32 = bitcoin::absolute::LOCK_TIME_THRESHOLD;

/// The legacy consensus-final sequence marker: no relative lock, and
/// under BIP 125 no replaceability signal.
pub const SEQUENCE_FINAL: u32 = 0xFFFF_FFFF;

/// BIP 125's boundary: a sequence below this value signals
/// replaceability; this value and `SEQUENCE_FINAL` signal nothing.
pub const SEQUENCE_NO_RBF: u32 = 0xFFFF_FFFE;

/// The absolute lock time's encoding, decided by the consensus
/// library (the 500,000,000 boundary is not re-derived here).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockTimeEncoding {
    /// Zero: no lock; the transaction is spendable as soon as valid.
    None,
    /// 1 to 499,999,999: a block height.
    Height(u32),
    /// 500,000,000 and above: a Unix timestamp.
    Time(u32),
}

/// Classifies one consensus lock time value. Zero is its own case:
/// the consensus library would call it height zero, but a zero lock
/// time means NO lock (the transaction is spendable as soon as it is
/// valid).
pub fn classify_lock_time(lock_time: u32) -> LockTimeEncoding {
    if lock_time == 0 {
        return LockTimeEncoding::None;
    }
    match LockTime::from_consensus(lock_time) {
        LockTime::Blocks(height) => LockTimeEncoding::Height(height.to_consensus_u32()),
        LockTime::Seconds(time) => LockTimeEncoding::Time(time.to_consensus_u32()),
    }
}

/// The version-1 warning: BIP 65 and BIP 68 semantics exist from
/// version 2, so a version below 2 cannot carry a lock time's meaning
/// (the builder's select offers only 1, 2 and 3; `version < 2` names
/// the one it can).
pub fn lock_time_version_warning(version: i32, lock_time: u32) -> Option<String> {
    if version < 2 && lock_time != 0 {
        Some(
            "Version 1 does not use BIP 65 or BIP 68 semantics: a lock time needs version 2."
                .into(),
        )
    } else {
        None
    }
}

/// The lock time field's live teaching line: what the CURRENT value
/// means, plus the version-1 warning when it applies, plus the
/// interaction sentence when every input's sequence is final (the
/// lock time is then ignored by consensus). `all_sequences_final` is
/// the page's fact about its rows; empty or unparseable rows count as
/// not final (the page passes false).
pub fn lock_time_note(lock_time: u32, version: i32, all_sequences_final: bool) -> String {
    let mut line = match classify_lock_time(lock_time) {
        LockTimeEncoding::None => {
            format!(
                "{} = no lock (spendable as soon as valid).",
                grouped(u64::from(lock_time))
            )
        }
        LockTimeEncoding::Height(height) => {
            format!(
                "{} = a block height (spendable from that block).",
                grouped(u64::from(height))
            )
        }
        LockTimeEncoding::Time(timestamp) => format!(
            "{} = a Unix timestamp (spendable from that median-past-time).",
            grouped(u64::from(timestamp))
        ),
    };
    if let Some(warning) = lock_time_version_warning(version, lock_time) {
        line.push(' ');
        line.push_str(&warning);
    }
    if all_sequences_final && lock_time != 0 {
        line.push_str(
            " While every input's sequence is final (0xFFFFFFFF), the lock time is ignored.",
        );
    }
    line
}

/// BIP 68's decomposition of one sequence value, with BIP 125's
/// replaceability verdict carried alongside.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SequenceParts {
    /// Bit 31 (0x80000000): the disable flag. Set: this input uses no
    /// relative lock.
    pub lock_disabled: bool,
    /// Bit 22 (0x00400000): the type flag, meaningful only when the
    /// lock is enabled. True: the counter counts 512-second units;
    /// false: it counts blocks.
    pub time_based: bool,
    /// Bits 0-15: the counter (blocks, or 512-second units).
    pub counter: u16,
    /// BIP 125: the input signals replaceability (sequence below
    /// `SEQUENCE_NO_RBF`).
    pub rbf_signaled: bool,
}

/// Decomposes one sequence value into BIP 68's bits and BIP 125's
/// verdict.
pub fn decompose_sequence(sequence: u32) -> SequenceParts {
    SequenceParts {
        lock_disabled: sequence & 0x8000_0000 != 0,
        time_based: sequence & 0x0040_0000 != 0,
        // The mask leaves exactly 16 bits, so the conversion cannot
        // fail; the field's type leaves no fallible alternative.
        counter: u16::try_from(sequence & 0x0000_FFFF).expect("the mask leaves exactly 16 bits"),
        rbf_signaled: sequence < SEQUENCE_NO_RBF,
    }
}

/// The sequence field's live teaching line for one ALREADY-PARSED
/// value: the BIP 68 decomposition plus the BIP 125 verdict.
pub fn sequence_note_text(sequence: u32) -> String {
    let parts = decompose_sequence(sequence);
    let hex = format!("0x{sequence:08X}");
    if !parts.rbf_signaled {
        // The rule leaves exactly two non-signaling values, and both
        // are final (the disable flag is set in each).
        let marker = if sequence == SEQUENCE_FINAL {
            " (the legacy final marker)"
        } else {
            ""
        };
        return format!("{hex} = final{marker}: no relative lock, replace-by-fee not signaled.");
    }
    let lock_part = if parts.lock_disabled {
        "the disable flag is set: no relative lock".to_string()
    } else if parts.time_based {
        format!("a relative time lock: {} x 512 seconds", parts.counter)
    } else {
        format!("a relative height lock: {} blocks", parts.counter)
    };
    format!("{hex} = {lock_part}; it signals replace-by-fee.")
}

/// The row note from the field's raw text: the decomposition for a
/// value that parses as a 32-bit sequence, nothing otherwise (the
/// build path owns the refusal for unparseable text, so the note
/// never argues with it).
pub fn sequence_note(text: &str) -> String {
    match text.trim().parse::<u32>() {
        Ok(sequence) => sequence_note_text(sequence),
        Err(_) => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use randomness::Rng;
    use randomness::make_true_rng;
    use randomness::test_rng;
    use rstest::rstest;

    /// Fresh-entropy seed drawn each run; feeds the deterministic
    /// stream for the randomized test variants (the workspace's
    /// randomized-testing idiom).
    #[rstest::fixture]
    fn random_seed() -> u64 {
        make_true_rng().next_u64()
    }

    /// The lock time classification: the three sentences at the
    /// boundary-exact edges (0, the last height, the first timestamp).
    #[rstest]
    #[case(0, "0 = no lock (spendable as soon as valid).")]
    #[case(1, "1 = a block height (spendable from that block).")]
    #[case(980_979, "980,979 = a block height (spendable from that block).")]
    #[case(
        LOCK_TIME_THRESHOLD - 1,
        "499,999,999 = a block height (spendable from that block)."
    )]
    #[case(
        LOCK_TIME_THRESHOLD,
        "500,000,000 = a Unix timestamp (spendable from that median-past-time)."
    )]
    #[case(
        1_700_000_000,
        "1,700,000,000 = a Unix timestamp (spendable from that median-past-time)."
    )]
    fn the_lock_time_line_names_the_encoding(#[case] lock_time: u32, #[case] want: &str) {
        assert_eq!(lock_time_note(lock_time, 2, false), want);
    }

    /// The version-1 warning: version 1 with a non-zero lock time
    /// names the missing semantics; version 2 and zero lock times
    /// never warn.
    #[rstest]
    #[case(1, 980_979)]
    #[case(1, LOCK_TIME_THRESHOLD)]
    #[case(0, 1)]
    #[case(-5, 1)]
    fn a_version_below_two_warns_on_a_non_zero_lock_time(
        #[case] version: i32,
        #[case] lock_time: u32,
    ) {
        let note = lock_time_note(lock_time, version, false);
        assert!(note.ends_with(
            "Version 1 does not use BIP 65 or BIP 68 semantics: a lock time needs version 2."
        ));
    }

    #[rstest]
    #[case(2, 980_979)]
    #[case(3, LOCK_TIME_THRESHOLD)]
    #[case(1, 0)]
    #[case(2, 0)]
    fn no_warning_when_the_version_carries_the_semantics(
        #[case] version: i32,
        #[case] lock_time: u32,
    ) {
        assert!(lock_time_version_warning(version, lock_time).is_none());
    }

    /// The interaction sentence: appended only when every input's
    /// sequence is final AND a lock time is set to ignore.
    #[rstest]
    #[case(980_979, 2, true, true)]
    #[case(980_979, 1, true, true)]
    #[case(0, 2, true, false)]
    #[case(980_979, 2, false, false)]
    fn the_ignored_sentence_rides_final_sequences(
        #[case] lock_time: u32,
        #[case] version: i32,
        #[case] all_final: bool,
        #[case] want_ignored_sentence: bool,
    ) {
        let note = lock_time_note(lock_time, version, all_final);
        assert_eq!(
            note.contains(
                " While every input's sequence is final (0xFFFFFFFF), the lock time is ignored."
            ),
            want_ignored_sentence
        );
    }

    /// The user's five decomposition cases, rendered exactly.
    #[rstest]
    #[case(
        0xFFFF_FFFF,
        "0xFFFFFFFF = final (the legacy final marker): no relative lock, replace-by-fee not signaled."
    )]
    #[case(
        0xFFFF_FFFE,
        "0xFFFFFFFE = final: no relative lock, replace-by-fee not signaled."
    )]
    #[case(
        0x0040_0000 | 10,
        "0x0040000A = a relative time lock: 10 x 512 seconds; it signals replace-by-fee."
    )]
    #[case(
        0x8000_0000,
        "0x80000000 = the disable flag is set: no relative lock; it signals replace-by-fee."
    )]
    #[case(
        5,
        "0x00000005 = a relative height lock: 5 blocks; it signals replace-by-fee."
    )]
    fn the_sequence_note_renders_the_five_cases(#[case] sequence: u32, #[case] want: &str) {
        assert_eq!(sequence_note_text(sequence), want);
        assert_eq!(sequence_note(&sequence.to_string()), want);
    }

    /// The note accepts surrounding whitespace and refuses
    /// non-numeric text with silence (the build path owns that
    /// refusal).
    #[rstest]
    #[case(" 5 ", true)]
    #[case("", false)]
    #[case("abc", false)]
    #[case("4294967296", false)]
    #[case("-1", false)]
    fn the_row_note_parses_before_rendering(#[case] text: &str, #[case] want_note: bool) {
        let note = sequence_note(text);
        assert_eq!(note.is_empty(), !want_note);
    }

    /// Randomized: every sequence value decomposes so the parts
    /// re-derive the value's meaningful bits exactly, and the RBF
    /// verdict is the BIP 125 rule itself.
    #[rstest]
    #[trace]
    fn randomized_decomposition_round_trips_the_bits(#[from(random_seed)] seed: u64) {
        let mut rng = test_rng(seed);
        for _ in 0..1_000 {
            let sequence: u32 = rng.next_u32();
            let parts = decompose_sequence(sequence);
            assert_eq!(parts.lock_disabled, sequence & 0x8000_0000 != 0);
            assert_eq!(parts.time_based, sequence & 0x0040_0000 != 0);
            assert_eq!(u32::from(parts.counter), sequence & 0x0000_FFFF);
            assert_eq!(parts.rbf_signaled, sequence < SEQUENCE_NO_RBF);
            // The note never contradicts the parts.
            let note = sequence_note_text(sequence);
            assert_eq!(
                note.contains("it signals replace-by-fee"),
                parts.rbf_signaled
            );
        }
    }
}
