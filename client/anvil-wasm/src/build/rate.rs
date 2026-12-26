//! The fee-rate arithmetic behind the suggestions panel's rate
//! selector: the rate is a bounded decimal figure carried on the
//! FIXED-POINT milli basis (1 sat/vByte = 1,000 milli-sats/vByte,
//! never a float, D-1-5), and the shortfall moves with it because an
//! amount-only edit changes no size. Pure arithmetic over integer
//! satoshis and millis: no DOM, no state, fully unit-tested.

use crate::error::WasmError;

/// The fixed-point scale: one sat/vByte is this many milli-units.
/// Every rate the doors pass around is an integer count of these.
pub const MILLI_PER_SAT_PER_VBYTE: u64 = 1_000;

/// The sane cap on a chosen fee rate (sats/vByte, the display unit):
/// the custom field's parse and the door's own validation enforce the
/// same bound.
pub const CUSTOM_RATE_CAP_SAT_PER_VBYTE: u64 = 1_000;

/// The cap on the milli basis: the figure the arithmetic actually
/// compares against.
pub const CUSTOM_RATE_CAP_MILLI: u64 = CUSTOM_RATE_CAP_SAT_PER_VBYTE * MILLI_PER_SAT_PER_VBYTE;

/// Whole sats/vByte to the milli basis (the preset chips' scale-up).
pub const fn sat_per_vbyte_to_milli(sats_per_vbyte: u64) -> u64 {
    sats_per_vbyte * MILLI_PER_SAT_PER_VBYTE
}

/// The custom rate's floor on the milli basis: the parse's own
/// minimum (0.001 sats/vByte is one milli).
pub const CUSTOM_RATE_FLOOR_MILLI: u64 = 1;

/// The stepper's plain step on the milli basis: one click or one
/// arrow moves the chosen rate 0.1 sats/vByte (100 milli). The
/// Shift-hold is the coarse one (1 sats/vByte = 1,000 milli).
pub const CUSTOM_RATE_STEP_MILLI: u64 = 100;
pub const CUSTOM_RATE_COARSE_STEP_MILLI: u64 = 1_000;

/// One stepper step up from the held rate, clamped to the cap: a
/// step that would land above 1,000 sats/vByte lands on it. The
/// clamp is an if, not `Ord::min`: the method is only
/// conditionally const on this toolchain, and a const fn cannot
/// call it yet.
pub const fn step_rate_up_milli(held_milli: u64, step_milli: u64) -> u64 {
    let stepped = held_milli.saturating_add(step_milli);
    if stepped > CUSTOM_RATE_CAP_MILLI {
        CUSTOM_RATE_CAP_MILLI
    } else {
        stepped
    }
}

/// One stepper step down from the held rate, clamped to the floor:
/// a step that would land below 0.001 sats/vByte lands on it. The
/// clamp is an if, not `Ord::max` (see step_rate_up_milli).
pub const fn step_rate_down_milli(held_milli: u64, step_milli: u64) -> u64 {
    let stepped = held_milli.saturating_sub(step_milli);
    if stepped < CUSTOM_RATE_FLOOR_MILLI {
        CUSTOM_RATE_FLOOR_MILLI
    } else {
        stepped
    }
}

/// Whether a step up can move (the + button's honest disabled state:
/// off exactly at the cap).
pub const fn can_step_rate_up(held_milli: u64) -> bool {
    held_milli < CUSTOM_RATE_CAP_MILLI
}

/// Whether a step down can move (the - button's honest disabled
/// state: off exactly at the floor).
pub const fn can_step_rate_down(held_milli: u64) -> bool {
    held_milli > CUSTOM_RATE_FLOOR_MILLI
}

/// The one refusal sentence for a rate outside the bounds: the field
/// and the door share it, so they can never disagree about the rule.
/// The cap is labeled a product guardrail: it is Anvil's own sane
/// bound, not a network or consensus rule.
pub fn rate_bounds_message() -> String {
    format!(
        "A whole number or up to three decimals, 0.001 to {} sats/vByte. The {} sats/vByte cap is a product guardrail, not a network rule.",
        crate::support::grouped(CUSTOM_RATE_CAP_SAT_PER_VBYTE),
        crate::support::grouped(CUSTOM_RATE_CAP_SAT_PER_VBYTE)
    )
}

fn refused_rate() -> WasmError {
    WasmError::msg(rate_bounds_message())
}

/// Whether the text is one or more ASCII digits and nothing else.
fn ascii_digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
}

/// Validates a chosen fee rate on the milli basis: positive, at or
/// below the cap. The door runs this on the figure it receives; the
/// parse below runs it on the figure it produces.
pub fn validate_rate_milli(rate_milli: u64) -> Result<(), WasmError> {
    if rate_milli == 0 || rate_milli > CUSTOM_RATE_CAP_MILLI {
        return Err(refused_rate());
    }
    Ok(())
}

/// Parses the user's fee-rate text ("0.1", "2.35", "10"): a decimal
/// string with at most three fractional digits, fixed-point by hand
/// (split on the dot, digits only, u128 accumulators), returning the
/// rate on the milli basis. One shared refusal for every failure
/// shape: empty, negative sign, non-digit garbage, more than three
/// decimals, zero, or above the cap.
pub fn validate_rate_sat_per_vbyte(rate_text: &str) -> Result<u64, WasmError> {
    let text = rate_text.trim();
    let (whole_text, fraction_text) = match text.split_once('.') {
        Some((whole, fraction)) => (whole, Some(fraction)),
        None => (text, None),
    };
    // The fraction's three digits are the scale itself: "35" right
    // padded is 350 milli, "001" is 1 milli. A fourth digit has no
    // slot, so a longer fraction is refused, never truncated.
    let fraction_milli = match fraction_text {
        Some(fraction) => {
            if !ascii_digits(fraction) || fraction.len() > 3 {
                return Err(refused_rate());
            }
            let mut value: u128 = 0;
            for digit in fraction.bytes() {
                value = value * 10 + u128::from(digit - b'0');
            }
            let mut padded = value;
            for _ in fraction.len()..3 {
                padded *= 10;
            }
            padded
        }
        None => 0,
    };
    if !ascii_digits(whole_text) {
        return Err(refused_rate());
    }
    let whole_milli = whole_text.bytes().try_fold(0u128, |value, digit| {
        value
            .checked_mul(10)
            .and_then(|shifted| shifted.checked_add(u128::from(digit - b'0')))
    });
    let Some(whole_milli) = whole_milli else {
        return Err(refused_rate());
    };
    let milli = whole_milli
        .checked_mul(u128::from(MILLI_PER_SAT_PER_VBYTE))
        .and_then(|scaled| scaled.checked_add(fraction_milli));
    let Some(milli) = milli else {
        return Err(refused_rate());
    };
    if milli == 0 || milli > u128::from(CUSTOM_RATE_CAP_MILLI) {
        return Err(refused_rate());
    }
    let milli = u64::try_from(milli).expect("the cap check bounds the figure to u64 range");
    Ok(milli)
}

/// The chosen rate's canonical display text: whole sats/vByte render
/// bare ("3"), a fractional part renders at three digits with its
/// trailing zeros trimmed ("0.1", "2.35"), never a float (D-1-5).
pub fn canonical_rate_text(rate_milli: u64) -> String {
    let whole = rate_milli / MILLI_PER_SAT_PER_VBYTE;
    let fraction = rate_milli % MILLI_PER_SAT_PER_VBYTE;
    if fraction == 0 {
        return whole.to_string();
    }
    let digits = format!("{fraction:03}");
    let fraction_text = digits.trim_end_matches('0');
    format!("{whole}.{fraction_text}")
}

/// The fee a draft owes at a milli-basis rate: ceil(rate x vsize / 1000),
/// pure integer math ((rate x vsize + 999) / 1000, the product in u128
/// so no intermediate saturates). `None` only when the exact fee
/// exceeds the tool's representable range.
pub fn fee_sats_for(rate_milli: u64, vsize: u64) -> Option<u64> {
    // The product of two factors each below 2^64 stays below 2^128,
    // so the u128 multiplication cannot overflow.
    let product = u128::from(rate_milli)
        .checked_mul(u128::from(vsize))
        .expect("both factors are below 2^64, so the product is below 2^128");
    u64::try_from((product + 999) / u128::from(MILLI_PER_SAT_PER_VBYTE)).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// The accepted decimal shapes, each landing on its exact milli
    /// figure: fractional ("0.1", "0.001", "2.35"), trailing-zero
    /// fractions ("0.10" reads as "0.1"), and whole numbers. The
    /// entered text is trimmed first.
    #[rstest]
    #[case("0.1", 100)]
    #[case("0.001", 1)]
    #[case("0.010", 10)]
    #[case("2.35", 2_350)]
    #[case("2.5", 2_500)]
    #[case("10", 10_000)]
    #[case("1000", 1_000_000)]
    #[case(" 2.5 ", 2_500)]
    fn the_parse_accepts_the_decimal_forms(#[case] text: &str, #[case] want_milli: u64) {
        assert_eq!(validate_rate_sat_per_vbyte(text), Ok(want_milli));
    }

    /// Every refused shape returns the ONE shared bounds sentence:
    /// empty, sign prefixes, non-digit garbage (including the
    /// thousands separator), a fourth decimal digit, zero in any
    /// spelling, above the cap, and dotted garbage.
    #[rstest]
    #[case("")]
    #[case("   ")]
    #[case("0")]
    #[case("0.0")]
    #[case("0.000")]
    #[case("0.0001")]
    #[case("1001")]
    #[case("1,000")]
    #[case("abc")]
    #[case("-1")]
    #[case("+1")]
    #[case("1.")]
    #[case(".1")]
    #[case("1.2.3")]
    #[case("2 2")]
    #[case("999999999999999999999999")]
    fn the_parse_refuses_every_malformed_shape(#[case] text: &str) {
        let error = validate_rate_sat_per_vbyte(text).expect_err("outside the rule");
        assert_eq!(error.detail, rate_bounds_message());
    }

    /// The door-side milli validation: zero and above the cap refuse
    /// with the shared sentence; the floor (one milli, 0.001
    /// sats/vByte) and the cap edge validate.
    #[rstest]
    #[case(0)]
    #[case(1_000_001)]
    #[case(u64::MAX)]
    fn a_milli_rate_outside_the_bounds_is_refused(#[case] rate_milli: u64) {
        let error = validate_rate_milli(rate_milli).expect_err("outside the bounds");
        assert_eq!(error.detail, rate_bounds_message());
    }

    #[rstest]
    #[case(1)]
    #[case(3_000)]
    #[case(1_000_000)]
    fn a_milli_rate_inside_the_bounds_validates(#[case] rate_milli: u64) {
        validate_rate_milli(rate_milli).expect("inside the bounds");
    }

    /// The canonical rendering: trailing zeros trimmed, whole rates
    /// bare ("3", never "3.000"), the milli floor at three digits.
    #[rstest]
    #[case(100, "0.1")]
    #[case(1, "0.001")]
    #[case(10, "0.01")]
    #[case(2_350, "2.35")]
    #[case(2_500, "2.5")]
    #[case(3_000, "3")]
    #[case(10_000, "10")]
    #[case(1_000_000, "1000")]
    fn the_rate_renders_canonically(#[case] rate_milli: u64, #[case] want: &str) {
        assert_eq!(canonical_rate_text(rate_milli), want);
    }

    /// The fee's ceil math on the 97 vB fixture: a milli rate whose
    /// exact product falls short of a whole sat rounds UP to the sat
    /// (0.1 x 97 = 9.7 -> 10; 0.001 x 97 = 0.097 -> 1), and a whole
    /// product lands exact (3 x 97 = 291).
    #[rstest]
    #[case(100, 10)]
    #[case(1, 1)]
    #[case(3_000, 291)]
    #[case(2_500, 243)]
    #[case(2_350, 228)]
    fn the_fee_rounds_up_to_the_sat(#[case] rate_milli: u64, #[case] want: u64) {
        assert_eq!(fee_sats_for(rate_milli, 97), Some(want));
    }

    /// A fee beyond u64 is None, never a wrapped figure.
    #[test]
    fn a_fee_beyond_the_representable_range_is_none() {
        assert_eq!(fee_sats_for(u64::MAX - 1, 1_000_000), None);
        assert_eq!(fee_sats_for(3_000, 0), Some(0), "a zero size owes nothing");
    }

    /// The stepper's up-step: 0.1 sats/vByte (100 milli) from the
    /// held rate, each landing rendered canonically; a step that
    /// would land above the cap clamps to it.
    #[rstest]
    #[case(3_000, 3_100, "3.1")]
    #[case(100, 200, "0.2")]
    #[case(2_950, 3_050, "3.05")]
    #[case(999_900, 1_000_000, "1000")]
    #[case(999_950, 1_000_000, "1000")]
    #[case(1_000_000, 1_000_000, "1000")]
    fn a_step_up_moves_0_1_and_clamps_at_the_cap(
        #[case] held_milli: u64,
        #[case] want_milli: u64,
        #[case] want_canonical: &str,
    ) {
        assert_eq!(
            step_rate_up_milli(held_milli, CUSTOM_RATE_STEP_MILLI),
            want_milli
        );
        assert_eq!(canonical_rate_text(want_milli), want_canonical);
    }

    /// The stepper's down-step: 0.1 sats/vByte (100 milli) from the
    /// held rate, each landing rendered canonically; a step that
    /// would land below the floor clamps to it (a held rate between
    /// the floor and one step lands on the floor, never on zero).
    #[rstest]
    #[case(3_000, 2_900, "2.9")]
    #[case(1_100, 1_000, "1")]
    #[case(150, 50, "0.05")]
    #[case(101, 1, "0.001")]
    #[case(100, 1, "0.001")]
    #[case(50, 1, "0.001")]
    #[case(1, 1, "0.001")]
    fn a_step_down_moves_0_1_and_clamps_at_the_floor(
        #[case] held_milli: u64,
        #[case] want_milli: u64,
        #[case] want_canonical: &str,
    ) {
        assert_eq!(
            step_rate_down_milli(held_milli, CUSTOM_RATE_STEP_MILLI),
            want_milli
        );
        assert_eq!(canonical_rate_text(want_milli), want_canonical);
    }

    /// The buttons' honest disabled states: off exactly at the bounds,
    /// on everywhere a step can still move.
    #[rstest]
    #[case(1, false, true)]
    #[case(100, true, true)]
    #[case(3_000, true, true)]
    #[case(999_950, true, true)]
    #[case(1_000_000, true, false)]
    fn the_step_buttons_disable_at_the_bounds(
        #[case] held_milli: u64,
        #[case] want_down: bool,
        #[case] want_up: bool,
    ) {
        assert_eq!(can_step_rate_down(held_milli), want_down);
        assert_eq!(can_step_rate_up(held_milli), want_up);
    }

    /// The policy rate 3 walked to both bounds by repeated steps:
    /// down-steps land on the floor (0.001) and stop there, and
    /// up-steps retrace to the cap (1000) and stop there. The FINE
    /// step (the buttons' Shift step) walks the same bounds.
    #[test]
    fn repeated_steps_walk_the_whole_bounds_range() {
        let mut rate = 3_000;
        while can_step_rate_down(rate) {
            rate = step_rate_down_milli(rate, CUSTOM_RATE_STEP_MILLI);
        }
        assert_eq!(rate, CUSTOM_RATE_FLOOR_MILLI);
        assert_eq!(canonical_rate_text(rate), "0.001");
        while can_step_rate_up(rate) {
            rate = step_rate_up_milli(rate, CUSTOM_RATE_STEP_MILLI);
        }
        assert_eq!(rate, CUSTOM_RATE_CAP_MILLI);
        assert_eq!(canonical_rate_text(rate), "1000");
    }

    /// The COARSE step (the buttons' plain 1-sat/vByte step) walks
    /// the same bounds; from the policy rate 3, four coarse down-steps
    /// land on the floor and the up-steps retrace to the cap.
    #[test]
    fn coarse_steps_walk_the_bounds_in_one_sat_moves() {
        let mut rate = 3_000;
        while can_step_rate_down(rate) {
            rate = step_rate_down_milli(rate, CUSTOM_RATE_COARSE_STEP_MILLI);
        }
        assert_eq!(rate, CUSTOM_RATE_FLOOR_MILLI);
        while can_step_rate_up(rate) {
            rate = step_rate_up_milli(rate, CUSTOM_RATE_COARSE_STEP_MILLI);
        }
        assert_eq!(rate, CUSTOM_RATE_CAP_MILLI);
        // A coarse step from 3 lands exactly on the integer, canonically.
        assert_eq!(
            canonical_rate_text(step_rate_up_milli(2_000, CUSTOM_RATE_COARSE_STEP_MILLI)),
            "3"
        );
    }
}
