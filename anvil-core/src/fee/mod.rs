//! Fee arithmetic: exact-or-unknown fees, fee rates, dust diagnostics.
//!
//! - A fee is either exact (all prevout values supplied) or explicitly
//!   unknown with a missing count; there is no sentinel zero and no
//!   fabricated number (spec section 8).
//! - Fee rate is an exact sat/virtual-byte fraction; rounding happens only
//!   in the explicitly-named floor/ceil accessors.
//! - Dust results are STANDARDNESS facts (Core's dust relay policy, default
//!   3 sat/vByte), not consensus facts: a dust output is consensus-valid.
//! - All arithmetic is checked; overflow and negative results are typed
//!   errors, never wraps.

use bitcoin::Amount;
use bitcoin::TxOut;
use serde::Serialize;
use thiserror::Error;

/// A transaction's fee: exact when every input's prevout value is supplied,
/// otherwise unknown with the count of missing prevout values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum FeeEstimate {
    /// All prevout values were supplied; the fee is inputs minus outputs.
    Exact(
        /// Fee in satoshis.
        #[serde(serialize_with = "crate::serde_sats::amount_as_sat")]
        Amount,
    ),
    /// At least one prevout value is missing; no fee is computed.
    Unknown {
        /// How many inputs' prevout values were not supplied.
        missing_count: usize,
    },
}

/// Fee computation failures.
///
/// `NegativeFee` and `Overflow` are properties of the transaction's money,
/// not of the call: they mean the transaction's amounts are inconsistent
/// (outputs exceed inputs) or extreme, and must be surfaced, never clamped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum FeeError {
    /// The prevout slice length does not match the input count.
    #[error("supplied {supplied} prevout value(s) for {inputs} input(s)")]
    PrevoutCountMismatch {
        /// Length of the supplied prevout value slice.
        supplied: usize,
        /// Number of transaction inputs.
        inputs: usize,
    },
    /// Outputs exceed inputs: the fee would be negative, which is
    /// consensus-invalid and never representable as an `Amount`.
    #[error("outputs exceed inputs by {deficit} satoshis")]
    NegativeFee {
        /// How many satoshis the outputs exceed the inputs by.
        deficit: u64,
    },
    /// A checked sum overflowed; amounts this large are invalid money.
    #[error("amount sum overflowed")]
    Overflow,
}

/// A transaction's fee as an exact sat/virtual-byte fraction.
///
/// Rounding is never implicit: `sat_per_vbyte_floor` and
/// `sat_per_vbyte_ceil` name their direction. `virtual_bytes` is
/// `NonZeroU64`, so division by zero is unrepresentable at the type level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeeRate {
    satoshis: u64,
    virtual_bytes: core::num::NonZeroU64,
}

impl FeeRate {
    /// A fee rate from satoshis over virtual bytes; `None` when
    /// `virtual_bytes` is zero (a real transaction always has at least a few
    /// vbytes, so this guards a caller bug, not a network condition).
    pub fn new(satoshis: u64, virtual_bytes: u64) -> Option<Self> {
        let virtual_bytes = core::num::NonZeroU64::new(virtual_bytes)?;
        Some(Self {
            satoshis,
            virtual_bytes,
        })
    }

    /// Fee satoshis (numerator).
    pub const fn satoshis(&self) -> u64 {
        self.satoshis
    }

    /// Virtual bytes (denominator).
    pub const fn virtual_bytes(&self) -> u64 {
        self.virtual_bytes.get()
    }

    /// Fee rate rounded down to whole sat/vbyte.
    pub const fn sat_per_vbyte_floor(&self) -> u64 {
        self.satoshis / self.virtual_bytes.get()
    }

    /// Fee rate rounded up to whole sat/vbyte.
    pub const fn sat_per_vbyte_ceil(&self) -> u64 {
        // (n - 1) / d + 1 is ceil(n / d) with no overflow; n = 0 yields 0.
        match self.satoshis.checked_sub(1) {
            Some(n_minus_1) => (n_minus_1 / self.virtual_bytes.get()) + 1,
            None => 0,
        }
    }
}

/// A fee estimate's rate over a transaction's virtual size.
///
/// `None` when the fee is unknown (never fabricate a rate) or when `vsize`
/// is zero (a caller bug: a parsed transaction always has positive vsize).
pub fn fee_rate(estimate: &FeeEstimate, vsize: usize) -> Option<FeeRate> {
    let FeeEstimate::Exact(fee) = estimate else {
        return None;
    };
    let virtual_bytes = u64::try_from(vsize).ok()?;
    FeeRate::new(fee.to_sat(), virtual_bytes)
}

/// A transaction's fee from its inputs' prevout values.
///
/// `prevout_values[i]` is the value of the output spent by input `i`, or
/// `None` when unknown. The slice length must equal the input count. Pure
/// function; all sums checked.
pub fn fee(
    tx: &bitcoin::Transaction,
    prevout_values: &[Option<Amount>],
) -> Result<FeeEstimate, FeeError> {
    if prevout_values.len() != tx.input.len() {
        return Err(FeeError::PrevoutCountMismatch {
            supplied: prevout_values.len(),
            inputs: tx.input.len(),
        });
    }
    let mut input_sum = Amount::from_sat(0);
    let mut missing_count = 0usize;
    for prevout in prevout_values {
        match prevout {
            Some(value) => {
                input_sum = input_sum.checked_add(*value).ok_or(FeeError::Overflow)?;
            }
            None => missing_count += 1,
        }
    }
    if missing_count > 0 {
        return Ok(FeeEstimate::Unknown { missing_count });
    }
    let mut output_sum = Amount::from_sat(0);
    for txout in &tx.output {
        output_sum = output_sum
            .checked_add(txout.value)
            .ok_or(FeeError::Overflow)?;
    }
    match input_sum.checked_sub(output_sum) {
        Some(net) => Ok(FeeEstimate::Exact(net)),
        // checked_sub on Amount saturating? No: Amount::checked_sub returns None on
        // underflow; the deficit is the output sum minus the input sum.
        None => {
            let deficit = output_sum
                .checked_sub(input_sum)
                .ok_or(FeeError::Overflow)?;
            Err(FeeError::NegativeFee {
                deficit: deficit.to_sat(),
            })
        }
    }
}

/// Dust check for one output under Core's dust relay policy.
///
/// STANDARDNESS, not consensus: a dust output is consensus-valid but Core
/// (default `-dustrelayfee` of 3 sat/vByte) will not relay it. The threshold
/// comes from the engine's `Script::minimal_non_dust` (Core's
/// `GetDustThreshold`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum DustCheck {
    /// Value is at or above the minimal non-dust amount.
    NotDust,
    /// Value is below the minimal non-dust amount for this script.
    Dust {
        /// The smallest non-dust value for this scriptPubKey.
        #[serde(serialize_with = "crate::serde_sats::amount_as_sat")]
        minimal_non_dust: Amount,
    },
}

/// Standardness dust check of one output.
pub fn standardness_dust(output: &TxOut) -> DustCheck {
    let minimal_non_dust = output.script_pubkey.minimal_non_dust();
    if output.value < minimal_non_dust {
        DustCheck::Dust { minimal_non_dust }
    } else {
        DustCheck::NotDust
    }
}

#[cfg(test)]
mod tests;
