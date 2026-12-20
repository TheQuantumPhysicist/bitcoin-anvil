//! Child-pays-for-parent package fee arithmetic as pure functions.
//!
//! - A package is one of two shapes: one child paying for its parents, or
//!   one parent paid by its children. The fee math pools every member's fee
//!   and size either way; the shape names which side sponsors the fee.
//! - All arithmetic is integer satoshis over integer vbytes: no float ever
//!   touches money. Rates are exact fee-over-vbytes rationals through the
//!   engine-derived `anvil_core::fee::FeeRate`, and rounding happens only
//!   in that type's named floor/ceil accessors.
//! - Fee sums and target-rate-times-vsize products run in u128 so overflow
//!   is unrepresentable (u64-scale fees and sizes, u64-scale rates).

use anvil_core::FeeRate;
use bitcoin::Amount;
use core::num::NonZeroU64;
use thiserror::Error;

/// One plain-data member of a fee package.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackageTx {
    /// Fee in satoshis (an `Amount` is unsigned, so a negative fee is
    /// unrepresentable).
    pub fee: Amount,
    /// Virtual size in vbytes; nonzero by type, so division by zero is
    /// unrepresentable.
    pub vsize: NonZeroU64,
}

/// A CPFP package: a sponsored side and the sponsor side that pays for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Package {
    /// One child transaction spending one or more parents' outputs; the
    /// child's fee is the sponsorship.
    ChildPaysParents {
        /// The paying child.
        child: PackageTx,
        /// The parents the child lifts.
        parents: Vec<PackageTx>,
    },
    /// One parent transaction whose outputs are spent by one or more
    /// children; the children's fees jointly sponsor the parent.
    ParentPaidByChildren {
        /// The lifted parent.
        parent: PackageTx,
        /// The paying children.
        children: Vec<PackageTx>,
    },
}

/// Package analysis failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum PackageError {
    /// A child with no parents (or a parent with no children) is a lone
    /// transaction, not a package.
    #[error("a package needs at least one parent and one child")]
    EmptySide,
    /// A fee or size sum exceeded the representable range; amounts this
    /// large are invalid money and are surfaced, never clamped.
    #[error("package sum exceeded the representable range")]
    SumOverflow,
}

impl Package {
    /// The side that may be empty but must not be: the parents of a paying
    /// child, or the children of a lifted parent.
    fn validate(&self) -> Result<(), PackageError> {
        match self {
            Package::ChildPaysParents { child: _, parents } => {
                if parents.is_empty() {
                    Err(PackageError::EmptySide)
                } else {
                    Ok(())
                }
            }
            Package::ParentPaidByChildren {
                parent: _,
                children,
            } => {
                if children.is_empty() {
                    Err(PackageError::EmptySide)
                } else {
                    Ok(())
                }
            }
        }
    }

    /// Every member's fee and vsize, summed in u128.
    fn totals(&self) -> (u128, u128) {
        let members: Vec<&PackageTx> = match self {
            Package::ChildPaysParents { child, parents } => {
                let mut all = Vec::with_capacity(parents.len() + 1);
                all.push(child);
                all.extend(parents.iter());
                all
            }
            Package::ParentPaidByChildren { parent, children } => {
                let mut all = Vec::with_capacity(children.len() + 1);
                all.push(parent);
                all.extend(children.iter());
                all
            }
        };
        let mut fee_sat = 0u128;
        let mut vsize = 0u128;
        for member in members {
            fee_sat += u128::from(member.fee.to_sat());
            vsize += u128::from(member.vsize.get());
        }
        (fee_sat, vsize)
    }
}

/// The package's effective fee rate: every member's fee over every member's
/// vsize, the rate a miner evaluates the whole package at. Exact rational
/// via `anvil_core::fee::FeeRate`; rounding stays in that type's named
/// floor/ceil accessors.
///
/// Pure function.
pub fn effective_fee_rate(package: &Package) -> Result<FeeRate, PackageError> {
    package.validate()?;
    let (fee_sat, vsize) = package.totals();
    let fee_sat = u64::try_from(fee_sat).map_err(|_| PackageError::SumOverflow)?;
    let vsize = u64::try_from(vsize).map_err(|_| PackageError::SumOverflow)?;
    // The size sum is at least one member's nonzero vsize, so the rate is
    // always constructible; the fallible form stays because FeeRate::new
    // has one.
    FeeRate::new(fee_sat, vsize).ok_or(PackageError::SumOverflow)
}

/// What the sponsor side must add for the whole package to reach a target
/// rate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiftRequirement {
    /// The package already meets the target: no added fee is needed.
    AlreadyAtTarget,
    /// The sponsor side must add exactly this many satoshis of fee (its
    /// transactions' fees rising by that total) for the package to reach
    /// the target. Exact: the target rate times the package's total vsize
    /// minus the package's current fee; u128 because the product is a
    /// u64-by-u64 product.
    Requires {
        /// Additional fee in satoshis.
        additional_fee_sat: u128,
    },
}

/// The exact additional fee the sponsor side must pay for the whole package
/// to reach `target_sat_per_vbyte` (whole satoshis per vbyte). The
/// arithmetic is exact integers: no rounding anywhere.
///
/// Pure function.
pub fn lift_requirement(
    package: &Package,
    target_sat_per_vbyte: u64,
) -> Result<LiftRequirement, PackageError> {
    package.validate()?;
    let (fee_sat, vsize) = package.totals();
    let required_sat = u128::from(target_sat_per_vbyte) * vsize;
    if required_sat <= fee_sat {
        Ok(LiftRequirement::AlreadyAtTarget)
    } else {
        Ok(LiftRequirement::Requires {
            additional_fee_sat: required_sat - fee_sat,
        })
    }
}

#[cfg(test)]
mod tests;
