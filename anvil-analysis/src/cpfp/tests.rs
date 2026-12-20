use super::{
    LiftRequirement, Package, PackageError, PackageTx, effective_fee_rate, lift_requirement,
};
use crate::test_util::{
    COINBIN_MAINNET_SIGNED_HEX, fixture_tx, random_range, random_seed, random_u64, rng_from,
};
use anvil_core::{FeeEstimate, fee};
use bitcoin::Amount;
use core::num::NonZeroU64;
use rstest::rstest;

fn tx_of(fee_sat: u64, vsize: u64) -> PackageTx {
    PackageTx {
        fee: Amount::from_sat(fee_sat),
        vsize: NonZeroU64::new(vsize).expect("test vsize is nonzero"),
    }
}

/// The Coinbin mainnet signed fixture as a package member: the fee is
/// computed by the shared fee seam from a constructed prevout value (the
/// fixture's own output value plus the fee the test chooses), and the vsize
/// comes from the engine's `vsize()`. No value in the member is guessed.
fn fixture_member(fee_sat: u64) -> PackageTx {
    let tx = fixture_tx(COINBIN_MAINNET_SIGNED_HEX);
    let output_value = tx.output[0].value;
    let prevout_value = output_value
        .checked_add(Amount::from_sat(fee_sat))
        .expect("test fee stays inside MAX_MONEY");
    let estimate = fee(&tx, &[Some(prevout_value)]).expect("one prevout per input");
    let FeeEstimate::Exact(exact) = estimate else {
        panic!("a fully supplied prevout list yields an exact fee");
    };
    PackageTx {
        fee: exact,
        vsize: NonZeroU64::new(u64::try_from(tx.vsize()).expect("vsize fits u64"))
            .expect("a parsed transaction has positive vsize"),
    }
}

#[test]
fn effective_rate_pools_every_member() {
    // Child 1000 sats / 250 vbytes + parent 1000 sats / 750 vbytes: the
    // package rate is 2000/1000 = 2 sat/vbyte exactly, floor and ceil
    // alike (exact rational, no rounding).
    let package = Package::ChildPaysParents {
        child: tx_of(1_000, 250),
        parents: vec![tx_of(1_000, 750)],
    };
    let rate = effective_fee_rate(&package).expect("valid package");
    assert_eq!(rate.sat_per_vbyte_floor(), 2);
    assert_eq!(rate.sat_per_vbyte_ceil(), 2);
    assert_eq!(rate.satoshis(), 2_000);
    assert_eq!(rate.virtual_bytes(), 1_000);
}

#[test]
fn effective_rate_rounds_only_in_the_named_accessors() {
    // 2001 sats over 1000 vbytes keeps the exact rational: floor 2, ceil 3.
    let package = Package::ChildPaysParents {
        child: tx_of(1_001, 250),
        parents: vec![tx_of(1_000, 750)],
    };
    let rate = effective_fee_rate(&package).expect("valid package");
    assert_eq!(rate.sat_per_vbyte_floor(), 2);
    assert_eq!(rate.sat_per_vbyte_ceil(), 3);
}

#[test]
fn empty_side_is_an_error() {
    let child_only = Package::ChildPaysParents {
        child: tx_of(1_000, 250),
        parents: Vec::new(),
    };
    assert_eq!(
        effective_fee_rate(&child_only),
        Err(PackageError::EmptySide)
    );
    let parent_only = Package::ParentPaidByChildren {
        parent: tx_of(1_000, 750),
        children: Vec::new(),
    };
    assert_eq!(
        lift_requirement(&parent_only, 1),
        Err(PackageError::EmptySide)
    );
}

#[test]
fn already_at_target_needs_no_added_fee() {
    // Parent fee 2000/750 vbytes plus a zero-fee child of 250 vbytes:
    // at a target of 1 sat/vbyte the requirement is 1000 sats and the
    // package already pays 2000.
    let package = Package::ChildPaysParents {
        child: tx_of(0, 250),
        parents: vec![tx_of(2_000, 750)],
    };
    assert_eq!(
        lift_requirement(&package, 1),
        Ok(LiftRequirement::AlreadyAtTarget)
    );
}

#[test]
fn requires_the_exact_satoshis() {
    // Parent fee 500/750 vbytes plus a zero-fee child of 250 vbytes at a
    // target of 2 sat/vbyte: required = 2 * 1000 - 500 = 1500.
    let package = Package::ChildPaysParents {
        child: tx_of(0, 250),
        parents: vec![tx_of(500, 750)],
    };
    assert_eq!(
        lift_requirement(&package, 2),
        Ok(LiftRequirement::Requires {
            additional_fee_sat: 1_500
        })
    );
}

#[test]
fn parent_paid_by_children_shape_answers_the_same_math() {
    // The same three transactions seen from the parent's side: the pooled
    // math is identical, only the sponsor naming changes.
    let package = Package::ParentPaidByChildren {
        parent: tx_of(500, 750),
        children: vec![tx_of(0, 100), tx_of(0, 150)],
    };
    // Required = 2 * (750 + 100 + 150) - 500 = 1500.
    assert_eq!(
        lift_requirement(&package, 2),
        Ok(LiftRequirement::Requires {
            additional_fee_sat: 1_500
        })
    );
}

#[test]
fn requirement_roundtrip_reaches_the_target() {
    // Adding exactly the required satoshis to the child's fee reaches the
    // target; adding one satoshi less does not (minimality).
    let package = Package::ChildPaysParents {
        child: tx_of(0, 250),
        parents: vec![tx_of(500, 750)],
    };
    let LiftRequirement::Requires { additional_fee_sat } =
        lift_requirement(&package, 2).expect("valid package")
    else {
        panic!("the fixed case requires a lift");
    };
    let lifted = Package::ChildPaysParents {
        child: tx_of(
            u64::try_from(additional_fee_sat).expect("test fee fits u64"),
            250,
        ),
        parents: vec![tx_of(500, 750)],
    };
    assert_eq!(
        lift_requirement(&lifted, 2),
        Ok(LiftRequirement::AlreadyAtTarget)
    );
    let one_short = Package::ChildPaysParents {
        child: tx_of(
            u64::try_from(additional_fee_sat - 1).expect("test fee fits u64"),
            250,
        ),
        parents: vec![tx_of(500, 750)],
    };
    // One satoshi short leaves exactly one satoshi to pay:
    // 2 * 1000 - (500 + 1499) = 1.
    assert_eq!(
        lift_requirement(&one_short, 2),
        Ok(LiftRequirement::Requires {
            additional_fee_sat: 1
        })
    );
}

#[test]
fn engine_derived_member_feeds_the_rate() {
    // The fixture member's fee is the shared fee seam's exact result and
    // its vsize is the engine's; the package rate over it must equal the
    // manual division of those same engine-derived numbers.
    let member = fixture_member(100_000);
    let package = Package::ChildPaysParents {
        child: member,
        parents: vec![tx_of(0, 1)],
    };
    let rate = effective_fee_rate(&package).expect("valid package");
    let total_fee = u128::from(member.fee.to_sat());
    let total_vsize = u128::from(member.vsize.get()) + 1;
    assert_eq!(u128::from(rate.satoshis()), total_fee);
    assert_eq!(u128::from(rate.virtual_bytes()), total_vsize);
    assert_eq!(
        u128::from(rate.sat_per_vbyte_floor()),
        total_fee / total_vsize
    );
}

#[rstest]
#[trace]
fn randomized_lift_roundtrip_and_minimality(random_seed: u64) {
    // Across random fees, sizes, and targets: adding exactly the required
    // satoshis reaches the target, one satoshi less does not, and the
    // requirement is never negative.
    let mut rng = rng_from(random_seed);
    for _ in 0..64 {
        let package = Package::ChildPaysParents {
            child: tx_of(0, random_range(&mut rng, 1..=1_000u64)),
            parents: vec![tx_of(
                random_u64(&mut rng) % 1_000_000,
                random_range(&mut rng, 1..=1_000u64),
            )],
        };
        let target = random_range(&mut rng, 0..=100u64);
        let requirement = lift_requirement(&package, target).expect("valid package");
        let (fee_sat, vsize) = {
            let rate = effective_fee_rate(&package).expect("valid package");
            (
                u128::from(rate.satoshis()),
                u128::from(rate.virtual_bytes()),
            )
        };
        match requirement {
            LiftRequirement::AlreadyAtTarget => {
                assert!(u128::from(target) * vsize <= fee_sat);
            }
            LiftRequirement::Requires { additional_fee_sat } => {
                assert!(additional_fee_sat >= 1);
                assert_eq!(u128::from(target) * vsize, fee_sat + additional_fee_sat);
            }
        }
    }
}

#[rstest]
#[trace]
fn randomized_effective_rate_matches_manual_rational(random_seed: u64) {
    // The pooled rate's floor/ceil must equal the manual integer division
    // of the summed fees over the summed vbytes.
    let mut rng = rng_from(random_seed);
    for _ in 0..64 {
        let parent_count = random_range(&mut rng, 1..=4usize);
        let package = Package::ChildPaysParents {
            child: tx_of(
                random_u64(&mut rng) % 1_000_000,
                random_range(&mut rng, 1..=1_000u64),
            ),
            parents: (0..parent_count)
                .map(|_| {
                    tx_of(
                        random_u64(&mut rng) % 1_000_000,
                        random_range(&mut rng, 1..=1_000u64),
                    )
                })
                .collect(),
        };
        let mut fee_sat = 0u128;
        let mut vsize = 0u128;
        for member in package_members(&package) {
            fee_sat += u128::from(member.fee.to_sat());
            vsize += u128::from(member.vsize.get());
        }
        let rate = effective_fee_rate(&package).expect("valid package");
        assert_eq!(u128::from(rate.sat_per_vbyte_floor()), fee_sat / vsize);
        // The engine FeeRate's ceil of zero is zero; the (n - 1) / d + 1
        // form is for positive fees.
        let expected_ceil = if fee_sat == 0 {
            0
        } else {
            (fee_sat - 1) / vsize + 1
        };
        assert_eq!(u128::from(rate.sat_per_vbyte_ceil()), expected_ceil);
    }
}

/// The package's members, for the test's manual sum. Duplicates the
/// production traversal on purpose: the test must not reuse the code it
/// checks.
fn package_members(package: &Package) -> Vec<&PackageTx> {
    match package {
        Package::ChildPaysParents { child, parents } => {
            let mut all = vec![child];
            all.extend(parents.iter());
            all
        }
        Package::ParentPaidByChildren { parent, children } => {
            let mut all = vec![parent];
            all.extend(children.iter());
            all
        }
    }
}
