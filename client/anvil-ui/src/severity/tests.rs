//! The severity mapping's tests: every badge kind lands on its
//! documented severity, every severity's class set names its role and
//! severity, and no two severities share a class set in any role.

use super::{BadgeKind, Severity};
use strum::IntoEnumIterator;

/// Every severity's class sets name their role plus the severity's
/// own name (strum's lowercase Display), so a new variant must join
/// the enum with all three class sets resolvable.
#[test]
fn every_severity_names_its_role_and_severity() {
    for severity in Severity::iter() {
        let name = severity.to_string();
        assert_eq!(
            severity.surface_classes(),
            format!("sev-surface sev-{name}"),
        );
        assert_eq!(severity.strip_classes(), format!("sev-strip sev-{name}"));
        assert_eq!(severity.badge_classes(), format!("sev-badge sev-{name}"));
    }
}

/// The D-2-5 kind -> severity table, every kind listed.
#[test]
fn every_badge_kind_maps_to_its_documented_severity() {
    assert_eq!(Severity::from(BadgeKind::Rejected), Severity::Error);
    assert_eq!(Severity::from(BadgeKind::Unknown), Severity::Warning);
    assert_eq!(Severity::from(BadgeKind::Decoded), Severity::Info);
    assert_eq!(Severity::from(BadgeKind::Info), Severity::Info);
    assert_eq!(Severity::from(BadgeKind::Verified), Severity::Success);
}

/// No two severities share a class set in any role: the surface, the
/// strip, and the badge are clearly distinct per severity.
#[test]
fn no_two_severities_share_a_class_set() {
    for a in Severity::iter() {
        for b in Severity::iter() {
            if a == b {
                continue;
            }
            assert_ne!(
                a.surface_classes(),
                b.surface_classes(),
                "{a:?} and {b:?} share a surface class set"
            );
            assert_ne!(
                a.strip_classes(),
                b.strip_classes(),
                "{a:?} and {b:?} share a strip class set"
            );
            assert_ne!(
                a.badge_classes(),
                b.badge_classes(),
                "{a:?} and {b:?} share a badge class set"
            );
        }
    }
}

/// Each class set is exactly the role class plus the severity class:
/// no third class rides along to smear the grammar.
#[test]
fn every_class_set_is_role_plus_severity_only() {
    for severity in Severity::iter() {
        for classes in [
            severity.surface_classes(),
            severity.strip_classes(),
            severity.badge_classes(),
        ] {
            assert_eq!(
                classes.split_ascii_whitespace().count(),
                2,
                "{classes:?} carries extra classes"
            );
        }
    }
}
