//! The severity visual grammar: ONE pure mapping from a severity to
//! the class set every renderer paints with. Surfaces (verdict
//! boxes), page strips, and badges each get their own class set per
//! severity; the stylesheet owns the look those classes carry. No
//! renderer writes a severity class string itself: a new badge kind
//! or severity must pass the exhaustive matches here, and the class
//! sets are pinned by test so two severities can never share a look.

use anvil_wasm::report::BadgeKind;

/// The four severities the grammar renders. Every badge kind and
/// every page-level notice maps onto exactly one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, strum::Display, strum::EnumIter)]
#[strum(serialize_all = "lowercase")]
pub enum Severity {
    /// A rejection or failure: the loud red containment box.
    Error,
    /// A caution: stale results, a standing risk. Amber, medium.
    Warning,
    /// A quiet disclosure: facts, notes, teaching. The marginal note.
    Info,
    /// A passed check or completed action: the green confirmation.
    Success,
}

impl Severity {
    /// The class set of a full surface (the verdict box and any
    /// tinted containment): tinted background, severity rail, the
    /// severity's heading and body colors.
    pub const fn surface_classes(self) -> &'static str {
        match self {
            Severity::Error => "sev-surface sev-error",
            Severity::Warning => "sev-surface sev-warning",
            Severity::Info => "sev-surface sev-info",
            Severity::Success => "sev-surface sev-success",
        }
    }

    /// The class set of a page-level strip (glyph + label + one
    /// line): transparent background, the severity rail only, no box.
    pub const fn strip_classes(self) -> &'static str {
        match self {
            Severity::Error => "sev-strip sev-error",
            Severity::Warning => "sev-strip sev-warning",
            Severity::Info => "sev-strip sev-info",
            Severity::Success => "sev-strip sev-success",
        }
    }

    /// The class set of the status badge: solid chips for the loud
    /// severities, an outline chip for info, the dark confirmation
    /// chip for success.
    pub const fn badge_classes(self) -> &'static str {
        match self {
            Severity::Error => "sev-badge sev-error",
            Severity::Warning => "sev-badge sev-warning",
            Severity::Info => "sev-badge sev-info",
            Severity::Success => "sev-badge sev-success",
        }
    }
}

impl From<BadgeKind> for Severity {
    /// The D-2-5 distinction maps one badge kind to one severity: a
    /// rejection is the error surface, a check that could not run is
    /// the warning, bare facts and nothing-to-do outcomes are the
    /// quiet info note, a passed check is the confirmation. A new
    /// badge kind must decide its severity here.
    fn from(kind: BadgeKind) -> Self {
        match kind {
            BadgeKind::Rejected => Severity::Error,
            BadgeKind::Unknown => Severity::Warning,
            BadgeKind::Decoded | BadgeKind::Info => Severity::Info,
            BadgeKind::Verified => Severity::Success,
        }
    }
}

#[cfg(test)]
mod tests;
