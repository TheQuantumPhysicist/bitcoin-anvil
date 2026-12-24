//! The inspection-report shapes (DESIGN.md D-2-4, D-2-5): every
//! capability's result renders as heading, status badge, labeled
//! reference rows, expandable evidence, and a four-layer verdict.
//! These types ARE that shape; the UI renders them generically, and
//! the per-capability modules build them in Rust -- no verdict logic
//! ever runs in JavaScript (D-1-2).

use serde::{Deserialize, Serialize};

/// One capability's rendered result: the whole D-2-4 report in one
/// value, sats exact (D-1-5), verdicts already formed (D-1-1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectionReport {
    /// The report heading (what was inspected).
    pub heading: String,
    /// Status badge: the decoded/verified/unknown/rejected distinction
    /// (D-2-5), plus the label the badge shows.
    pub badge: Badge,
    /// Labeled reference rows, in reading order.
    pub rows: Vec<Row>,
    /// Expandable evidence groups (byte layouts, scripts, coverage).
    pub evidence: Vec<EvidenceGroup>,
    /// The four-layer verdict (D-2-5).
    pub verdict: Verdict,
}

/// The badge's kind: the distinction D-2-5 requires. An absent check
/// is `unknown`, never silently `verified`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BadgeKind {
    /// The artifact decoded successfully (facts only, no claims).
    Decoded,
    /// A check ran and passed (verified, with what was checked named
    /// in the verdict).
    Verified,
    /// A check could not run: information is missing.
    Unknown,
    /// The artifact was rejected (malformed, nonstandard, or failing).
    Rejected,
    /// An informational outcome that is neither a computed check nor a
    /// failure: the action had nothing to act on (the fill when every
    /// input already carries its details). Calm treatment by contract:
    /// never the alarming error styling.
    Info,
}

/// A status badge: kind plus the label the badge shows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Badge {
    pub kind: BadgeKind,
    pub label: String,
}

impl Badge {
    /// Builds a badge from a kind and static label.
    pub fn new(kind: BadgeKind, label: impl Into<String>) -> Self {
        Self {
            kind,
            label: label.into(),
        }
    }
}

/// How a row's value renders. Money is always `sats` (integer); `btc`
/// is a labeled conversion rendered beside it, never instead (D-1-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RowValue {
    Text,
    Hex,
    Asm,
    Address,
    Sats,
    Number,
}

/// One labeled reference row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Row {
    pub label: String,
    pub value: String,
    pub kind: RowValue,
}

impl Row {
    /// Builds a text row.
    pub fn text(label: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            value: value.into(),
            kind: RowValue::Text,
        }
    }

    /// Builds a hex row (monospaced, copyable).
    pub fn hex(label: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            value: value.into(),
            kind: RowValue::Hex,
        }
    }

    /// Builds an asm row.
    pub fn asm(label: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            value: value.into(),
            kind: RowValue::Asm,
        }
    }

    /// Builds an address row.
    pub fn address(label: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            value: value.into(),
            kind: RowValue::Address,
        }
    }

    /// Builds an integer-sats money row; `btc` is the labeled
    /// conversion shown beside it.
    pub fn sats(label: impl Into<String>, value_sat: u64) -> Self {
        Self {
            label: label.into(),
            value: value_sat.to_string(),
            kind: RowValue::Sats,
        }
    }

    /// Builds a plain number row.
    pub fn number(label: impl Into<String>, value: u64) -> Self {
        Self {
            label: label.into(),
            value: value.to_string(),
            kind: RowValue::Number,
        }
    }
}

/// One expandable evidence group: a label plus its rows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceGroup {
    pub label: String,
    pub rows: Vec<Row>,
}

impl EvidenceGroup {
    /// Builds an evidence group from a label and its rows.
    pub fn new(label: impl Into<String>, rows: Vec<Row>) -> Self {
        Self {
            label: label.into(),
            rows,
        }
    }
}

/// The four-layer verdict (D-2-5): Conclusion / Reason / Evidence /
/// Next action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Verdict {
    /// What the result IS, in one sentence.
    pub conclusion: String,
    /// Why that conclusion holds.
    pub reason: String,
    /// The specific facts behind it (row labels, coverage, failures).
    pub evidence: Vec<String>,
    /// What to do next (the cross-linked action or the fix).
    pub next_action: String,
}
