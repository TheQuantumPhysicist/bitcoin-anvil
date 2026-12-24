//! Analysis layer for Bitcoin Anvil: BIP 125 replaceability, CPFP package
//! fee arithmetic, and cross-chain replay exposure.
//!
//! - Pure and offline: functions over plain data the caller supplies
//!   (transaction bytes parsed by the engine, outpoint sets, fees, sizes,
//!   chain profiles); no I/O, no keys, no network code.
//! - Verdicts are typed enums carrying their own evidence, never bools, so
//!   the CLI renders a decision instead of interrogating one.
//! - Replay verdicts are structural facts plus the profiles' verified
//!   chain-restriction data (`chain_rule_verdict`): a `Marked` verdict
//!   names the mark's presence, the XBT restriction verdict names the
//!   consensus violation that keeps it off the restrictive chain, and a
//!   replay-protection claim additionally needs the caller's evidence that
//!   the coin exists on both chains (DESIGN.md Chain profiles).
#![forbid(unsafe_code)]

mod cpfp;
mod rbf;
mod replay;

pub use cpfp::{
    LiftRequirement, Package, PackageError, PackageTx, effective_fee_rate, lift_requirement,
};
pub use rbf::{
    DEFAULT_INCREMENTAL_RELAY_FEE_SAT_PER_VBYTE, MAX_REPLACED_TRANSACTIONS, RbfInput,
    RbfRuleFailure, RbfTransaction, RbfVerdict, ReplaceabilitySignal, SignalPath,
    check_replacement,
};
pub use replay::{
    AppendedOutput, ChainRuleVerdict, MarkCoverage, OutputsRelation, ReplayExposure, ReplayVerdict,
    chain_rule_verdict, replay_exposure,
};

#[cfg(test)]
mod test_util;
