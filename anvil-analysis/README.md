# anvil-analysis

Analysis layer for Bitcoin Anvil: BIP 125 replace-by-fee checks, CPFP
package fee arithmetic, and BTC/XBT replay exposure. Pure, offline, keyless,
no I/O: every function takes plain data (parsed transactions, outpoint sets,
fees, sizes, chain profiles) and returns typed verdicts. Depends on:
anvil-chain (profiles and their verified consensus rule data), anvil-core
(fee-rate and OP_RETURN/classification seams), bitcoin (engine types),
thiserror; dev: rstest, randomness, strum.

Library-only: there is no binary here. The `anvil` CLI gains the RBF, CPFP,
and replay commands in their own change, over the public API below.

## What the checks do

- RBF (`check_replacement`): the full BIP 125 replacement check over a
  candidate plus the transactions it replaces. Signal detection covers the
  explicit signal value and the legacy path; the rule set is the BIP's
  (replaced must signal, conflicts non-empty, at most 100 conflicts, strictly
  higher absolute fee, fee-plus-bandwidth rate, no new unconfirmed inputs).
  Verdicts are `RbfVerdict::Allowed` or `Rejected` with one
  `RbfRuleFailure` variant per failed rule, each carrying its own numbers.
- CPFP (`effective_fee_rate`, `lift_requirement`): package fee math over the
  (child, parents) or (parent, children) shape. Integer satoshis over
  integer vbytes; rates are exact rationals via anvil-core's `FeeRate`;
  the lift requirement is the exact satoshi count that reaches a whole-
  sat/vbyte target, with no rounding anywhere.
- Replay (`replay_exposure`): two transactions and their two chain profiles
  in, one report out: the structural verdict (Distinct / SameTx /
  ReplayablePair / Marked), the shared outpoints, how the output lists
  relate, and each side's chain-restriction verdict (`chain_rule_verdict`:
  the XBT profile's verified output-size restriction, 34/83 per the Knots
  reference's CheckOutputSizes). Mark presence is detected through
  anvil-core's replay-mark seam (zero-value OP_RETURN, canonical payload or
  not).

## What the checks never do

- They never claim replay protection on their own: a `Marked` verdict names
  the mark's presence and the XBT restriction verdict names the consensus
  violation that keeps the marked transaction off that chain (verified from
  the pinned reference node's consensus source, DESIGN.md Chain profiles);
  the remaining premise -- that the coin exists on both chains -- is the
  caller's evidence, because input chain-existence is not decodable
  locally. They also never judge relay policy: a Satisfied consensus
  verdict is not a claim that any node relays or mines the transaction.
- They never broadcast, fetch, or connect to anything.
- They never touch private keys or signature material.
- RBF signal detection is direct only: inherited replaceability (an
  unconfirmed child of a signaling transaction) needs mempool ancestry the
  plain-data shape does not carry.

## Running the tests

- `cargo nextest run -p anvil-analysis`
- The randomized tests print their seed on failure (`#[trace]`); they are
  deterministic under the `randomness` crate's ChaCha20 stream.
