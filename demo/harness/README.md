# demo/harness - the Coinbin-vs-Anvil comparison run

What this is: the runnable side-by-side comparison at the project's
termination condition. It executes Coinbin's OWN vendored library
(`demo/fixtures/coinbin/`, the committed captured subset) and the REAL
`anvil` binary on the SAME inputs from `demo/fixtures/**`, capability by
capability, and produces the verdict table:

- `report.md` - the verdict table (capability x case x verdict x evidence),
  findings listed first, the MORE column (what Anvil offers beyond Coinbin),
  and the live command-surface introspection.
- `report.json` - the same run machine-readable, with every case's exit
  codes and parsed outputs attached.

Verdict classes per case: `MATCH`, `DOCUMENTED-DEVIATION` (the tools differ
exactly where a documented deviation says they must; the registry in
compare.js names the parity-matrix row), `ANVIL-ONLY`, `COINBIN-ONLY`,
`MISMATCH` (undocumented disagreement: a harness FAILURE), `COINBIN-DRIFT`
(the vendored library no longer reproduces the committed fixture).

Run:

```sh
./demo/harness/run.sh
```

The script builds the binary with `cargo build --locked -p anvil-cli`,
then runs `compare.js` (node, zero npm dependencies, no network).

Exit code: 0 iff zero undocumented mismatches and zero fixture drift.

Relationship to other components: `demo/fixtures/` is the immutable
comparison substrate (34 captured Coinbin cases, provenance per case) and is
never modified by the harness; `TRACKS.md` (Feature parity status) is where the verdicts
land as `harness-verified` annotations; `README.md Test` section 7
describes the differential-testing doctrine this harness executes.

Not part of Anvil: this directory is demo tooling, not a workspace crate,
and Coinbin's vendored JS is never a dependency of any Anvil crate.
