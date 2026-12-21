# DESIGN

Project-specific conventions for the SHAPE of the product: the UI architecture,
the wasm/JS boundary, money and secret rendering, and the UI's texture.

- These are DESIGN conventions, not runtime invariants. A break costs clarity,
  trust, or safety-margin, not correctness.
- Code and tests win. On mismatch, fix this file and report it.
- Concise by design. Each point stays tight. No prose, no history.

## UI architecture

### D-1-1 - The UI computes in Rust, compiled to wasm
- Rule: the UI is static HTML + CSS + a Rust wasm module (wasm-bindgen, served
  by Trunk as a fully static `dist/`). All parsing, money math, hex handling,
  signing, and verdict formation run in the wasm module over the SAME engine
  crates the CLI uses. No Flutter, no Dart, no bridge codegen.

### D-1-2 - JavaScript is glue only
- Rule: JS owns event listeners and element handles. It owns no parsing, no
  state, no money handling, no hex, no verdict logic. The wasm layer builds and
  wires the DOM itself (the sam-qr-tool pattern); a parse or a calculation
  found in JS is a defect, the same class as logic-in-Dart was.

### D-1-3 - The UI surface is static and offline
- Rule: the built UI is a static file tree. Any static file server serves it;
  no backend, no telemetry, no network beyond the user's own configured node.
  The wasm module never fetches or transmits secret material.

### D-1-4 - A UI feature is earned by a CLI counterpart
- Rule: the UI's feature set is a subset of the CLI's (UI ⊆ CLI), mapped line
  by line in the client README. A capability ships in the CLI first; the UI
  surface calls the same engine path the CLI command uses.

### D-1-5 - Money is whole sats end to end
- Rule: amounts are integer sats in inputs, wasm types, and rendered output. A
  decimal BTC rendering must be labeled as a conversion of an exact sat amount,
  never the stored or transmitted value.

### D-1-6 - Secret inputs are visibly different and honest
- Rule: WIF/private-key/seed inputs are password-style, with the honesty panel
  (processed locally; not saved by Anvil; the browser, extensions or device may
  still expose the secret; keep your own backup). Autocomplete, spellcheck and
  persistence are disabled; secrets are never logged, echoed, or persisted; no
  safety badge the architecture cannot back.

## UI texture

### D-2-1 - Every capability is visible; nothing hides in Advanced
- Rule: all pages are in permanent navigation at once. Core workflows are never
  tucked behind expandable "Advanced" menus or exploratory clicking.

### D-2-2 - The chain profile is always visible and always matters
- Rule: the chain-profile selector sits in the header on every page. Changing
  it invalidates dependent results (re-verify before use).

### D-2-3 - Every input teaches
- Rule: every input carries a helper sentence stating what to enter, in the
  imperative voice ("Enter the raw transaction, redeem script, pubkey or WIF
  key…").

### D-2-4 - Results are inspection reports
- Rule: a result renders as heading → status badge → labeled reference rows →
  expandable evidence → verdict. Computed facts (fee, size) render as read-only
  fields. Raw JSON is never the primary result.

### D-2-5 - Verdicts answer in four layers
- Rule: every verdict states Conclusion / Reason / Evidence / Next action, and
  distinguishes decoded from verified, unknown from rejected, consensus failure
  from relay-policy failure from unavailable information.

### D-2-6 - Errors are sentences that help
- Rule: an error names what failed in plain words, focuses the offending
  field, preserves the entered data, and offers the corrective action.

### D-2-7 - One primary button per state
- Rule: each page state exposes exactly one primary action, labeled by its
  consequence ("Broadcast transaction" appears only after an acceptance check).
  The verify → sign → broadcast progression is cross-linked and visible.

### D-2-8 - Pages start empty
- Rule: a form page renders zero rows until the user adds them. No pre-seeded
  example row on load.

### D-2-9 - Form state survives a refresh; secrets never do
- Rule: each page's non-secret form state persists across reloads (localStorage
  or equivalent), restored on load and invalidated by a chain-profile change.
  Secret inputs are NEVER persisted — D-1-6's honesty panel promises it; the
  persistence layer must exclude them structurally, not by convention.

### D-2-10 - One shared row pattern
- Rule: repeatable row groups (inputs, outputs, keys, stack items) use ONE
  shared component: identical button styling, identical placement (the remove
  control at the row's end, one add control under the group), identical
  behavior. A row pattern that differs between two groups is a defect.
