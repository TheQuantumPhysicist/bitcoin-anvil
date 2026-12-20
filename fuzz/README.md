# Fuzz targets

libFuzzer targets over every parser in this workspace that accepts untrusted
input (spec section 19, "Fuzz testing"). One target per parser surface; each
calls the library parse API and discards the result.

This directory is its own cargo workspace. It is deliberately not a member of
the root workspace: cargo-fuzz requires the fuzzer crate separate from the
library workspace, so the root `panic = "abort"` profile never applies here
(libFuzzer needs unwinding to turn library panics into crashes).

## Requirements

- Nightly toolchain (cargo-fuzz builds with `-Zsanitizer=address`).
- cargo-fuzz (`cargo install cargo-fuzz`).

## Running

From this directory (`fuzz/`):

    export PATH="$HOME/.cargo/bin:$PATH"
    cargo +nightly fuzz build
    cargo +nightly fuzz run <target> -- -runs=200 -max_total_time=30

Targets and the library surface each exercises:

| Target           | Surface under test |
|------------------|--------------------|
| `tx_decode`      | `anvil_core::decode`, `anvil_core::decode_hex` (raw wire bytes and hex strings) |
| `psbt_parse`     | `anvil_psbt::parse_wire`, `anvil_psbt::parse_base64`, `anvil_psbt::parse_hex` |
| `script_decode`  | `anvil_script::disassemble`, `anvil_script::to_asm_string` |
| `address_decode` | `anvil_keys::address::decode_address` across every `ChainProfile` |
| `pubkey_decode`  | `anvil_keys::pubkey::from_bytes`, `anvil_keys::pubkey::from_hex` |
| `xkey_decode`    | `anvil_keys::bip32::inspect` across every `ChainProfile` |
| `hex_parse`      | `bitcoin::hex::FromHex` (`Vec<u8>` and fixed-array forms, the helpers the crates call) |
| `varint_parse`   | `anvil_core::raw::Cursor::read_varint` (the workspace's only varint reader) |
| `witness_parse`  | `anvil_core::parse_tx` + `anvil_core::structure` (the witness walker is private inside `structure`) |

## What the harnesses assert

- Every input returns as a value. A panic, abort, or libFuzzer OOM in the
  library is a finding: targets never wrap calls in `catch_unwind`.
- Inputs above 4096 bytes are skipped. Larger inputs only benchmark
  allocation growth and raise false "excessive allocation" signals; the
  parsers' own excessive-count rejects are covered by the shape variety below
  the cap.
- Targets do no network access and no filesystem writes; libFuzzer writes its
  own corpus and crash artifacts under this directory only.

## Crash policy

Any crash (panic, abort) is a defect in the owning crate, not noise to
suppress:

- Capture the artifact libFuzzer prints under `artifacts/` and minimize with
  `cargo +nightly fuzz tmin` / `cmin`.
- Add a minimized fixed-input regression test to the owning crate's existing
  tests module, commented `found by cargo-fuzz target <name>`.
- Fix the bug only if it is a trivial bounds fix; otherwise report it and
  leave the crate untouched.
