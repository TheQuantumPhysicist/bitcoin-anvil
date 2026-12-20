# install-flutter

Downloads and verifies the pinned Flutter stable SDK for this host (Linux
x64, or macOS on Apple silicon or Intel). By default the SDK lands in the
shared machine-wide cache `$HOME/.cache/anvil/flutter-sdk`, so a fresh clone
and CI use the exact same Flutter the rest of the build gate
(`client/do_checks.sh`) expects. The pinned version lives in
`install_flutter.py` (`FLUTTER_VERSION`, currently `3.50.3`); bump it there
deliberately and re-run `client/do_checks.sh`.

## Linux arm64: no SDK exists (pinned finding)

Flutter publishes **no Linux arm64 archive in any channel**: stable, beta,
or master. Verified 2026-02 against the official release manifest
(`releases_linux.json`): the current stable release `3.50.3` ships only
`flutter_linux_3.50.3-stable.tar.xz` (x64), and no version in the manifest's
history names an `arm64` archive. On an aarch64 Linux host:

- `install-flutter.sh` exits with that finding instead of improvising a
  broken toolchain (source-built Flutter is not a substitute here: the
  project pins SDK versions so the generated bridge bindings and the gate
  are reproducible, and an unverified source build pins nothing).
- The bridge crate `anvil-ui-bridge` is pure Rust and does not need the
  Flutter SDK; its gates (`fmt` / `clippy` / `samlinter` / `nextest`) run
  everywhere. Run them with `./client/do_checks.sh rust`.
- The Dart half (`flutter analyze` / `flutter test` / codegen freshness)
  activates on a supported host: Linux x64, macOS (Apple silicon or
  Intel), or an x86_64 container/emulator. The aarch64 Mac target for the
  app runs under Rosetta against the x64 SDK the same way.

## Run

```
./install-flutter.sh
```

`install-flutter.sh` is a thin shim that execs `install_flutter.py` under
the system `python3`. The macOS SDK is a zip; it is unpacked with the system
`unzip`, which keeps the executable bits and symlinks that Python's
`zipfile` would drop.

## Behavior

- Idempotent: if the install dir's `bin/flutter` already exists (shared
  default `$HOME/.cache/anvil/flutter-sdk`), it prints the installed version
  and stops without re-downloading.
- Otherwise it reads the official Flutter release manifest, downloads the
  pinned tarball, verifies its SHA-256 against the manifest entry (a
  mismatch aborts), extracts it into place, and prints `flutter --version`.
- Flutter's own `$HOME` state (`.flutter`, `.pub-cache`, telemetry) is
  pinned to a `.home` beside the SDK (`$HOME/.cache/anvil/.home` by
  default) so the install never scatters dotfiles into the home directory
  root.

## Environment

- `ANVIL_FLUTTER_INSTALL_DIR` (optional): absolute path to install the SDK
  into instead of the shared `$HOME/.cache/anvil/flutter-sdk`. Real
  consumer: `client/do_checks.sh` resolves the SDK through the same
  expression (shared path first, override honored). When unset, the shared
  default is used.

## Expected output

On a fresh install: manifest fetch, download, checksum, extract lines,
ending with `Done. Flutter installed at <dir>` and the `flutter --version`
banner. On a re-run: `Flutter already installed at <dir>` and the version
banner. On Linux arm64: the no-arm64-SDK finding described above.
