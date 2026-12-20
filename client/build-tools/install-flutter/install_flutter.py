#!/usr/bin/env python3
"""Download + verify the pinned Flutter SDK for this host (Linux x64, or
macOS on Apple silicon or Intel) into the shared machine-wide cache at
~/.cache/anvil/flutter-sdk.

Idempotent: re-running after a successful install just prints the
current Flutter version. Bumping FLUTTER_VERSION is deliberate;
re-run ./do_checks.sh after the bump.

There is NO Linux arm64 SDK: Flutter publishes no arm64 Linux archive in
any channel (verified against releases_linux.json; see README.md). On an
aarch64 Linux host this script exits with that finding instead of
improvising a broken toolchain.
"""

import hashlib
import json
import lzma
import os
import platform
import shutil
import subprocess
import sys
import tarfile
import urllib.request
from pathlib import Path


# Pinned Flutter stable. Bump deliberately + re-run ./do_checks.sh.
FLUTTER_VERSION = "3.50.3"

# Flutter publishes one manifest and one archive per host platform: a
# .tar.xz for Linux x64, a .zip per CPU for macOS. The archive file names
# are fixed by Flutter's release layout; the sha256 comes from the manifest
# entry for exactly that archive. Linux arm64 has no SDK archive in any
# channel.
_HOSTS = {
    ("linux", "x86_64"): ("linux", f"flutter_linux_{FLUTTER_VERSION}-stable.tar.xz"),
    ("darwin", "arm64"): ("macos", f"flutter_macos_arm64_{FLUTTER_VERSION}-stable.zip"),
    ("darwin", "x86_64"): ("macos", f"flutter_macos_{FLUTTER_VERSION}-stable.zip"),
}
_RELEASES = "https://storage.googleapis.com/flutter_infra_release/releases"
HOST = (sys.platform, platform.machine())
SUPPORTED = HOST in _HOSTS
# An unsupported host still imports (main() refuses it with a message);
# the names below then describe the Linux archive.
_OS, TARBALL = _HOSTS.get(HOST, _HOSTS[("linux", "x86_64")])
MANIFEST_URL = f"{_RELEASES}/releases_{_OS}.json"
ARCHIVE = f"stable/{_OS}/{TARBALL}"
DOWNLOAD_URL = f"{_RELEASES}/{ARCHIVE}"

# - ANVIL_FLUTTER_INSTALL_DIR lets callers redirect the SDK to a stable,
#   explicit path. do_checks.sh resolves the SDK through the same default
#   expression.
# - When unset, the default is the shared machine-wide SDK at
#   $HOME/.cache/anvil/flutter-sdk, deliberately OUTSIDE every target/:
#   a git worktree's target/ is a symlink into mbx's self-pruning cache
#   (~/.cache/mbx/targets/v1/*), so an SDK installed there was deleted by
#   the mbx GC mid-gate, and every gate then re-downloaded + re-unpacked
#   the full SDK.
_override = os.environ.get("ANVIL_FLUTTER_INSTALL_DIR")
if _override:
    INSTALL_DIR = Path(_override)
    TARGET_DIR = INSTALL_DIR.parent
else:
    TARGET_DIR = Path.home() / ".cache" / "anvil"
    INSTALL_DIR = TARGET_DIR / "flutter-sdk"

# Flutter writes .flutter, .pub-cache, telemetry under $HOME. Pin to a
# HOME beside the SDK (outside the real $HOME and outside every target/)
# so a fresh clone never pollutes the user's actual home directory.
FLUTTER_HOME = TARGET_DIR / ".home"


def resolve_manifest() -> tuple[str, str | None]:
    """Return (sha256 of this host's pinned archive, latest stable version)."""
    try:
        fp = urllib.request.urlopen(MANIFEST_URL)
        manifest = json.load(fp)
        fp.close()
    except (OSError, json.JSONDecodeError) as e:
        sys.exit(f"Flutter manifest fetch/parse failed for {MANIFEST_URL}: {e}")

    latest_hash = manifest.get("current_release", {}).get("stable")
    latest_version: str | None = None
    expected: str | None = None
    releases = manifest.get("releases")
    if releases is None:
        # A malformed remote manifest is an error MESSAGE naming the
        # manifest, never a raw KeyError traceback (same form as the
        # missing-pin exit below).
        sys.exit(f"malformed release manifest at {MANIFEST_URL}: no 'releases' list")
    for r in releases:
        if r.get("hash") == latest_hash:
            latest_version = r.get("version")
        # The macOS manifest lists one archive per CPU for each version, so
        # the pinned entry is the one naming this host's archive. Entries
        # without an archive field (older manifests, test fixtures) match on
        # version alone.
        if (
            r.get("channel") == "stable"
            and r.get("version") == FLUTTER_VERSION
            and r.get("archive", ARCHIVE) == ARCHIVE
        ):
            expected = r["sha256"]

    if expected is None:
        sys.exit(f"no stable release matching {FLUTTER_VERSION} ({ARCHIVE}) in manifest")
    return expected, latest_version


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fp:
        for chunk in iter(lambda: fp.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def extract_and_relocate(tarball_path: Path, install_dir: Path) -> None:
    # - The Flutter tarball always unpacks a top-level `flutter/` dir into
    #   the parent of install_dir.
    # - The default install dir is named `flutter-sdk`, so on default
    #   installs the unpacked dir is a sibling, not the target; shutil.move
    #   renames it into place.
    # - The no-move case (the unpacked dir already equals install_dir) only
    #   happens with a legacy override whose basename is `flutter`.
    stage_parent = install_dir.parent
    # - extractall merges into the stale tree, smuggling its junk into the
    #   fresh install; if install_dir already exists the move nests the
    #   tree wrongly or errors.
    # - Ownership: the staging slot is our own extractall target; a foreign
    #   user dir named flutter beside an override install dir is out of scope.
    stale = stage_parent / "flutter"
    purge_stale = stale.exists() and stale != install_dir
    try:
        if purge_stale:
            shutil.rmtree(stale)
        if tarball_path.suffix == ".zip":
            _unzip(tarball_path, stage_parent)
        else:
            tar = tarfile.open(tarball_path, "r:xz")
            # filter="data" rejects absolute names, parent traversal, and
            # special files: the checksum pin proves WHOSE tarball this is;
            # the filter proves WHAT it may touch on disk.
            tar.extractall(stage_parent, filter="data")
            tar.close()
    except (
        tarfile.TarError,
        OSError,
        shutil.Error,
        EOFError,
        lzma.LZMAError,
        subprocess.CalledProcessError,
    ) as e:
        # - A truncated stream EOFErrors from the lzma layer, a corrupt one
        #   raises LZMAError; both surface only after extractall has built
        #   part of the staging tree.
        # - Clear the staging slot so the refused install leaves no partial
        #   tree behind. The legacy same-name install IS the staging slot:
        #   its pre-existing tree must survive a failed extract.
        if stale != install_dir:
            shutil.rmtree(stale, ignore_errors=True)
        sys.exit(f"Extraction of {TARBALL} into {stage_parent} failed: {e}")
    extracted = stage_parent / "flutter"
    if extracted != install_dir:
        try:
            shutil.move(str(extracted), str(install_dir))
        except (OSError, shutil.Error) as e:
            sys.exit(f"Relocation of the extracted Flutter tree into {install_dir} failed: {e}")


def _unzip(zip_path: Path, dest: Path) -> None:
    """Unpack the macOS SDK zip with the system unzip.

    Python's zipfile drops both the executable bits and the symlinks the
    SDK depends on (bin/flutter, the Dart SDK, the framework bundles);
    Flutter's own install docs use unzip. unzip refuses absolute names and
    parent traversal, the same guard tarfile's "data" filter gives the
    Linux archive.
    """
    subprocess.run(["unzip", "-q", str(zip_path), "-d", str(dest)], check=True)


def run_flutter_version() -> None:
    env = {**os.environ, "HOME": str(FLUTTER_HOME)}
    subprocess.run([str(INSTALL_DIR / "bin" / "flutter"), "--version"], env=env, check=True)


def main() -> None:
    if not SUPPORTED:
        hosts = ", ".join(f"{os_name}/{cpu}" for os_name, cpu in _HOSTS)
        sys.exit(
            f"No Flutter SDK archive for {HOST[0]}/{HOST[1]}: Flutter publishes no "
            f"Linux arm64 release in any channel (verified against "
            f"releases_linux.json). Supported hosts: {hosts}. Build the app on a "
            f"supported host or via an x86_64 emulator; the bridge crate itself "
            f"needs no Flutter (see client/README.md)."
        )

    FLUTTER_HOME.mkdir(parents=True, exist_ok=True)

    if (INSTALL_DIR / "bin" / "flutter").is_file():
        print(f"Flutter already installed at {INSTALL_DIR}")
        run_flutter_version()
        return

    # Shared home for the SDK (plus staging room for the tarball),
    # created fresh here; never inside any target/.
    TARGET_DIR.mkdir(parents=True, exist_ok=True)
    tarball_path = TARGET_DIR / TARBALL

    print("Fetching release manifest...")
    expected_sha256, latest_stable = resolve_manifest()

    if latest_stable and latest_stable != FLUTTER_VERSION:
        print()
        print(f"  Notice: pinned Flutter {FLUTTER_VERSION}; latest stable is {latest_stable}.")
        print("  Update FLUTTER_VERSION in install_flutter.py when ready.")
        print()

    print(f"Downloading Flutter {FLUTTER_VERSION}...")
    urllib.request.urlretrieve(DOWNLOAD_URL, tarball_path)

    print("Verifying checksum...")
    actual = sha256_of(tarball_path)
    if actual != expected_sha256:
        sys.exit(f"Checksum mismatch for {TARBALL}: expected {expected_sha256}, got {actual}")

    print("Extracting...")
    extract_and_relocate(tarball_path, INSTALL_DIR)
    tarball_path.unlink()

    print(f"Done. Flutter installed at {INSTALL_DIR}")
    run_flutter_version()


if __name__ == "__main__":
    main()
