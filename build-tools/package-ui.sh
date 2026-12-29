#!/bin/bash

# Package the wasm UI as a zippable, locally-runnable bundle: build the
# release site with trunk (wasm32-unknown-unknown), assemble
# build-tools/out/anvil-ui-<version>-<date>/ -- the built dist/, a
# patched httpd.conf for apache (the apache-conf.sh derivation),
# run instructions (README-selfhost.txt), and
# SHA256SUMS over the package contents -- then zip the folder with
# python's zipfile module (no `zip` binary dependency) and print the
# zip path plus its sha256. Digests use python hashlib so the script
# needs only bash + python3 + trunk, on any OS bash runs on.

set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
REPO_DIR=$(cd "$SCRIPT_DIR/.." && pwd)
UI_DIR="$REPO_DIR/client/anvil-ui"
OUT_DIR="$SCRIPT_DIR/out"
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' "$REPO_DIR/client/Cargo.toml" | head -n 1)
NAME="anvil-ui-$VERSION-$(date -u +%Y%m%d)"
PKG="$OUT_DIR/$NAME"

fail() { echo "package-ui.sh: $*" >&2; exit 1; }

# The rust toolchain (cargo/trunk) installs to ~/.cargo/bin, which is
# not always on PATH (the client gate is invoked the same way).
[ -d "$HOME/.cargo/bin" ] && PATH="$HOME/.cargo/bin:$PATH"

[ -n "$VERSION" ] || fail "could not read the workspace version from $REPO_DIR/client/Cargo.toml"

# Trunk is the bundler; without it there is no site to package.
command -v trunk >/dev/null 2>&1 || fail "trunk not found on PATH (cargo install trunk)"

# The release build: trunk compiles the anvil-ui bin for
# wasm32-unknown-unknown (trunk's only wasm target here; same
# invocation as the client gate's wasm half) and emits the static
# site into dist/.
(cd "$UI_DIR" && trunk build --release) \
  || fail "trunk build --release failed in $UI_DIR"
[ -f "$UI_DIR/dist/index.html" ] || fail "no dist/index.html after the trunk build at $UI_DIR/dist (build produced no site)"

# Fresh package dir every run: stale residue must never ride along.
rm -rf "$PKG" "$OUT_DIR/$NAME.zip"
mkdir -p "$PKG/dist"

# (a) the built site, copied. The glob skips trunk's dotfile lock.
cp -R "$UI_DIR"/dist/* "$PKG/dist/"

# (b) the httpd.conf the copy runs on: the stock image's own config
# patched by the ONE shared derivation (apache-conf.sh), pulled from
# the same image the run instructions use, and (c) the run
# instructions.
podman run --rm docker.io/library/httpd:alpine \
  cat /usr/local/apache2/conf/httpd.conf > "$PKG/httpd.conf" \
  || fail "could not read the stock httpd.conf from the httpd image"
sh "$SCRIPT_DIR/apache-conf.sh" "$PKG/httpd.conf"
cp "$SCRIPT_DIR/README-selfhost.txt" "$PKG/README.txt"

# (d) SHA256SUMS over the package contents, relative to the package
# root (self-excluded; hashlib so no coreutils dependency).
( cd "$PKG" && python3 - <<'PY'
import hashlib
import os

with open("SHA256SUMS", "w") as out:
    paths = []
    for root, dirs, files in os.walk("."):
        dirs[:] = [d for d in dirs if not d.startswith(".")]
        for f in sorted(files):
            if not f.startswith(".") and f != "SHA256SUMS":
                paths.append(os.path.normpath(os.path.join(root, f)))
    for p in sorted(paths):
        h = hashlib.sha256()
        with open(p, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 16), b""):
                h.update(chunk)
        out.write(f"{h.hexdigest()}  {p}\n")
PY
)

# Zip the folder (rooted at the folder name, so unzipping recreates it).
( cd "$OUT_DIR" && python3 -m zipfile -c "$NAME.zip" "$NAME" )

ZIP="$OUT_DIR/$NAME.zip"
[ -f "$ZIP" ] || fail "zipfile module produced no archive at $ZIP"
ZIP_SHA=$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$ZIP")

echo "package: $PKG"
echo "zip: $ZIP"
echo "zip sha256: $ZIP_SHA"
