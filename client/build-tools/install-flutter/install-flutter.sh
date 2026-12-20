#!/bin/bash
# Thin shim. Real logic lives next door in install_flutter.py.
set -euo pipefail
SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
PYTHON=$(which python3 || which python)
exec "$PYTHON" "$SCRIPT_DIR/install_flutter.py" "$@"
