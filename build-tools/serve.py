"""Static file server for the Anvil UI release package, with the
cross-origin isolation headers the page's wasm engine requires: the
wasm bridge ships shared memory to web workers, and SharedArrayBuffer
transfer only exists when the page is crossOriginIsolated (COOP + COEP).

Self-contained by design: no imports from any repo, no build paths --
build-tools/package-ui.sh copies this file into the release package,
where it sits beside the built site's dist/ directory.

Usage: python3 serve.py [PORT] [DIRECTORY]
Default port 8000; serves the dist/ directory beside this file.
"""

import http.server
import os
import sys

try:
    PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
except ValueError:
    sys.exit(f"serve.py: {sys.argv[1]!r} is not a port number")
HERE = os.path.dirname(os.path.abspath(__file__))
DIRECTORY = sys.argv[2] if len(sys.argv) > 2 else os.path.join(HERE, "dist")


class IsolatedHandler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=DIRECTORY, **kwargs)

    def end_headers(self):
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Embedder-Policy", "require-corp")
        super().end_headers()


http.server.ThreadingHTTPServer(("", PORT), IsolatedHandler).serve_forever()
