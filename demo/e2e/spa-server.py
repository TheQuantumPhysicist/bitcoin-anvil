"""Static file server for the e2e SPA, with the cross-origin
isolation headers the wasm bridge's worker pool requires: it ships
the shared wasm memory to web workers, and SharedArrayBuffer transfer
only exists when the page is crossOriginIsolated (COOP + COEP).
"""

import http.server
import sys

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
DIRECTORY = sys.argv[2] if len(sys.argv) > 2 else "/srv"


class IsolatedHandler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=DIRECTORY, **kwargs)

    def end_headers(self):
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Embedder-Policy", "require-corp")
        super().end_headers()


http.server.ThreadingHTTPServer(("", PORT), IsolatedHandler).serve_forever()
