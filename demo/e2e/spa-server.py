"""Static file server for the e2e SPA, with the cross-origin
isolation headers the wasm bridge's worker pool requires: it ships
the shared wasm memory to web workers, and SharedArrayBuffer transfer
only exists when the page is crossOriginIsolated (COOP + COEP).

Plus two tiny mocks for the e2e network legs, hermetic (no external
network, no real servers):

- A mock Esplora: the page's explorer fetch asks
  GET /mock-esplora/tx/{txid}/hex (same origin, so no CORS
  wrinkle). It serves the driver's PARENT fixture for its own txid
  and 404s every other id; only successful-or-not /tx/.../hex
  requests are counted, and the count is readable at
  /mock-esplora/_count so the driver can assert a drift refusal
  sent nothing.

- A mock node RPC: the Broadcast page's probe and broadcast ask
  POST /mock-node (same origin) with JSON-RPC 2.0 and Basic auth.
  The credentials are anvil / e2e-node-pass; anything else answers
  HTTP 401 like a real node. getblockchaininfo reports chain
  regtest, not syncing; sendrawtransaction accepts the driver's
  CHILD fixture (echoing its txid) and rejects the PARENT fixture
  with a real relay-policy rejection the driver pins verbatim.
"""

import base64
import contextlib
import hashlib
import http.server
import json
import sys
import time

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
DIRECTORY = sys.argv[2] if len(sys.argv) > 2 else "/srv"

# The driver's PARENT fixture (demo/e2e/driver/src/drive.rs): the one
# transaction this mock explorer serves.
PARENT_HEX = (
    "0200000001111111111111111111111111111111111111111111111111111"
    "11111111111110000000000fdffffff01905f010000000000015100000000"
)


def txid_of(raw_hex: str) -> str:
    raw = bytes.fromhex(raw_hex)
    return hashlib.sha256(hashlib.sha256(raw).digest()).digest()[::-1].hex()


PARENT_TXID = txid_of(PARENT_HEX)

# The slow route's stall, long enough for the driver to land an edit
# strictly inside the round.
SLOW_SECONDS = 3

MOCK_REQUESTS = {"count": 0}

# The mock node's RPC credentials and answers (the e2e legs' hermetic
# node; nothing real).
NODE_USER = "anvil"
NODE_PASS = "e2e-node-pass"
NODE_CHAIN = "regtest"
NODE_REJECT_CODE = -27
NODE_REJECT_MESSAGE = "txn-already-in-mempool"

# The dropped-connection switch (the outcome-unknown leg): when
# true, the mock reads the sendrawtransaction request and slams the
# socket without a reply. The driver flips it through the same
# control endpoint that reports the request count.
DROP_AFTER_SEND = False
DROP_AFTER_SEND_KEY = "drop-after-send"


class StaticHandler(http.server.SimpleHTTPRequestHandler):
    """The static files plus the mock Esplora and the mock node."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=DIRECTORY, **kwargs)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/mock-mempool/api/blocks/tip/height":
            self.send_text(200, "201")
            return
        if path.startswith("/mock-esplora-redirect/tx/"):
            self.send_response(302)
            self.send_header("Location", path.replace("-redirect", "", 1))
            self.end_headers()
            return
        if path == "/mock-esplora/_count":
            self.send_text(200, str(MOCK_REQUESTS["count"]))
            return
        if path == "/mock-node/_drop":
            # The outcome-unknown leg's switch: ?on=1 arms the
            # dropped-connection behavior, ?on=0 restores it.
            query = self.path.split("?", 1)[1] if "?" in self.path else ""
            on = query == "on=1"
            globals()["DROP_AFTER_SEND"] = on
            self.send_text(200, f"drop-after-send={'on' if on else 'off'}")
            return
        # The slow twin holds each reply open for a few seconds, so
        # the driver can land an edit INSIDE the fetch round and pin
        # the stale-reply discard.
        for base in ("/mock-esplora", "/mock-esplora-slow"):
            prefix, suffix = f"{base}/tx/", "/hex"
            if path.startswith(prefix) and path.endswith(suffix):
                txid = path[len(prefix) : -len(suffix)]
                MOCK_REQUESTS["count"] += 1
                if base.endswith("-slow"):
                    time.sleep(SLOW_SECONDS)
                if txid == PARENT_TXID:
                    self.send_text(200, PARENT_HEX)
                else:
                    self.send_text(404, f"no transaction {txid}")
                return
        super().do_GET()

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        if path == "/mock-mempool/api/tx":
            if self.headers.get("Authorization") is not None:
                # The client must never attach credentials to a
                # mempool REST push (the instance takes none): a
                # header arriving here is a leak.
                self.send_text(400, "credentials sent")
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                raw_hex = self.rfile.read(length).decode().strip()
                txid = txid_of(raw_hex)
            except (ValueError, UnicodeDecodeError):
                self.send_text(400, "tx decode failed")
                return
            if txid == PARENT_TXID:
                # The duplicate/reject leg: the same fixture the node
                # mock names already-known for.
                self.send_text(400, "sendrawtransaction RPC error: " + NODE_REJECT_MESSAGE)
                return
            self.send_text(200, txid)
            return
        if path == "/mock-mempool-liar/api/tx":
            try:
                length = int(self.headers.get("Content-Length", "0"))
                self.rfile.read(length)
            except ValueError:
                pass
            # A well-formed but WRONG txid: the client must not claim
            # acceptance for a transaction the instance never named.
            self.send_text(200, "0000000000000000000000000000000000000000000000000000000000000000")
            return
        if path != "/mock-node":
            self.send_text(404, "no such mock")
            return
        expected = "Basic " + base64.b64encode(
            f"{NODE_USER}:{NODE_PASS}".encode()
        ).decode()
        if self.headers.get("Authorization") != expected:
            self.send_json(401, {"error": {"code": -1, "message": "unauthorized"}})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            call = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            self.send_json(
                200, {"result": None, "error": {"code": -32700, "message": "Parse error"}}
            )
            return
        call_id = call.get("id") if isinstance(call, dict) else None
        method = call.get("method") if isinstance(call, dict) else None
        if method == "sendrawtransaction" and DROP_AFTER_SEND:
            # The dropped-connection mock: the request FULLY arrives
            # (the read above), then the socket dies with no reply.
            # The client cannot know whether the node processed the
            # send -- the outcome-unknown state.
            self.close_connection = True
            with contextlib.suppress(OSError):
                self.connection.close()
            return
        if method == "getblockchaininfo":
            self.send_json(
                200,
                {
                    "result": {
                        "chain": NODE_CHAIN,
                        "initialblockdownload": False,
                        "blocks": 201,
                    },
                    "error": None,
                    "id": call_id,
                },
            )
            return
        if method == "sendrawtransaction":
            params = call.get("params") or []
            raw_hex = params[0] if isinstance(params, list) and params else ""
            try:
                txid = txid_of(raw_hex)
            except ValueError:
                self.send_json(
                    200,
                    {
                        "result": None,
                        "error": {
                            "code": -22,
                            "message": "tx decode failed",
                        },
                        "id": call_id,
                    },
                )
                return
            if txid == PARENT_TXID:
                self.send_json(
                    200,
                    {
                        "result": None,
                        "error": {
                            "code": NODE_REJECT_CODE,
                            "message": NODE_REJECT_MESSAGE,
                        },
                        "id": call_id,
                    },
                )
            else:
                self.send_json(200, {"result": txid, "error": None, "id": call_id})
            return
        self.send_json(
            200,
            {"result": None, "error": {"code": -32601, "message": "Method not found"}, "id": call_id},
        )

    def send_json(self, status: int, body: dict) -> None:
        self.send_text(status, json.dumps(body))

    def send_text(self, status: int, body: str) -> None:
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def end_headers(self):
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Embedder-Policy", "require-corp")
        super().end_headers()


main_server = http.server.ThreadingHTTPServer(("", PORT), StaticHandler)
main_server.daemon_threads = True
main_server.serve_forever()
