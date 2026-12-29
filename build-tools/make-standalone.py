#!/usr/bin/env python3
"""Build the standalone distribution: one HTML file that runs from a
double-click.

The trunk build emits dist/ (index.html + the stylesheet, the
wasm-bindgen loader, the .wasm). Browsers refuse module scripts and
wasm fetches from file:// origins, so a copied folder does not work
from a double-click; a single file with every asset inlined does:
nothing is fetched, so a file origin has nothing to block.

Usage: make-standalone.py <dist-dir> <output.html>
       make-standalone.py <dist-dir>            (writes dist/anvil.html)

Everything is stdlib; the wasm rides as one base64 literal, the
loader rides inline as a classic script (no imports, no top-level
await), the stylesheet rides inline. The script verifies the result
carries no external references and prints the path with its sha256.
"""

import base64
import hashlib
import re
import sys
from pathlib import Path


def fail(msg: str):
    print(f"make-standalone.py: {msg}", file=sys.stderr)
    sys.exit(1)


def main() -> None:
    if len(sys.argv) not in (2, 3):
        fail("usage: make-standalone.py <dist-dir> [output.html]")
    dist = Path(sys.argv[1]).resolve()
    out = Path(sys.argv[2]).resolve() if len(sys.argv) == 3 else dist / "anvil.html"
    index = dist / "index.html"
    if not index.is_file():
        fail(f"no index.html in {dist} (build the site with trunk first)")

    html = index.read_text(encoding="utf-8")

    # (1) The stylesheet: the link tag becomes an inline style block.
    css_links = re.findall(
        r'<link rel="stylesheet" href="/([^"]+\.css)"[^>]*>', html
    )
    if len(css_links) != 1:
        fail(f"expected exactly one stylesheet link, found {len(css_links)}")
    css = (dist / css_links[0]).read_text(encoding="utf-8")
    html = re.sub(
        r'<link rel="stylesheet" href="/[^"]+\.css"[^>]*>',
        lambda _: "<style>\n" + css + "\n</style>",
        html,
        count=1,
    )

    # (2) The wasm-bindgen loader: the import statement leaves, the
    # exported functions stay as plain declarations, and the
    # loader's URL fallback (import.meta.url) is rewritten to a
    # classic-script-safe expression (the path is dead: the wasm
    # rides as bytes and initSync consumes them directly).
    # Trunk's preload links die on a file origin (nothing to fetch);
    # they leave with the references they preload.
    html = re.sub(r'<link rel="(?:module)?preload"[^>]*>\n?', "", html)
    js_path = dist / re.search(r"import init, \* as bindings from '/([^']+)';", html).group(1)
    glue = js_path.read_text(encoding="utf-8")
    exported = re.findall(
        r"^export (?:async )?function (\w+)", glue, flags=re.MULTILINE
    )
    glue = re.sub(r"^export (async function|function)", r"\1", glue, flags=re.MULTILINE)
    glue = re.sub(r"^export \{[^}]*\};\n?", "", glue, flags=re.MULTILINE)
    glue = glue.replace("import.meta.url", "document.baseURI")

    # (3) The wasm: one base64 literal, instantiated synchronously
    # from bytes (no fetch, no streaming, nothing for a file origin
    # to refuse).
    wasm_path = dist / re.search(r"module_or_path: '/([^']+\.wasm)'", html).group(1)
    wasm_b64 = base64.b64encode(wasm_path.read_bytes()).decode("ascii")
    prelude = (
        f'const WASM_BYTES = Uint8Array.from(atob("{wasm_b64}"), (c) => c.charCodeAt(0));\n'
        f"const bindings = {{ {', '.join(sorted(set(exported)))} }};\n"
    )
    body = re.search(r'<script type="module">(.*?)</script>', html, flags=re.DOTALL).group(1)
    body = re.sub(r"^import init, \* as bindings from '[^']+';\n", "", body, flags=re.MULTILINE)
    # The glue carries its own module-level `wasm` holder (the
    # finalize step assigns it); the boot body's duplicate
    # declaration would collide once both live in one scope.
    body = re.sub(r"^\s*let wasm;\n", "", body, flags=re.MULTILINE)
    body = body.replace(
        "wasm = await init({ module_or_path: '/" + wasm_path.name + "' });",
        "wasm = initSync({ module: new WebAssembly.Module(WASM_BYTES) });",
    )
    if "await " in body:
        fail("the boot body still awaits after the rewrite; a classic script cannot top-level-await")

    # (4) The module tag becomes a classic script placed at the END
    # of the body, before the boot glue: the module was deferred (it
    # ran after the DOM parsed), and a classic script only sees the
    # app's elements if it runs there too. An error catcher runs
    # BEFORE it: a boot failure surfaces its own reason on the
    # curtain (the boot glue's later listeners keep covering the
    # rest).
    catcher = (
        "<script>\n"
        + "window.__bootNote = function (m) { var r = document.getElementById('boot-fail-reason'); if (r && m && !r.textContent) r.textContent = String(m); };\n"
        + "window.addEventListener('error', function (e) { window.__bootNote(e && e.message); });\n"
        + "window.addEventListener('unhandledrejection', function (e) { window.__bootNote(e && e.reason ? String(e.reason) : ''); });\n"
        + "</script>"
    )
    script = (
        catcher
        + "\n<script>\n"
        + "(() => {\n"
        + glue
        + prelude
        + body
        + "\n})();\n"
        + "</script>"
    )
    html = re.sub(r'<script type="module">.*?</script>', "", html, count=1, flags=re.DOTALL)
    html = html.replace(
        "<script>\n  // The boot glue:",
        script + "\n<script>\n  // The boot glue:",
        1,
    )

    # (5) The result must carry no external references: a file origin
    # gets nothing else.
    stray = re.findall(r'(?:src|href)="/(?!anvil\.html)[^"]+"', html)
    if stray:
        fail(f"the standalone still references external assets: {stray[:5]}")
    for needle in ('<script type="module"', 'href="/anvil-ui', 'src="/anvil-ui'):
        if needle in html:
            fail(f"the standalone carries {needle!r}")

    out.write_text(html, encoding="utf-8")
    digest = hashlib.sha256(out.read_bytes()).hexdigest()
    print(f"{out} ({out.stat().st_size} bytes, sha256 {digest})")


if __name__ == "__main__":
    main()
