Anvil UI, self-hosted copy.

Serve the copy with Apache httpd (podman or docker):

    podman run --rm -p 8000:8080 \
      -v "$(pwd)/dist:/usr/local/apache2/htdocs:ro" \
      -v "$(pwd)/httpd.conf:/usr/local/apache2/conf/httpd.conf:ro" \
      docker.io/library/httpd:alpine

Then open http://127.0.0.1:8000

The config adds the wasm type and the two headers the app requires
(Cross-Origin-Opener-Policy / Cross-Origin-Embedder-Policy), and
listens on 8080. Nothing leaves the machine: the app is static
files, runs in the browser, and no telemetry exists.
