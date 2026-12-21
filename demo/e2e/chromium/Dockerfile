# Headless Chromium for the anvil-ui e2e, the FerroFolio way: Chromium
# comes FROM this image (Debian's `chromium` package), never a host
# install. The CDP endpoint stays on the container's network interface
# and the pod publishes it to the host loopback only; the driver on the
# host connects over the published port.
FROM docker.io/library/debian:bookworm-slim

RUN apt-get update \
 && apt-get install --no-install-recommends -y \
        chromium ca-certificates curl \
 && rm -rf /var/lib/apt/lists/*

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
