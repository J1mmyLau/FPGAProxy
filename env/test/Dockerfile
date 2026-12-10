# Test image: builder + network tools + third-party proxy servers for the end-to-end tests:
#   shadowsocks-rust (ssserver: AEAD + 2022 ciphers) and sing-box (vmess, socks5, http inbounds).
# Build:  docker build -t fpga-linux-test env/test
# Hosts without GitHub access: put sing-box-<ver>-linux-amd64.tar.gz in the build context.
FROM fpga-linux-builder:latest
USER root
RUN apt-get update && apt-get install -y --no-install-recommends nftables iproute2 curl iputils-ping gdb \
    && rm -rf /var/lib/apt/lists/*
ARG SSRUST=1.25.0
RUN curl -fsSL "https://github.com/shadowsocks/shadowsocks-rust/releases/download/v${SSRUST}/shadowsocks-v${SSRUST}.x86_64-unknown-linux-musl.tar.xz" \
    | tar -xJ -C /usr/local/bin ssserver sslocal && ssserver --version
ARG SINGBOX=1.12.12
COPY . /tmp/ctx/
RUN set -e; f=/tmp/ctx/sing-box-${SINGBOX}-linux-amd64.tar.gz; \
    [ -f "$f" ] || curl -fsSL -o "$f" "https://github.com/SagerNet/sing-box/releases/download/v${SINGBOX}/sing-box-${SINGBOX}-linux-amd64.tar.gz"; \
    tar -xzf "$f" -C /tmp && install -m 755 /tmp/sing-box-${SINGBOX}-linux-amd64/sing-box /usr/local/bin/ \
    && rm -rf /tmp/ctx /tmp/sing-box-* && sing-box version | head -1
ENTRYPOINT []
