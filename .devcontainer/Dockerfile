FROM mcr.microsoft.com/devcontainers/base:ubuntu-24.04

ARG XRAY_VERSION=v26.11.9
ARG CLOUDFLARED_VERSION=2026.12.1

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        cron \
        curl \
        iproute2 \
        iptables \
        jq \
        nginx \
        openssh-client \
        openssl \
        openvpn \
        procps \
        python3 \
        shellcheck \
        unzip \
    && rm -rf /var/lib/apt/lists/* \
    && case "$(dpkg --print-architecture)" in \
        amd64) CLOUDFLARED_ARCH=amd64 ;; \
        arm64) CLOUDFLARED_ARCH=arm64 ;; \
        *) echo "unsupported architecture for cloudflared" >&2; exit 1 ;; \
    esac \
    && curl -fsSL -o /tmp/cloudflared \
        "https://github.com/cloudflare/cloudflared/releases/download/${CLOUDFLARED_VERSION}/cloudflared-linux-${CLOUDFLARED_ARCH}" \
    && install -m 0755 /tmp/cloudflared /usr/local/bin/cloudflared \
    && rm -f /tmp/cloudflared \
    && curl -fsSL -o /tmp/xray.zip \
        "https://github.com/XTLS/Xray-core/releases/download/${XRAY_VERSION}/Xray-linux-64.zip" \
    && mkdir -p /usr/local/share/xray /usr/local/etc/xray \
    && unzip -q /tmp/xray.zip -d /usr/local/share/xray \
    && install -m 0755 /usr/local/share/xray/xray /usr/local/bin/xray \
    && rm -rf /tmp/xray.zip /usr/local/share/xray

RUN mkdir -p /var/lib/vpn-slots && chmod 700 /var/lib/vpn-slots
