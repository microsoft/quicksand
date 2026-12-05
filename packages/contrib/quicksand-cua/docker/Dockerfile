# syntax=docker/dockerfile:1
# Quicksand CUA (Computer Use Agent) Pristine Image
#
# Ubuntu 24.04 rootfs with Python 3.12, uv, Playwright, Chromium, Xvfb,
# x11vnc, and noVNC. Booted with quicksand-kernel; /etc/quicksand/boot starts
# Xvfb, x11vnc, Chromium, and noVNC at VM boot.
# Note: keep base Ubuntu/Python security pins in sync with quicksand-ubuntu and quicksand-agent.

FROM ubuntu:24.04

ARG DEBIAN_FRONTEND=noninteractive

RUN apt-get update --error-on=any && apt-get install -y --no-install-recommends \
        iproute2 iputils-ping \
        sudo curl ca-certificates \
        python3 build-essential xz-utils \
        xvfb x11vnc xauth fonts-liberation fonts-noto-color-emoji \
        novnc websockify socat rsync findutils file \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' ca-certificates)" ge 20260816ubuntu0.24.04.1 \
    && useradd -m -s /bin/bash -G sudo quicksand \
    && echo "quicksand ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/quicksand \
    && chmod 440 /etc/sudoers.d/quicksand \
    && curl -LsSf https://astral.sh/uv/0.13.4/install.sh -o /tmp/uv-install.sh \
    && UV_INSTALL_DIR=/usr/local/bin sh /tmp/uv-install.sh \
    && rm /tmp/uv-install.sh

RUN --mount=type=secret,id=python_indexes \
    if [ -f /run/secrets/python_indexes ]; then . /run/secrets/python_indexes; fi \
    && /usr/local/bin/uv venv /opt/python --python 3.12 --seed \
    && /usr/local/bin/uv pip install --python /opt/python/bin/python \
        'pip>=26.2.2' 'certifi>=2026.10.19' \
    && /opt/python/bin/pip install --no-cache-dir \
        'certifi>=2026.10.19' requests 'pyyaml>=6.0' 'ddgs>=9.11.2' 'markitdown[all]>=0.1.5' \
        playwright 'flake8==7.1.1' \
    && /opt/python/bin/python3 -c \
        'from pathlib import Path; import playwright; (Path(playwright.__file__).parent / "driver" / "node").unlink()' \
    && rm -rf /root/.cache/pip /root/.cache/uv /tmp/*

RUN find /opt/python/bin -maxdepth 1 \( -type f -o -type l \) -executable \
        -exec ln -sf {} /usr/local/bin/ \; \
    && mkdir -p /usr/lib/python3/dist-packages \
    && echo /opt/python/lib/python3.12/site-packages \
        > /usr/lib/python3/dist-packages/quicksand-venv.pth \
    && printf 'export VIRTUAL_ENV=/opt/python\nexport PATH=/opt/python/bin:$PATH\n' \
        > /etc/profile.d/python-venv.sh \
    && case "$(uname -m)" in \
        x86_64) arch=x64; checksum=6c172a9ab6718f7b801fb5a7bd486af2ee5e32758086a04b84fcce2aa77095e6 ;; \
        aarch64) arch=arm64; checksum=dbabf7a1cbf947e6059ffad2c27b80041db97dea1e553b62afdee7f13fca336e ;; \
        *) echo "Unsupported architecture for Playwright Node runtime" >&2; exit 1 ;; \
       esac \
    && archive="node-v24.22.1-linux-${arch}" \
    && curl -LsSf "https://nodejs.org/dist/v24.22.1/${archive}.tar.xz" -o /tmp/playwright-node.tar.xz \
    && printf '%s  %s\n' "$checksum" /tmp/playwright-node.tar.xz | sha256sum --check - \
    && mkdir -p /opt/playwright-node \
    && tar -xJf /tmp/playwright-node.tar.xz -C /opt/playwright-node --strip-components=1 --no-same-owner \
        "${archive}/bin/node" "${archive}/LICENSE" \
    && rm /tmp/playwright-node.tar.xz \
    && PLAYWRIGHT_BROWSERS_PATH=/opt/playwright \
        PLAYWRIGHT_NODEJS_PATH=/opt/playwright-node/bin/node \
        /opt/python/bin/python3 -m playwright install --with-deps chromium \
    && CHROMIUM=$(find /opt/playwright -name chrome -type f | head -1) \
    && ln -sf "$CHROMIUM" /usr/local/bin/chromium \
    && printf 'export PLAYWRIGHT_BROWSERS_PATH=/opt/playwright\nexport PLAYWRIGHT_NODEJS_PATH=/opt/playwright-node/bin/node\nexport DISPLAY=:0\n' \
        > /etc/profile.d/playwright.sh \
    && /opt/python/bin/python3 -c 'import playwright; print("playwright OK")' \
    && which Xvfb && which x11vnc && test -x /usr/local/bin/chromium \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/* /root/.cache/ms-playwright /tmp/* \
    && rm -rf /opt/playwright/chromium_headless_shell-* \
    && rm -f /usr/lib/*/libvulkan_*.so* /usr/lib/*/libnode.so*

# Staged at build time by scripts/ci/build_oci_image.py via browser_trust (not checked into docker/).
COPY quicksand-ca-distrust.json /etc/opt/chrome_for_testing/policies/managed/quicksand-ca-distrust.json
COPY boot /etc/quicksand/boot
RUN chmod 0644 /etc/opt/chrome_for_testing/policies/managed/quicksand-ca-distrust.json \
    && chmod 0755 /etc/quicksand/boot

ENV VIRTUAL_ENV=/opt/python \
    PATH=/opt/python/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    PLAYWRIGHT_BROWSERS_PATH=/opt/playwright \
    PLAYWRIGHT_NODEJS_PATH=/opt/playwright-node/bin/node \
    DISPLAY=:0

LABEL io.quicksand.min-disk-size-mb="10240"
