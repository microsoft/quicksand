# syntax=docker/dockerfile:1
# Quicksand Agent Pristine Image
#
# Ubuntu 24.04 rootfs with uv, Python 3.12 venv at /opt/python, build-essential,
# and common Python agent packages. Booted with quicksand-kernel.
# Note: keep base Ubuntu/Python security pins in sync with quicksand-ubuntu and quicksand-cua.

FROM ubuntu:24.04

ARG DEBIAN_FRONTEND=noninteractive

RUN apt-get update --error-on=any && apt-get install -y --no-install-recommends \
        iproute2 iputils-ping \
        sudo curl ca-certificates \
        python3 build-essential \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' ca-certificates)" ge 20260816ubuntu0.24.04.1 \
    && useradd -m -s /bin/bash -G sudo quicksand \
    && echo "quicksand ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/quicksand \
    && chmod 440 /etc/sudoers.d/quicksand \
    && curl -LsSf https://astral.sh/uv/0.13.4/install.sh -o /tmp/uv-install.sh \
    && UV_INSTALL_DIR=/usr/local/bin sh /tmp/uv-install.sh \
    && rm /tmp/uv-install.sh \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/* /tmp/*

RUN --mount=type=secret,id=python_indexes \
    if [ -f /run/secrets/python_indexes ]; then . /run/secrets/python_indexes; fi \
    && /usr/local/bin/uv venv /opt/python --python 3.12 --seed \
    && /usr/local/bin/uv pip install --python /opt/python/bin/python \
        'pip>=26.2.2' 'certifi>=2026.10.19' \
    && /opt/python/bin/pip install --no-cache-dir \
        'certifi>=2026.10.19' requests 'pyyaml>=6.0' 'ddgs>=9.11.2' 'markitdown[all]>=0.1.5' \
    && rm -rf /root/.cache/pip /root/.cache/uv /tmp/*

RUN find /opt/python/bin -maxdepth 1 \( -type f -o -type l \) -executable \
        -exec ln -sf {} /usr/local/bin/ \; \
    && mkdir -p /usr/lib/python3/dist-packages \
    && echo /opt/python/lib/python3.12/site-packages \
        > /usr/lib/python3/dist-packages/quicksand-venv.pth \
    && printf 'export VIRTUAL_ENV=/opt/python\nexport PATH=/opt/python/bin:$PATH\n' \
        > /etc/profile.d/python-venv.sh \
    && /opt/python/bin/python3 -c 'import requests, yaml, ddgs, markitdown; print("OK")'

ENV VIRTUAL_ENV=/opt/python \
    PATH=/opt/python/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

LABEL io.quicksand.min-disk-size-mb="10240"
