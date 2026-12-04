# Quicksand Ubuntu 24.04 Image
#
# Standard Ubuntu 24.04 rootfs booted with the shared quicksand-kernel package.
# No guest kernel, init system, or guest agent is installed here.

FROM ubuntu:24.04

ARG DEBIAN_FRONTEND=noninteractive

RUN apt-get update --error-on=any && apt-get install -y --no-install-recommends \
        iproute2 iputils-ping \
        curl ca-certificates \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' ca-certificates)" ge 20260816ubuntu0.24.04.1 \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/* /tmp/* /var/tmp/*
