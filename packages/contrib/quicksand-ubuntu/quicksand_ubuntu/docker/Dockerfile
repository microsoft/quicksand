# Quicksand Ubuntu 24.04 Pristine Image
#
# Standard Ubuntu 24.04 rootfs booted with the shared quicksand-kernel package.
# No guest kernel, init system, or guest agent is installed here.

FROM ubuntu:24.04

ARG DEBIAN_FRONTEND=noninteractive

RUN apt-get update --error-on=any && apt-get install -y --no-install-recommends \
        iproute2 iputils-ping \
        sudo curl ca-certificates \
        cifs-utils e2fsprogs \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' ca-certificates)" ge 20260816ubuntu0.24.04.1 \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/* /tmp/* /var/tmp/*

# Create quicksand user with passwordless sudo
RUN useradd -m -s /bin/bash -G sudo quicksand
COPY quicksand-sudoers /etc/sudoers.d/quicksand
RUN chmod 440 /etc/sudoers.d/quicksand
