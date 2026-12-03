# Quicksand Alpine Linux Pristine Image
#
# Standard Alpine Linux rootfs booted with the shared quicksand-kernel package.
# No guest kernel, init system, or guest agent is installed here.

FROM alpine:3.23

RUN apk add --no-cache \
    curl \
    'ca-certificates>=20261020-r0' \
    sudo \
    e2fsprogs-extra

# Create quicksand user with passwordless sudo
RUN adduser -D -s /bin/sh quicksand
COPY quicksand-sudoers /etc/sudoers.d/quicksand
RUN chmod 440 /etc/sudoers.d/quicksand
