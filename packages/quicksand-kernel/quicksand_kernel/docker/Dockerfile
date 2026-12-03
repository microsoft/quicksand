# quicksand-kernel: Linux kernel + initramfs for booting any container image.
#
# Built by hatch_build.py:
#   docker build --platform linux/<arch> --build-arg IMAGE_ARCH=<arch> -o <dir> .
#
# The initramfs holds quicksand-init (PID 1), the guest agent, and the kernel
# modules quicksand needs. The kernel is Alpine's linux-virt build. Nothing
# from the user's root filesystem is required at boot.

ARG ALPINE_VERSION=3.23

# ---- Stage 1: static init + agent (musl) ------------------------------------
FROM rust:alpine AS builder
RUN apk add --no-cache musl-dev
WORKDIR /build
# Agent source (with src/bin/quicksand-init.rs) is copied in by hatch_build.py.
COPY agent/Cargo.toml agent/Cargo.lock* ./
COPY agent/src ./src
RUN cargo build --release --bins \
    && strip target/release/quicksand-guest-agent target/release/quicksand-init

# ---- Stage 2: kernel + modules + assembly -----------------------------------
FROM alpine:${ALPINE_VERSION} AS kernel
ARG ALPINE_VERSION=3.23
RUN apk add --no-cache linux-virt e2fsprogs python3 cpio spdx-licenses-text
WORKDIR /work
COPY --from=builder /build/target/release/quicksand-init ./init
COPY --from=builder /build/target/release/quicksand-guest-agent ./quicksand-guest-agent
COPY assemble_initramfs.py ./
ARG IMAGE_ARCH
RUN python3 assemble_initramfs.py "$IMAGE_ARCH" "$ALPINE_VERSION"

# ---- Stage 3: export --------------------------------------------------------
FROM scratch
COPY --from=kernel /out/ /
