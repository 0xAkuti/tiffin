# syntax=docker/dockerfile:1.7
# SPDX-License-Identifier: Apache-2.0
# Pinned builder for xous-core (dabao target). Used by tools/xous-build.
# Pins: see docs/BUILD.md. Update all three together.
FROM rust:1.98.1-slim-trixie@sha256:4cd829461bd5c4d511c32e269da9cb8929223b666519d8004e35fc8d1d771ab7

# git: image signing derives the version with `git describe`.
RUN apt-get update \
 && apt-get install -y --no-install-recommends unzip git \
 && rm -rf /var/lib/apt/lists/*

# Loader and baremetal crates build for the stock bare-metal target.
RUN rustup target add riscv32imac-unknown-none-elf

# Xous std sysroot for riscv32imac-unknown-xous-elf, from betrusted-io/rust.
# The release tag must match rustc's x.y.z.
ADD --checksum=sha256:e33e056f8d2d8d7d7d86fdb960f82efa29208556f13f387138567824eca8055a \
    https://github.com/betrusted-io/rust/releases/download/1.98.1.2/riscv32imac-unknown-xous_1.98.1.zip \
    /tmp/xous-sysroot.zip
RUN unzip -q /tmp/xous-sysroot.zip -d "$(rustc --print sysroot)" && rm /tmp/xous-sysroot.zip

ARG UID=1000
ARG GID=1000
RUN groupadd -g ${GID} builder && useradd -m -u ${UID} -g ${GID} builder \
 && mkdir -p /home/builder/.cargo && chown builder:builder /home/builder/.cargo
ENV CARGO_HOME=/home/builder/.cargo
ENV PATH=/usr/local/cargo/bin:${PATH}
USER builder
WORKDIR /work
