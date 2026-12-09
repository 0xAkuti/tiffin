# SPDX-License-Identifier: Apache-2.0
# OpenSSH 10.6p2 (the first release with ssh-mldsa44-ed25519 on by default) and the CLI's test
# dependencies, for tests/cli/test_ssh_agent.py's post-quantum tests (docs/ssh.md):
#
#   docker build -t tiffin-openssh:10.6p2 -f docker/openssh.Dockerfile docker
#   docker run --rm -u $(id -u):$(id -g) -v $PWD:/tiffin -w /tiffin tiffin-openssh:10.6p2 \
#     python3 -m unittest tests.cli.test_ssh_agent -v
FROM debian:trixie-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential zlib1g-dev libssl-dev curl ca-certificates \
      python3 python3-cryptography git \
 && rm -rf /var/lib/apt/lists/*

# checksum of the tarball as downloaded on 2026-12-09
ADD --checksum=sha256:9ae44872090cf2f06b3cf9ff147e7f16f309671340763ed2f99248398ae29d5b \
    https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/openssh-10.6p2.tar.gz /tmp/openssh.tar.gz
RUN cd /tmp && tar xzf openssh.tar.gz && cd openssh-10.6p2 \
 && ./configure --prefix=/usr/local --sysconfdir=/etc/ssh --without-pam \
 && make -j"$(nproc)" && make install-nokeys \
 && cd / && rm -rf /tmp/openssh*

# a user with the host user's uid, so the live tests can reach the bridge with the host's ~/.ssh:
#   docker run --rm --network host -u $(id -u):$(id -g) -v $PWD:/tiffin -v ~/.ssh:/home/tester/.ssh:ro \
#     -e TIFFIN_LIVE=1 -w /tiffin tiffin-openssh:10.6p2 python3 -m unittest tests.cli.test_ssh_agent -v
ARG UID=1000
ARG GID=1000
RUN groupadd -g ${GID} tester && useradd -m -u ${UID} -g ${GID} -s /bin/sh tester
