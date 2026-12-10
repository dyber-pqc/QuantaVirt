#!/usr/bin/env bash
# ===========================================================================
# Build the binaries that go into the .deb/.rpm against an old glibc.
# Copyright (c) 2024 Dyber, Inc.
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
#
# Usage (needs Docker):
#   bash packaging/linux/build-binaries.sh
#   bash packaging/linux/build-packages.sh dist/packages
#
# A binary needs at least the glibc it was linked against. Built on the CI
# host (Ubuntu 24.04, glibc 2.39) the packages would not install on RHEL 9
# (2.34), Debian 12 (2.36) or Ubuntu 22.04 (2.35). This builds them in
# AlmaLinux 8 (glibc 2.28), so they run on RHEL/Alma/Rocky 8+, Debian 10+
# and Ubuntu 20.04+. The Rust toolchain comes from rust-toolchain.toml, as
# on the host. The results replace target/release/{quantacenterd,
# quantavirt-agent,quantavirt}; build-packages.sh packages those.
# ===========================================================================
set -euo pipefail

# almalinux:8.10, pinned by digest.
IMAGE="almalinux@sha256:768bedc30fe0a536adb0a65d2eddb7caad364e514fbddd0ae9e026975f590342"
BINS=(quantacenterd quantavirt-agent quantavirt)

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
command -v docker >/dev/null 2>&1 || { echo "::error::docker is required" >&2; exit 1; }

# Toolchain, registry and build output stay under target/el8, so a cache of
# target/ covers them and the host's own target/release is not mixed in.
# Create the directories as this user first: on a cold cache Docker would
# create target/ as root and the copy below could not write to it.
mkdir -p target/el8 target/release
docker run --rm -v "$ROOT:/src" -w /src \
    -e CARGO_HOME=/src/target/el8/cargo \
    -e RUSTUP_HOME=/src/target/el8/rustup \
    -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" \
    "$IMAGE" bash -euo pipefail -c '
        dnf -y -q install gcc gcc-c++ make cmake perl-core >/dev/null
        if [ ! -x "$CARGO_HOME/bin/rustup" ]; then
            curl --proto "=https" --tlsv1.2 -sSf https://sh.rustup.rs \
                | sh -s -- -y -q --profile minimal --default-toolchain none --no-modify-path
        fi
        export PATH="$CARGO_HOME/bin:$PATH"
        cargo build --release --locked --target-dir target/el8/build \
            -p quantacenter -p quantavirt-agent -p quantavirt-cli
        chown -R "$HOST_UID:$HOST_GID" target/el8
    '

mkdir -p target/release
for b in "${BINS[@]}"; do
    cp "target/el8/build/release/$b" "target/release/$b"
done

newest="$(for b in "${BINS[@]}"; do
    objdump -T "target/release/$b" | grep -o 'GLIBC_[0-9][0-9.]*' || true
done | sed 's/^GLIBC_//' | sort -u -V | tail -n1)"
echo "Built ${BINS[*]} in AlmaLinux 8; newest glibc symbol needed: ${newest}"
