#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
#
# Build the Linux guest for the QuantaVirt AArch64 Linux boot test: a
# small arm64 kernel (hypervisor/arch/aarch64/test/linux/kernel.config on
# top of allnoconfig) with the test's /init built into its initramfs.
#
#   scripts/testing/aarch64-linux-guest.sh <out dir>
#
# Writes <out dir>/Image (the raw arm64 kernel image) and <out dir>/init.
# The kernel source is a pinned kernel.org release, checked against its
# SHA-256 before use and kept in <out dir>/src between runs.
#
# Environment:
#   CROSS_COMPILE  default aarch64-linux-gnu-
#   JOBS           parallel make jobs (default: nproc)

set -euo pipefail

LINUX_VERSION=6.12.121
LINUX_SHA256=7b2d2012e6ec4014dd5c4762100e110bc48ee03852ca687afde8a21e85d62608

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
GUEST="$ROOT/hypervisor/arch/aarch64/test/linux"
OUT="$(mkdir -p "${1:?usage: $0 <out dir>}" && cd "$1" && pwd)"
CROSS_COMPILE="${CROSS_COMPILE:-aarch64-linux-gnu-}"
JOBS="${JOBS:-$(nproc)}"

# /init: freestanding, static, no libc
"${CROSS_COMPILE}gcc" -O2 -static -nostdlib -ffreestanding -fno-builtin \
    -fno-stack-protector -fno-pie -Wall -Wextra -Werror \
    -o "$OUT/init" "$GUEST/init.c"
echo "built $OUT/init"

SRC="$OUT/src/linux-$LINUX_VERSION"
if [ ! -f "$SRC/Makefile" ]; then
    TARBALL="$OUT/src/linux-$LINUX_VERSION.tar.xz"
    mkdir -p "$OUT/src"
    curl -fsSL --retry 3 -o "$TARBALL" \
        "https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-$LINUX_VERSION.tar.xz"
    echo "$LINUX_SHA256  $TARBALL" | sha256sum -c -
    tar -C "$OUT/src" -xf "$TARBALL"
    rm -f "$TARBALL"
fi

sed "s#INIT_BINARY#$OUT/init#" "$GUEST/initramfs.list" > "$OUT/initramfs.list"
sed "s#^CONFIG_INITRAMFS_SOURCE=.*#CONFIG_INITRAMFS_SOURCE=\"$OUT/initramfs.list\"#" \
    "$GUEST/kernel.config" > "$OUT/kernel.config"

KMAKE=(make -C "$SRC" ARCH=arm64 CROSS_COMPILE="$CROSS_COMPILE" -j"$JOBS")
KCONFIG_ALLCONFIG="$OUT/kernel.config" "${KMAKE[@]}" allnoconfig >/dev/null

# Every option the fragment turns on must have survived dependency
# resolution: a dropped one (a renamed symbol, a missing dependency) would
# otherwise surface only as a guest that does not boot.
missing=0
while IFS= read -r line; do
    case "$line" in
    CONFIG_*=y | CONFIG_*=\"*\" | CONFIG_*=[0-9-]*)
        if ! grep -qxF "$line" "$SRC/.config"; then
            echo "kernel config: $line did not stick" >&2
            missing=1
        fi
        ;;
    esac
done < "$OUT/kernel.config"
[ "$missing" -eq 0 ] || exit 1

"${KMAKE[@]}" Image
cp "$SRC/arch/arm64/boot/Image" "$OUT/Image"
ls -l "$OUT/Image"
