#!/bin/bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
#
# Build the signing tools, sign the kernel in BUILD_DIR into a test ISO, and
# boot it under QEMU (emulated SVM), showing the serial console.
#
#   sign_and_boot.sh [BUILD_DIR] [SECRET_KEY]
#
# The kernel must have been built to trust the matching public key:
#   cmake -B build-kernel -DBUILD_KERNEL=ON -DQV_BOOT_PUBKEY=/path/boot_pk.bin
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BUILD_DIR="${1:-$ROOT_DIR/build-kernel}"
KEY="${2:-$ROOT_DIR/keys/boot_sk.bin}"

[ -f "$KEY" ] || { echo "No secret key at $KEY (make one: tools/pqc-sign/pqc-keygen --output-dir DIR)"; exit 1; }
make -C "$ROOT_DIR/tools/pqc-sign"
QV_SIGN_KEY="$KEY" bash "$ROOT_DIR/scripts/testing/create-test-iso.sh" "$BUILD_DIR"

timeout 30 qemu-system-x86_64 -machine q35 -cpu qemu64,+svm,+npt,+rdrand -m 256M \
    -cdrom "$BUILD_DIR/quantavirt.iso" -serial stdio -display none -no-reboot || true
