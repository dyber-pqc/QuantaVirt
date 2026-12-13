#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
#
# Build the QuantaVirt fuzz harnesses.
#
#   tests/fuzz/build.sh            libFuzzer + ASan + UBSan (needs clang)
#   tests/fuzz/build.sh standalone  plain driver, any C compiler (CC=gcc)
#
# Output: build-fuzz/fuzz_<name>
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT="${OUT:-$ROOT/build-fuzz}"
MODE="${1:-libfuzzer}"
mkdir -p "$OUT"

INC=(-I"$ROOT/boot/include" -I"$ROOT/hypervisor/include" -I"$ROOT/devices" -I"$ROOT")
COMMON=(-std=gnu11 -g -O1 -DQUANTAVIRT_TEST -DQUANTAVIRT_FUZZ -fno-omit-frame-pointer)

if [ "$MODE" = "standalone" ]; then
    CC="${CC:-cc}"
    FLAGS=("${COMMON[@]}")
    DRIVER=("$ROOT/tests/fuzz/standalone_main.c")
else
    CC="${CC:-clang}"
    FLAGS=("${COMMON[@]}" -fsanitize=fuzzer,address,undefined
           -fno-sanitize-recover=undefined)
    DRIVER=()
fi

VIRTIO_SRCS=(
    "$ROOT/tests/fuzz/fuzz_virtio_devices.c"
    "$ROOT/tests/fuzz/kernel_stubs.c"
    "$ROOT/boot/common/guest_virtio_net.c"
    "$ROOT/boot/common/guest_virtio_blk.c"
    "$ROOT/boot/common/guest_mem_window.c"
    "$ROOT/devices/virtio/virtio_core.c"
    "$ROOT/devices/virtio/virtio_pci.c"
    "$ROOT/devices/bus/pci/pci_core.c"
    "$ROOT/devices/common/pio.c"
)

INSN_SRCS=(
    "$ROOT/tests/fuzz/fuzz_insn_decode.c"
    "$ROOT/boot/common/insn_decode.c"
)

PTWALK_SRCS=(
    "$ROOT/tests/fuzz/fuzz_pt_walk.c"
    "$ROOT/boot/common/guest_pt_walk.c"
    "$ROOT/boot/common/guest_mem_window.c"
)

# AArch64 hypervisor code, on the build host (tests/unit/aarch64_host.h)
A64_EXIT_SRCS=("$ROOT/tests/fuzz/fuzz_aarch64_exit.c")
A64_S2_SRCS=("$ROOT/tests/fuzz/fuzz_aarch64_stage2.c")
A64_VGIC_SRCS=("$ROOT/tests/fuzz/fuzz_aarch64_vgic.c")

echo "[fuzz] $MODE build with $CC -> $OUT"
"$CC" "${FLAGS[@]}" "${INC[@]}" "${VIRTIO_SRCS[@]}" "${DRIVER[@]}" -o "$OUT/fuzz_virtio_devices"
"$CC" "${FLAGS[@]}" "${INC[@]}" "${INSN_SRCS[@]}" "${DRIVER[@]}" -o "$OUT/fuzz_insn_decode"
"$CC" "${FLAGS[@]}" "${INC[@]}" "${PTWALK_SRCS[@]}" "${DRIVER[@]}" -o "$OUT/fuzz_pt_walk"
"$CC" "${FLAGS[@]}" "${A64_EXIT_SRCS[@]}" "${DRIVER[@]}" -o "$OUT/fuzz_aarch64_exit"
"$CC" "${FLAGS[@]}" "${A64_S2_SRCS[@]}" "${DRIVER[@]}" -o "$OUT/fuzz_aarch64_stage2"
"$CC" "${FLAGS[@]}" "${A64_VGIC_SRCS[@]}" "${DRIVER[@]}" -o "$OUT/fuzz_aarch64_vgic"
echo "[fuzz] built: fuzz_virtio_devices fuzz_insn_decode fuzz_pt_walk fuzz_aarch64_exit fuzz_aarch64_stage2 fuzz_aarch64_vgic"
