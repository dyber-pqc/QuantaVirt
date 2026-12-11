#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
#
# QuantaVirt AArch64 boot test: boot the EL2 test image under QEMU
# (TCG, virt machine with EL2 and a GICv3) and look for the pass marker
# on the serial console.
#
#   scripts/testing/aarch64-boot-test.sh [qv_test.elf]
#
# Build the image first: make -C hypervisor/arch/aarch64 test
#
# Environment:
#   QEMU      qemu-system-aarch64 binary (default: from PATH)
#   QV_CPU    CPU model (default: cortex-a72)
#   QV_IOMMU  smmuv3: add QEMU's SMMUv3 and the edu PCI device, and run
#             the SMMU passthrough test (test/qv_test_smmu.c) too
#   TIMEOUT   seconds before the run counts as hung (default: 120)
#
# Exit status: 0 on the pass marker, 1 on the fail marker, a hang or
# anything else.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ELF="${1:-$ROOT/hypervisor/arch/aarch64/build/qv_test.elf}"
QEMU="${QEMU:-qemu-system-aarch64}"
QV_CPU="${QV_CPU:-cortex-a72}"
TIMEOUT="${TIMEOUT:-120}"

PASS="QV-AARCH64-BOOT-TEST: PASS"
FAIL="QV-AARCH64-BOOT-TEST: FAIL"

if [ ! -f "$ELF" ]; then
    echo "no test image at $ELF (make -C hypervisor/arch/aarch64 test)" >&2
    exit 1
fi

MACHINE="virt,virtualization=on,gic-version=3"
EXTRA=(-nic none)
if [ "${QV_IOMMU:-}" = "smmuv3" ]; then
    # SMMUv3 with stage 2 in front of PCIe, the edu DMA test device, and
    # the flag word that tells the image to run its SMMU test
    # (test/qv_test.h: QV_SMMU_FLAG_ADDR/VALUE). highmem=off puts the
    # PCIe ECAM at 0x3f000000, where the test looks for it.
    MACHINE="$MACHINE,iommu=smmuv3,highmem=off"
    EXTRA+=(-global arm-smmuv3.stage=2 -device edu
            -device loader,addr=0x4FFFF000,data=0x554D4D53,data-len=4)
fi

LOG="$(mktemp)"
trap 'rm -f "$LOG"' EXIT

echo "booting $ELF ($QEMU -M $MACHINE -cpu $QV_CPU)"
set +e
timeout --foreground "$TIMEOUT" "$QEMU" \
    -M "$MACHINE" -cpu "$QV_CPU" -m 256M -smp 1 \
    -nographic -monitor none -serial stdio -no-reboot \
    -kernel "$ELF" "${EXTRA[@]}" 2>&1 | tee "$LOG"
status=${PIPESTATUS[0]}
set -e

if grep -qF "$PASS" "$LOG"; then
    if [ "${QV_IOMMU:-}" = "smmuv3" ] && ! grep -qF "SMMUv3 + edu DMA" "$LOG"; then
        echo "aarch64 boot test: the SMMUv3 test did not run" >&2
        exit 1
    fi
    echo "aarch64 boot test passed"
    exit 0
fi
if grep -qF "$FAIL" "$LOG"; then
    echo "aarch64 boot test FAILED" >&2
elif [ "$status" -eq 124 ]; then
    echo "aarch64 boot test hung (no marker after ${TIMEOUT}s)" >&2
else
    echo "aarch64 boot test: QEMU exited ($status) without a marker" >&2
fi
exit 1
