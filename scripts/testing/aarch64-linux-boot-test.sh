#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
#
# QuantaVirt AArch64 Linux guest boot test: the hypervisor (qv_linux.elf,
# at EL2) boots an arm64 Linux kernel as an SMP guest at EL1, under QEMU
# (TCG; virt machine with EL2 and a GICv3). Passes when the guest's /init
# reports PASS, the hypervisor reports PASS after the guest powered off,
# and the kernel log shows the guest brought every CPU up.
#
#   scripts/testing/aarch64-linux-boot-test.sh <Image> [qv_linux.elf]
#
# Build: make -C hypervisor/arch/aarch64 linux (the runner) and
# scripts/testing/aarch64-linux-guest.sh <dir> (the kernel, <dir>/Image).
#
# Environment:
#   QEMU      qemu-system-aarch64 binary (default: from PATH)
#   QV_CPU    CPU model (default: max)
#   QV_SMP    physical CPUs, one vCPU each (default: 2)
#   TIMEOUT   seconds before the run counts as hung (default: 300)

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
IMAGE="${1:?usage: $0 <Image> [qv_linux.elf]}"
ELF="${2:-$ROOT/hypervisor/arch/aarch64/build/qv_linux.elf}"
QEMU="${QEMU:-qemu-system-aarch64}"
QV_CPU="${QV_CPU:-max}"
QV_SMP="${QV_SMP:-2}"
TIMEOUT="${TIMEOUT:-300}"

# Where qv_linux_main.c expects the kernel (KERNEL_IPA)
KERNEL_ADDR=0x48200000

for f in "$IMAGE" "$ELF"; do
    if [ ! -f "$f" ]; then
        echo "missing $f" >&2
        exit 1
    fi
done

LOG="$(mktemp)"
trap 'rm -f "$LOG"' EXIT

MACHINE="virt,virtualization=on,gic-version=3"
echo "booting $IMAGE under $ELF ($QEMU -M $MACHINE -cpu $QV_CPU -smp $QV_SMP)"
set +e
timeout --foreground "$TIMEOUT" "$QEMU" \
    -M "$MACHINE" -cpu "$QV_CPU" -m 1G -smp "$QV_SMP" \
    -nographic -monitor none -serial stdio -no-reboot -nic none \
    -kernel "$ELF" \
    -device loader,file="$IMAGE",addr=$KERNEL_ADDR,force-raw=on 2>&1 | tee "$LOG"
status=${PIPESTATUS[0]}
set -e
# The guest's console output has CRLF line ends
sed -i 's/\r$//' "$LOG"

fail=0
need() {
    if ! grep -qE "$1" "$LOG"; then
        echo "aarch64 Linux boot test: missing: $2" >&2
        fail=1
    fi
}
need "Booting Linux on physical CPU 0x0+0 " "the kernel starting at EL1"
need "GICv3 features|GIC: Using split EOI/Deactivate|GICv3: [0-9]+ SPIs implemented" \
    "the GICv3 driver on the virtual distributor"
need "arch_timer: cp15 timer.*running at" "the generic timer (virtual)"
need "smp: Brought up 1 node, $QV_SMP CPUs" "every vCPU brought up by PSCI CPU_ON"
need "QV-AARCH64-LINUX: PASS" "the guest's /init verdict"
need "QV-AARCH64-LINUX-HV: PASS" "the hypervisor's verdict"

if [ "$fail" -eq 0 ]; then
    echo "aarch64 Linux boot test passed"
    exit 0
fi
if [ "$status" -eq 124 ]; then
    echo "aarch64 Linux boot test hung (after ${TIMEOUT}s)" >&2
fi
exit 1
