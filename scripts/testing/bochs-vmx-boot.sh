#!/bin/bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
#
# Boot a QuantaVirt ISO under Bochs emulating an Intel CPU with VT-x and EPT,
# and require the VMX guest self-tests to pass. QEMU's TCG cannot emulate
# VMX and GitHub's hosted runners do not offer nested virtualization, so this
# is how CI exercises the Intel path (VMCS setup, EPT, the EPT-violation MMIO
# path and the guest page walk) without Intel hardware.
#
#   bochs-vmx-boot.sh ISO [SERIAL_LOG] [TIMEOUT_SECONDS]
#
# Needs: bochs built with --enable-vmx=2 (Debian/Ubuntu's is), bochsbios,
# vgabios, and a display plugin: Ubuntu's build has no "nogui", so it uses
# the X display under xvfb-run (packages bochs-x, xvfb). BOCHS_CPU overrides
# the CPU model, BOCHS_DISPLAY the display library.
set -u

ISO="$1"
LOG="${2:-serial-bochs.log}"
TIMEOUT="${3:-1500}"
CPU_MODEL="${BOCHS_CPU:-corei7_haswell_4770}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

BIOS=/usr/share/bochs/BIOS-bochs-latest
VGABIOS=/usr/share/vgabios/vgabios.bin
[ -f "$VGABIOS" ] || VGABIOS=/usr/share/bochs/VGABIOS-lgpl-latest
for f in "$ISO" "$BIOS" "$VGABIOS"; do
    [ -f "$f" ] || { echo "::error::missing $f"; exit 1; }
done

cat > "$WORK/bochsrc" <<EOF
megs: 512
cpu: model=$CPU_MODEL, count=1, ips=200000000
romimage: file=$BIOS
vgaromimage: file=$VGABIOS
ata0-master: type=cdrom, path=$ISO, status=inserted
boot: cdrom
com1: enabled=1, mode=file, dev=$LOG
display_library: ${BOCHS_DISPLAY:-x}
clock: sync=none, time0=local
port_e9_hack: enabled=1
log: $WORK/bochs.log
panic: action=fatal
error: action=report
info: action=report
debug: action=ignore
EOF

: > "$LOG"
RUNNER=()
if [ "${BOCHS_DISPLAY:-x}" = x ] && [ -z "${DISPLAY:-}" ] && command -v xvfb-run >/dev/null; then
    RUNNER=(xvfb-run -a)
fi
# Ubuntu's bochs is built with the internal debugger, which stops at a
# prompt before the first instruction: tell it to continue.
# The debugger also stops when the machine resets (the BIOS may reset it
# during POST), so continue a few times; if it keeps stopping, dump the CPU
# state and quit instead of waiting at the prompt until the timeout.
{
    for _ in 1 2 3 4 5 6 7 8; do echo continue; done
    for cmd in r sreg creg quit; do echo "$cmd"; done
} > "$WORK/debugger.rc"
"${RUNNER[@]}" bochs -q -f "$WORK/bochsrc" -rc "$WORK/debugger.rc" > "$WORK/bochs.out" 2>&1 < /dev/null &
PID=$!
START=$(date +%s)
while kill -0 "$PID" 2>/dev/null; do
    if grep -qE "All guest execution tests passed!|guest test\(s\) failed|VMX initialization failed|No hardware virtualization|Secure boot is enforced; halting|PANIC|Triple fault" "$LOG"; then
        sleep 2
        break
    fi
    if [ $(( $(date +%s) - START )) -ge "$TIMEOUT" ]; then
        echo "::warning::Bochs run hit the ${TIMEOUT}s limit"
        break
    fi
    sleep 5
done
kill "$PID" 2>/dev/null
pkill -f "bochs -q -f $WORK/bochsrc" 2>/dev/null
wait "$PID" 2>/dev/null
echo "Bochs ran $(( $(date +%s) - START ))s (CPU model $CPU_MODEL)"

echo "----- bochs output (head) -----"
head -n 70 "$WORK/bochs.out"
echo "----- bochs log: first reset and what led to it -----"
grep -nE "reset|RESET|triple|shutdown|PANIC|ERROR|BIOS|rombios|VMX|exception" "$WORK/bochs.log" | head -n 60
echo "----- bochs output (tail) -----"
tail -n 25 "$WORK/bochs.out"
echo "----- bochs log (tail) -----"
tail -n 40 "$WORK/bochs.log"
echo "----- serial log (VMX section) -----"
if grep -q "Running VMX Guest Execution Tests" "$LOG"; then
    sed -n '/Running VMX Guest Execution Tests/,$p' "$LOG" | head -n 250
else
    tail -n 80 "$LOG"
fi
echo "-----------------------------------"

grep -E "Intel VMX|Intel EPT" "$LOG" | head -4
if ! grep -q "\[PQC\] VERIFIED" "$LOG"; then
    echo "::error::signed boot manifest was not verified"
    exit 1
fi
if ! grep -q "Running VMX Guest Execution Tests" "$LOG"; then
    echo "::error::the hypervisor did not take the Intel VMX path"
    exit 1
fi
if grep -q "guest test(s) failed" "$LOG" || ! grep -q "All guest execution tests passed!" "$LOG"; then
    echo "::error::VMX guest self-tests did not all pass"
    exit 1
fi
echo "VMX guest self-tests passed under Bochs ($CPU_MODEL)."
