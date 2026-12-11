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
# the X display under xvfb-run (packages bochs-x, xvfb), and SeaBIOS
# (package seabios). BOCHS_CPU sets the CPU model, BOCHS_BIOS the BIOS
# image(s) to try in order, BOCHS_DISPLAY the display library.
set -u

ISO="$1"
LOG="${2:-serial-bochs.log}"
TIMEOUT="${3:-1500}"
CPU_MODEL="${BOCHS_CPU:-corei7_haswell_4770}"   # VMX with EPT, unrestricted guest
# Ubuntu 24.04's Bochs BIOS (rombios32) corrupts its own stack after
# detecting the CPUs and resets forever, whatever the CPU model (it returns
# to EIP 0x322f3130, "01/2"). SeaBIOS boots Bochs; rombios stays as the
# fallback for systems without SeaBIOS.
BIOS_IMAGES="${BOCHS_BIOS:-/usr/share/seabios/bios.bin /usr/share/bochs/BIOS-bochs-latest}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

VGABIOS=/usr/share/vgabios/vgabios.bin
[ -f "$VGABIOS" ] || VGABIOS=/usr/share/bochs/VGABIOS-lgpl-latest
for f in "$ISO" "$VGABIOS"; do
    [ -f "$f" ] || { echo "::error::missing $f"; exit 1; }
done

RUNNER=()
if [ "${BOCHS_DISPLAY:-x}" = x ] && [ -z "${DISPLAY:-}" ] && command -v xvfb-run >/dev/null; then
    RUNNER=(xvfb-run -a)
fi

# Ubuntu's bochs is built with the internal debugger, which stops at a
# prompt before the first instruction: tell it to continue. It also stops
# whenever the machine resets, so continue a few times; if it keeps
# stopping, dump the CPU state and quit instead of waiting at the prompt
# until the timeout.
{
    for _ in 1 2 3 4 5 6 7 8; do echo continue; done
    for cmd in r sreg creg quit; do echo "$cmd"; done
} > "$WORK/debugger.rc"

# run_bochs BIOS: boot once; returns 2 if the BIOS reset the machine before
# anything reached the serial port (so another BIOS is worth trying).
run_bochs() {
    local bios="$1"
    cat > "$WORK/bochsrc" <<EOF
megs: 512
cpu: model=$CPU_MODEL, count=1, ips=200000000
romimage: file=$bios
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
    : > "$WORK/bochs.log"
    "${RUNNER[@]}" bochs -q -f "$WORK/bochsrc" -rc "$WORK/debugger.rc" > "$WORK/bochs.out" 2>&1 < /dev/null &
    local pid=$! start
    start=$(date +%s)
    while kill -0 "$pid" 2>/dev/null; do
        if grep -qE "All guest execution tests passed!|guest test\(s\) failed|VMX initialization failed|No hardware virtualization|Secure boot is enforced; halting|PANIC|Triple fault" "$LOG"; then
            sleep 2
            break
        fi
        if [ $(( $(date +%s) - start )) -ge "$TIMEOUT" ]; then
            echo "::warning::Bochs run hit the ${TIMEOUT}s limit"
            break
        fi
        sleep 5
    done
    kill "$pid" 2>/dev/null
    pkill -f "bochs -q -f $WORK/bochsrc" 2>/dev/null
    wait "$pid" 2>/dev/null
    echo "Bochs ran $(( $(date +%s) - start ))s (CPU model $CPU_MODEL, BIOS $bios)"

    if [ ! -s "$LOG" ] && grep -q "exception with no resolution" "$WORK/bochs.log"; then
        echo "----- $bios: the machine reset before the boot loader ran; first reset: -----"
        grep -n -m1 -B40 "exception with no resolution" "$WORK/bochs.log" | grep -v "plugin device by virtual method"
        return 2
    fi
    return 0
}

TRIED=0
for BIOS in $BIOS_IMAGES; do
    [ -f "$BIOS" ] || { echo "(no $BIOS)"; continue; }
    TRIED=1
    run_bochs "$BIOS"
    [ $? -eq 2 ] || break
done
[ "$TRIED" = 1 ] || { echo "::error::no BIOS image found ($BIOS_IMAGES)"; exit 1; }

echo "----- bochs output (head) -----"
head -n 60 "$WORK/bochs.out" | grep -v "lt_dlhandle\|loaded plugin\|^ALSA"
echo "----- bochs output (tail) -----"
tail -n 25 "$WORK/bochs.out"
echo "----- bochs log (errors, tail) -----"
grep -E "^[0-9]+[epf]\[" "$WORK/bochs.log" | tail -n 25
tail -n 30 "$WORK/bochs.log"
echo "----- serial log (VMX section) -----"
if grep -q "Running VMX Guest Execution Tests" "$LOG"; then
    sed -n '/Running VMX Guest Execution Tests/,/All guest execution tests passed!/p' "$LOG" | head -n 2000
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
# The MMIO tests must have run, not just been absent: test 7 in real mode,
# test 10 in 64-bit long mode through the guest page walk. Match the whole
# message: the keystore self-tests also print "Test 7 PASSED".
for t in "Test 7 PASSED: MMIO decode guest completed (immediate store 0x12345678)" \
         "Test 10 PASSED: 64-bit MMIO decode guest completed (immediate store 0x12345678)"; do
    if ! grep -qF "$t" "$LOG"; then
        echo "::error::VMX MMIO self-test missing from the log: $t"
        exit 1
    fi
done
# Nested VMX (test 13): an L1 guest hypervisor ran an L2 on its own EPT and
# handled the five exits reflected to it. It must have run, not skipped.
NESTED="Test 13 PASSED: nested VMX: L1 ran L2 on EPT12, 5 reflected exits handled, INVEPT/INVVPID emulated"
if ! grep -qF "$NESTED" "$LOG"; then
    grep -E "Test 13|\[NVMX\]" "$LOG" | head -n 40
    echo "::error::nested VMX self-test missing from the log: $NESTED"
    exit 1
fi
echo "VMX guest self-tests passed under Bochs ($CPU_MODEL)."
