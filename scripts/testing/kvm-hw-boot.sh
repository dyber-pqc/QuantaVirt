#!/bin/bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
#
# Boot a QuantaVirt ISO under QEMU with KVM and "-cpu host", so the
# hypervisor runs on the runner's real virtualization hardware: Intel VT-x
# (VMX self-tests, nested VMX included) or AMD-V (SVM self-tests), exposed
# by the runner's KVM through nested virtualization. On GitHub's hosted
# runners that is real VT-x / AMD-V under KVM under the cloud's own
# hypervisor, not bare metal.
#
#   kvm-hw-boot.sh ISO [SERIAL_LOG] [TIMEOUT_SECONDS] [QEMU_EXTRA_ARGS...]
#
# With a Linux guest module on the ISO, KVM_HW_LINUX=1 waits for the Linux
# guest too: until a line matching KVM_HW_DONE (an extended regex; default:
# the guest's end), and then KVM_HW_LINUX_REQUIRED (one string per line)
# must appear after the hypervisor starts the Linux guest, and no line
# containing one of the KVM_HW_LINUX_FORBIDDEN strings (one per line) may.
#
# KVM_HW_MEM sets QEMU's RAM (default 1G).
#
# KVM_HW_VMX_REQUIRED (one string per line) names self-test lines that
# must appear on Intel. KVM_HW_VMX_GATED lines are "FLAGS|Test N PASSED: ..."
# for tests of features the hypervisor offers L1 only when its own VT-x has
# them: required as written when every FLAG is among the runner's
# /proc/cpuinfo "vmx flags" (kvm_apicv: kvm_intel.enable_apicv=Y), and
# otherwise the test must print PASSED or SKIPPED (never FAILED, never
# nothing). The runner pool mixes processors and KVM settings: an Intel
# runner without EPT A/D bits or APIC virtualization skips those tests.
#
# Exits 0 without booting, with a notice, when the runner has no usable KVM
# or no hardware virtualization: the job is not made flaky by the runner
# pool. Writes the mode it ran (vmx, svm or skipped) to $KVM_HW_MODE_FILE
# when that is set.
set -u

ISO="$1"
LOG="${2:-serial-kvm.log}"
TIMEOUT="${3:-600}"
shift $(( $# < 3 ? $# : 3 ))
EXTRA=("$@")

mode_out() { [ -n "${KVM_HW_MODE_FILE:-}" ] && echo "$1" > "$KVM_HW_MODE_FILE"; true; }

[ -f "$ISO" ] || { echo "::error::missing $ISO"; exit 1; }

CPU=$(grep -m1 "model name" /proc/cpuinfo | cut -d: -f2- | sed 's/^ *//')
VENDOR=$(grep -m1 vendor_id /proc/cpuinfo | awk '{print $3}')
echo "Runner CPU: $CPU ($VENDOR)"

if [ ! -e /dev/kvm ]; then
    echo "::notice::no /dev/kvm on this runner ($CPU): real-hardware boot skipped"
    mode_out skipped; exit 0
fi
# Hosted runners ship /dev/kvm as root:kvm 0660.
if [ ! -w /dev/kvm ]; then
    echo 'KERNEL=="kvm", GROUP="kvm", MODE="0666", OPTIONS+="static_node=kvm"' \
        | sudo tee /etc/udev/rules.d/99-kvm4all.rules >/dev/null
    sudo udevadm control --reload-rules && sudo udevadm trigger --name-match=kvm
    sleep 1
fi
[ -w /dev/kvm ] || { echo "::notice::/dev/kvm not writable: skipped"; mode_out skipped; exit 0; }

if [ "$VENDOR" = GenuineIntel ] && grep -qw vmx /proc/cpuinfo; then
    MODE=vmx
    NESTED=$(cat /sys/module/kvm_intel/parameters/nested 2>/dev/null || echo N)
elif [ "$VENDOR" = AuthenticAMD ] && grep -qw svm /proc/cpuinfo; then
    MODE=svm
    NESTED=$(cat /sys/module/kvm_amd/parameters/nested 2>/dev/null || echo 0)
else
    echo "::notice::runner CPU $CPU exposes neither VMX nor SVM: skipped"
    mode_out skipped; exit 0
fi
case "$NESTED" in
    Y|y|1) ;;
    *) echo "::notice::KVM nested virtualization is off ($NESTED): skipped"; mode_out skipped; exit 0 ;;
esac
echo "Mode: $MODE (KVM nested=$NESTED)"
for p in ept unrestricted_guest vpid enable_shadow_vmcs preemption_timer enable_apicv; do
    [ -f /sys/module/kvm_intel/parameters/$p ] && echo "  kvm_intel.$p=$(cat /sys/module/kvm_intel/parameters/$p)"
done

: > "$LOG"
qemu-system-x86_64 -machine q35,accel=kvm -enable-kvm -cpu host -smp 1 -m "${KVM_HW_MEM:-1G}" \
    -cdrom "$ISO" -serial "file:$LOG" -display none -no-reboot "${EXTRA[@]}" &
QEMU_PID=$!
start=$(date +%s)
# The verdict: the self-tests' summary, or with a Linux guest module
# (KVM_HW_LINUX=1) KVM_HW_DONE in what the Linux guest's boot logs.
STOP="guest test\(s\) failed|VMX initialization failed|No hardware virtualization|Secure boot is enforced; halting|PANIC|Triple fault"
LDONE="${KVM_HW_DONE:-\[LINUX\] Guest exited}"
done_yet() {
    grep -qE "$STOP" "$LOG" && return 0
    if [ "${KVM_HW_LINUX:-0}" = 1 ]; then
        awk '/=== Linux Guest Boot/ { on = 1 } on' "$LOG" | grep -qE "$LDONE"
    else
        grep -qF "All guest execution tests passed!" "$LOG"
    fi
}
while kill -0 "$QEMU_PID" 2>/dev/null; do
    if done_yet; then
        sleep 2; break
    fi
    if [ $(( $(date +%s) - start )) -ge "$TIMEOUT" ]; then
        echo "::warning::QEMU run hit the ${TIMEOUT}s limit"
        break
    fi
    sleep 2
done
kill "$QEMU_PID" 2>/dev/null; wait "$QEMU_PID" 2>/dev/null
echo "QEMU/KVM ran $(( $(date +%s) - start ))s"
mode_out "$MODE"

echo "----- serial log (tail) -----"
tail -n 120 "$LOG"
echo "-----------------------------"

fail() { echo "::error::$*"; exit 1; }
grep -q "Running VMX Guest Execution Tests\|Running SVM Guest Execution Tests\|guest execution tests" "$LOG" \
    || fail "$MODE on $CPU: the guest self-tests never started"
if grep -q "guest test(s) failed" "$LOG" || ! grep -q "All guest execution tests passed!" "$LOG"; then
    grep -E "FAILED|SKIPPED" "$LOG" | head -n 40
    fail "$MODE on $CPU: guest self-tests did not all pass"
fi

if [ "$MODE" = vmx ]; then
    REQUIRED=(
        "Test 7 PASSED: MMIO decode guest completed (immediate store 0x12345678)"
        "Test 10 PASSED: 64-bit MMIO decode guest completed (immediate store 0x12345678)"
        "Test 11 PASSED: VMX unlisted-MSR WRMSR raised #GP"
        "Test 13 PASSED: nested VMX: L1 ran L2 on EPT12, 5 reflected exits handled, INVEPT/INVVPID emulated"
    )
    [ -n "${KVM_HW_VMX_REQUIRED:-}" ] && while IFS= read -r l; do [ -n "$l" ] && REQUIRED+=("$l"); done <<< "$KVM_HW_VMX_REQUIRED"
    [ -n "${KVM_HW_SVM_REQUIRED:-}" ] && \
        echo "::notice::Intel runner ($CPU): the AMD-only checks (nested SVM, KVM_HW_SVM_REQUIRED) do not run here"
    # Tests of features the runner's VT-x may lack (see KVM_HW_VMX_GATED).
    VMXF=" $(grep -m1 '^vmx flags' /proc/cpuinfo | cut -d: -f2-) "
    [ "$(cat /sys/module/kvm_intel/parameters/enable_apicv 2>/dev/null)" = Y ] && VMXF+="kvm_apicv "
    echo "Runner VMX flags:$VMXF"
    while IFS= read -r g; do
        [ -n "$g" ] || continue
        flags="${g%%|*}" line="${g#*|}" lacks=""
        for f in $flags; do [[ "$VMXF" == *" $f "* ]] || lacks+=" $f"; done
        if [ -z "$lacks" ]; then
            REQUIRED+=("$line")
        else
            num="${line%% PASSED:*}" what="${line#*PASSED: }"
            if grep -qF "$line" "$LOG" || grep -qF "$num SKIPPED: $what" "$LOG"; then
                echo "::notice::$CPU lacks$lacks: $num may skip ($(grep -oF -m1 -e "$num PASSED" -e "$num SKIPPED" "$LOG"))"
            else
                echo "::error::$MODE on $CPU: missing: $num PASSED or SKIPPED: $what"
                GATED_RC=1
            fi
        fi
    done <<< "${KVM_HW_VMX_GATED:-}"
else
    REQUIRED=(
        "Test 12 PASSED: SVM unlisted-MSR WRMSR raised #GP"
        "Test 13 PASSED: SVM host-only MSR (VM_HSAVE_PA) read raised #GP"
        "Test 14 PASSED: SVM guest XMM state kept across exits, no host value leaked"
    )
    # Nested SVM (and other AMD-only lines) from the workflow
    [ -n "${KVM_HW_SVM_REQUIRED:-}" ] && while IFS= read -r l; do [ -n "$l" ] && REQUIRED+=("$l"); done <<< "$KVM_HW_SVM_REQUIRED"
    [ -n "${KVM_HW_VMX_REQUIRED:-}" ] && \
        echo "::notice::AMD runner ($CPU): the Intel-only checks (nested VMX, KVM_HW_VMX_REQUIRED) do not run here"
fi
rc=${GATED_RC:-0}
for t in "${REQUIRED[@]}"; do
    grep -qF "$t" "$LOG" || { echo "::error::$MODE on $CPU: missing: $t"; rc=1; }
done
[ $rc = 0 ] && echo "QuantaVirt $MODE self-tests passed on real hardware under KVM ($CPU)."
if [ "${KVM_HW_LINUX:-0}" = 1 ] && [ -n "${KVM_HW_LINUX_REQUIRED:-}" ]; then
    # Only what the hypervisor logs once the Linux guest has started.
    LLOG=$(awk '/=== Linux Guest Boot/ { on = 1 } on' "$LOG")
    [ -n "$LLOG" ] || { echo "::error::$MODE on $CPU: the Linux guest never started"; exit 1; }
    while IFS= read -r l; do
        [ -n "$l" ] || continue
        grep -qF "$l" <<< "$LLOG" || { echo "::error::$MODE on $CPU: Linux guest: missing: $l"; rc=1; }
    done <<< "$KVM_HW_LINUX_REQUIRED"
    while IFS= read -r l; do
        [ -n "$l" ] || continue
        if grep -qF "$l" <<< "$LLOG"; then
            grep -F -A8 "$l" <<< "$LLOG" | head -n 40
            echo "::error::$MODE on $CPU: Linux guest: $l"; rc=1
        fi
    done <<< "${KVM_HW_LINUX_FORBIDDEN:-}"
    [ $rc = 0 ] && echo "Linux guest checks passed ($CPU)."
fi
exit $rc
