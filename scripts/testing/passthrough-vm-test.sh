#!/bin/bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
#
# Device passthrough test on emulated hardware: boots a Linux VM with an
# emulated IOMMU and an SR-IOV NIC (QEMU's igb, an Intel 82576 with 7 VFs),
# then, inside it, uses the agent's own passthrough code against real sysfs:
#
#   - the IOMMU is active and every device has an IOMMU group;
#   - an SR-IOV PF with VFs enabled is refused (sriov-pf-active);
#   - a VF is handed from its host driver (igbvf) to vfio-pci, as at VM
#     launch, and its IOMMU group is separate from the PF's and the other
#     VF's (tenant isolation between VFs);
#   - VFIO DMA mapping works on the VF's group, the IOMMU refuses an
#     overlapping mapping, and the host-owned PF's group cannot be opened.
#
# This is emulated hardware: it tests the host software path (IOMMU groups,
# vfio binding, DMA mapping), not a physical IOMMU or NIC. Booting a guest
# with the VF is not covered (would need nested virtualization in the VM).
#
#   passthrough-vm-test.sh AGENT_BINARY [intel|amd]
#
# Needs: qemu-system-x86 (>= 8.0 for igb), a distro kernel with modules
# (linux-image-generic), busybox-static, zstd, gcc, and root (for the
# kernel image).
set -euo pipefail

AGENT="$1"
IOMMU="${2:-intel}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LOG="${QV_PT_LOG:-serial-passthrough-$IOMMU.log}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

KVER="$(ls /lib/modules | grep -- '-generic$' | sort -V | tail -n1)"
[ -n "$KVER" ] || { echo "::error::no -generic kernel installed (apt install linux-image-generic)"; exit 1; }
echo "Guest kernel: $KVER"
sudo cp "/boot/vmlinuz-$KVER" "$WORK/vmlinuz"
sudo chmod 644 "$WORK/vmlinuz"

S="$WORK/root"
mkdir -p "$S"/{bin,dev,proc,sys,tmp,mod}
cp /bin/busybox "$S/bin/busybox"

# Modules in load order, decompressed (busybox insmod cannot read .zst).
: > "$S/modules.order"
for m in igb igbvf vfio-pci; do
    modprobe -S "$KVER" --show-depends "$m" | while read -r kind path _; do
        [ "$kind" = insmod ] || continue
        name="$(basename "$path")"; name="${name%.zst}"; name="${name%.xz}"
        grep -qx "$name" "$S/modules.order" && continue
        case "$path" in
            *.zst) zstd -q -d -o "$S/mod/$name" "$path" ;;
            *.xz)  xz -d -c "$path" > "$S/mod/$name" ;;
            *)     cp "$path" "$S/mod/$name" ;;
        esac
        echo "$name" >> "$S/modules.order"
    done
done
echo "Modules: $(tr '\n' ' ' < "$S/modules.order")"

# The agent and its shared libraries; the VFIO test, static.
cp "$AGENT" "$S/bin/quantavirt-agent"
for lib in $(ldd "$AGENT" | grep -o '/[^ ]*'); do
    mkdir -p "$S$(dirname "$lib")"
    cp -L "$lib" "$S$lib"
done
gcc -O2 -static -o "$S/bin/vfio_dma_test" "$ROOT_DIR/tests/passthrough/vfio_dma_test.c"

cat > "$S/init" <<'INIT'
#!/bin/busybox sh
/bin/busybox --install -s /bin
export PATH=/bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
FAILS=0
pass() { echo "QVPT PASS: $*"; }
fail() { echo "QVPT FAIL: $*"; FAILS=$((FAILS+1)); }
finish() { echo "QVPT DONE failures=$FAILS"; poweroff -f; }
group_of() { basename "$(readlink /sys/bus/pci/devices/$1/iommu_group)"; }

for m in $(cat /modules.order); do insmod "/mod/$m" 2>/dev/null || echo "insmod $m: $?"; done
sleep 2

if [ -n "$(ls /sys/class/iommu 2>/dev/null)" ]; then
    pass "IOMMU active ($(ls /sys/class/iommu | tr '\n' ' '))"
else
    fail "no IOMMU registered"; finish
fi
missing=0
for d in /sys/bus/pci/devices/*; do
    # The IOMMU's own PCI function (class 0x0806xx) is not translated by itself.
    case "$(cat $d/class)" in 0x0806*) continue ;; esac
    [ -e "$d/iommu_group" ] || { missing=$((missing+1)); echo "no IOMMU group: $(basename $d) class $(cat $d/class)"; }
done
[ "$missing" = 0 ] && pass "every PCI device has an IOMMU group" || fail "$missing PCI device(s) without an IOMMU group"

PF=""
for d in /sys/bus/pci/devices/*; do
    [ "$(cat $d/vendor)" = 0x8086 ] && [ "$(cat $d/device)" = 0x10c9 ] && PF="$(basename $d)"
done
[ -n "$PF" ] || { fail "igb SR-IOV PF not found"; finish; }
pass "SR-IOV PF $PF (driver $(basename "$(readlink /sys/bus/pci/devices/$PF/driver)"), sriov_totalvfs=$(cat /sys/bus/pci/devices/$PF/sriov_totalvfs))"

echo 2 > "/sys/bus/pci/devices/$PF/sriov_numvfs" || { fail "could not enable VFs"; finish; }
sleep 2
VF0="$(basename "$(readlink /sys/bus/pci/devices/$PF/virtfn0)")"
VF1="$(basename "$(readlink /sys/bus/pci/devices/$PF/virtfn1)")"
[ -n "$VF0" ] && [ -n "$VF1" ] && pass "2 VFs enabled: $VF0 $VF1" || { fail "VFs did not appear"; finish; }
echo "VF0 driver before bind: $(basename "$(readlink /sys/bus/pci/devices/$VF0/driver)" 2>/dev/null)"

quantavirt-agent --passthrough-check "$PF" > /tmp/pf.json; rc=$?
cat /tmp/pf.json
if [ "$rc" = 2 ] && grep -q sriov-pf-active /tmp/pf.json; then
    pass "agent refuses to pass through a PF with active VFs"
else
    fail "agent did not block the active PF (exit $rc)"
fi

PFG="$(group_of $PF)"; G0="$(group_of $VF0)"; G1="$(group_of $VF1)"
echo "IOMMU groups: PF=$PFG VF0=$G0 VF1=$G1"
[ "$G0" != "$PFG" ] && pass "VF0 is in a different IOMMU group from the PF" || fail "VF0 shares an IOMMU group with the PF"
[ "$G0" != "$G1" ] && pass "VFs are in separate IOMMU groups" || fail "VF0 and VF1 share an IOMMU group"

quantavirt-agent --passthrough-bind "$VF0" > /tmp/vf.json; rc=$?
cat /tmp/vf.json
[ "$rc" = 0 ] && pass "agent handed VF0 to vfio-pci" || fail "agent could not bind VF0 (exit $rc)"
drv="$(basename "$(readlink /sys/bus/pci/devices/$VF0/driver)" 2>/dev/null)"
[ "$drv" = vfio-pci ] && pass "VF0 is bound to vfio-pci" || fail "VF0 driver is '$drv'"
drv1="$(basename "$(readlink /sys/bus/pci/devices/$VF1/driver)" 2>/dev/null)"
[ "$drv1" != vfio-pci ] && pass "VF1 left with its host driver ($drv1)" || fail "VF1 was also taken by vfio-pci"
[ -e "/dev/vfio/$G0" ] && pass "/dev/vfio/$G0 exists" || fail "/dev/vfio/$G0 missing"

vfio_dma_test "$G0" "$VF0" "$PFG" && pass "VFIO DMA mapping and isolation checks" || fail "VFIO DMA test"
finish
INIT
chmod +x "$S/init"
(cd "$S" && find . | cpio -o -H newc --quiet | gzip -1) > "$WORK/initrd.gz"

ACCEL="tcg"
if [ -w /dev/kvm ]; then ACCEL="kvm"; fi
if [ "$IOMMU" = amd ]; then
    IOMMU_DEV=(-device amd-iommu,intremap=on); IOMMU_ARG="amd_iommu=on"
else
    IOMMU_DEV=(-device intel-iommu,intremap=on,caching-mode=on); IOMMU_ARG="intel_iommu=on"
fi
echo "Booting test VM (accel=$ACCEL, iommu=$IOMMU)"
: > "$LOG"
timeout 600 qemu-system-x86_64 \
    -accel "$ACCEL" -machine q35,kernel-irqchip=split -m 1G -smp 2 \
    "${IOMMU_DEV[@]}" \
    -device pcie-root-port,id=rp0,chassis=1,slot=1 \
    -netdev user,id=n0 -device igb,netdev=n0,bus=rp0 \
    -kernel "$WORK/vmlinuz" -initrd "$WORK/initrd.gz" \
    -append "console=ttyS0 $IOMMU_ARG panic=-1 rdinit=/init loglevel=4" \
    -display none -serial "file:$LOG" -no-reboot || true

grep -E "QVPT|VFIO_DMA_TEST|DMAR|AMD-Vi|iommu|insmod" "$LOG" | head -n 120
if ! grep -q "QVPT DONE" "$LOG"; then
    echo "::error::passthrough test VM did not finish"; tail -n 60 "$LOG"; exit 1
fi
if grep -q "QVPT FAIL" "$LOG"; then
    echo "::error::passthrough checks failed ($IOMMU IOMMU)"; exit 1
fi
echo "Passthrough checks passed ($IOMMU IOMMU, emulated)."
