#!/bin/bash
set -e
cd /mnt/h/quantavirt-main
ELF="build-kernel/kernel/quantavirt-mb.elf"

echo "=== Extract via dd (exact ELF file bytes) ==="
# Segment 0: file offset 0x1000=4096, size 0x460e6=286950
dd if="$ELF" of=/tmp/seg0_dd.bin bs=1 skip=4096 count=286950 2>/dev/null
# Segment 1: file offset 0x48000=294912, size 0x134e4=79076
dd if="$ELF" of=/tmp/seg1_dd.bin bs=1 skip=294912 count=79076 2>/dev/null

echo "=== Extract via objcopy (only listed sections) ==="
objcopy -O binary -j .multiboot -j .multiboot2 -j .text -j .trampoline "$ELF" /tmp/seg0_oc.bin
objcopy -O binary -j .rodata "$ELF" /tmp/seg1_oc.bin

echo "dd seg0:  $(wc -c < /tmp/seg0_dd.bin) bytes"
echo "oc seg0:  $(wc -c < /tmp/seg0_oc.bin) bytes"
echo "dd seg1:  $(wc -c < /tmp/seg1_dd.bin) bytes"
echo "oc seg1:  $(wc -c < /tmp/seg1_oc.bin) bytes"

echo ""
echo "=== Compare ==="
if cmp -s /tmp/seg0_dd.bin /tmp/seg0_oc.bin; then
    echo "seg0: IDENTICAL"
else
    echo "seg0: DIFFERENT"
    cmp -l /tmp/seg0_dd.bin /tmp/seg0_oc.bin 2>&1 | head -5
fi

if cmp -s /tmp/seg1_dd.bin /tmp/seg1_oc.bin; then
    echo "seg1: IDENTICAL"
else
    echo "seg1: DIFFERENT"
    cmp -l /tmp/seg1_dd.bin /tmp/seg1_oc.bin 2>&1 | head -5
fi

echo ""
echo "=== Now sign with dd-extracted segments ==="
cat /tmp/seg0_dd.bin /tmp/seg1_dd.bin > build-kernel/quantavirt-flat.bin
tools/pqc-sign/sign-kernel --key keys/boot_sk.bin --image build-kernel/quantavirt-flat.bin --output build-kernel/quantavirt.sig

echo ""
echo "=== Create ISO and boot SVM ==="
bash scripts/testing/create-test-iso.sh build-kernel
echo ""
echo "=== Booting ==="
timeout 20 qemu-system-x86_64 -machine q35 -cpu qemu64,+svm -m 128M -cdrom build-kernel/quantavirt.iso -serial stdio -display none -no-reboot 2>/dev/null || true
