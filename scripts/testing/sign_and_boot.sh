#!/bin/bash
set -e
cd /mnt/h/quantavirt-main
ELF=build-kernel/kernel/quantavirt-mb.elf

echo "=== Extract segments using readelf to get sizes ==="
# Parse PT_LOAD segments from readelf output
SEG0_OFF=$(readelf -l "$ELF" 2>/dev/null | awk '/LOAD/{n++; if(n==1) print $2}')
SEG1_OFF=$(readelf -l "$ELF" 2>/dev/null | awk '/LOAD/{n++; if(n==2) print $2}')

# Get FileSiz (1st field on the continuation line after LOAD)
SEG0_SZ=$(readelf -l "$ELF" 2>/dev/null | awk '/LOAD/{n++; getline; if(n==1) print $1}')
SEG1_SZ=$(readelf -l "$ELF" 2>/dev/null | awk '/LOAD/{n++; getline; if(n==2) print $1}')

echo "Segment 0: offset=$SEG0_OFF size=$SEG0_SZ ($(printf '%d' $SEG0_SZ) bytes)"
echo "Segment 1: offset=$SEG1_OFF size=$SEG1_SZ ($(printf '%d' $SEG1_SZ) bytes)"

# Use 4K blocks where possible, then byte-exact remainder
SEG0_OFF_DEC=$((SEG0_OFF))
SEG0_SZ_DEC=$((SEG0_SZ))
SEG1_OFF_DEC=$((SEG1_OFF))
SEG1_SZ_DEC=$((SEG1_SZ))

dd if="$ELF" of=/tmp/seg0.bin bs=4096 skip=$((SEG0_OFF_DEC/4096)) count=$((SEG0_SZ_DEC/4096)) 2>/dev/null
dd if="$ELF" of=/tmp/seg0.bin bs=1 skip=$((SEG0_OFF_DEC + (SEG0_SZ_DEC/4096)*4096)) count=$((SEG0_SZ_DEC % 4096)) oflag=append conv=notrunc 2>/dev/null

dd if="$ELF" of=/tmp/seg1.bin bs=4096 skip=$((SEG1_OFF_DEC/4096)) count=$((SEG1_SZ_DEC/4096)) 2>/dev/null
dd if="$ELF" of=/tmp/seg1.bin bs=1 skip=$((SEG1_OFF_DEC + (SEG1_SZ_DEC/4096)*4096)) count=$((SEG1_SZ_DEC % 4096)) oflag=append conv=notrunc 2>/dev/null

echo "seg0: $(wc -c < /tmp/seg0.bin) bytes"
echo "seg1: $(wc -c < /tmp/seg1.bin) bytes"

cat /tmp/seg0.bin /tmp/seg1.bin > build-kernel/quantavirt-flat.bin
echo "flat: $(wc -c < build-kernel/quantavirt-flat.bin) bytes"

echo ""
echo "=== Sign ==="
tools/pqc-sign/sign-kernel --key keys/boot_sk.bin --image build-kernel/quantavirt-flat.bin --output build-kernel/quantavirt.sig

echo ""
echo "=== Create ISO ==="
bash scripts/testing/create-test-iso.sh build-kernel 2>&1 | tail -5

echo ""
echo "=== Boot SVM ==="
timeout 20 qemu-system-x86_64 -machine q35 -cpu qemu64,+svm -m 128M -cdrom build-kernel/quantavirt.iso -serial stdio -display none -no-reboot 2>/dev/null || true
