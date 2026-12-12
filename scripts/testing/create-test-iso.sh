#!/bin/bash
# QuantaVirt Test ISO Creator
# Creates a bootable GRUB2 ISO for testing the multiboot2 kernel in QEMU.
#
#   create-test-iso.sh [BUILD_DIR] [VMLINUZ] [INITRD] [VMLINUX] [DISKIMG]
#
# Signing (PQC secure boot): set QV_SIGN_KEY to an ML-DSA-65 secret key
# (from tools/pqc-sign/pqc-keygen) and the script signs the hypervisor and
# every module exactly as they are placed on the ISO, in GRUB load order, and
# adds the manifest as the last module. QV_SIGN_TOOL overrides the signer
# (default tools/pqc-sign/sign-kernel); QV_SVN sets the security version.
# A kernel built with QV_SECURE_BOOT_ENFORCE=ON (the default) refuses to boot
# an unsigned ISO.

set -e

# Paths
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
BUILD_DIR="${1:-$ROOT_DIR/build-kernel}"
VMLINUZ="${2:-}"        # Optional: path to vmlinuz
INITRD="${3:-}"         # Optional: path to initrd.img
VMLINUX="${4:-}"        # Optional: path to vmlinux.bin (pre-decompressed ELF)
DISKIMG="${5:-}"        # Optional: path to disk image for VirtIO-blk
KERNEL="$BUILD_DIR/kernel/quantavirt-mb.elf"
ISO_DIR="$BUILD_DIR/iso"
ISO_OUTPUT="${QV_ISO_OUTPUT:-$BUILD_DIR/quantavirt.iso}"
SIGN_TOOL="${QV_SIGN_TOOL:-$ROOT_DIR/tools/pqc-sign/sign-kernel}"

# The hypervisor's own command line (signed into the manifest), e.g.
# QV_HV_CMDLINE="nested_vmx=1" to offer VMX to the Linux guest
# (Intel), "nested_svm=1" to offer SVM (AMD).
HV_CMDLINE="${QV_HV_CMDLINE:-}"

LINUX_CMDLINE="${QV_LINUX_CMDLINE:-console=ttyS0 earlyprintk=serial,ttyS0,115200 nokaslr noapic pci=noacpi lpj=1000000 tsc=reliable clocksource=jiffies}"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo -e "${GREEN}========================================${NC}"
echo -e "${GREEN} QuantaVirt Test ISO Creator${NC}"
echo -e "${GREEN}========================================${NC}"

if [ ! -f "$KERNEL" ]; then
    echo -e "${RED}Error: quantavirt-mb.elf not found at $KERNEL${NC}"
    echo "Build the kernel first: make kernel"
    exit 1
fi
for tool in grub-mkrescue xorriso; do
    if ! command -v "$tool" &> /dev/null; then
        echo -e "${RED}Error: $tool not found${NC}"
        echo "Install required packages:"
        echo "  sudo apt install grub-pc-bin grub-common xorriso mtools"
        exit 1
    fi
done

echo -e "${GREEN}[1/5]${NC} Creating ISO directory structure..."
rm -rf "$ISO_DIR"
mkdir -p "$ISO_DIR/boot/grub"

echo -e "${GREEN}[2/5]${NC} Copying kernel and modules..."
cp "$KERNEL" "$ISO_DIR/boot/quantavirt.elf"

# Boot modules in GRUB load order: ISO path and the command line GRUB passes
# (the text after the path on the module2 line).
MOD_PATHS=()
MOD_CMDS=()
add_module() {  # src iso_name cmdline
    cp "$1" "$ISO_DIR/boot/$2"
    MOD_PATHS+=("$2")
    MOD_CMDS+=("$3")
    echo -e "         $2: ${YELLOW}$(du -h "$1" | cut -f1)${NC} ($1)"
}
if [ -n "$VMLINUZ" ] && [ -f "$VMLINUZ" ]; then
    add_module "$VMLINUZ" vmlinuz "$LINUX_CMDLINE"
    if [ -n "$INITRD" ] && [ -f "$INITRD" ]; then
        add_module "$INITRD" initrd.img ""
    fi
fi
if [ -n "$VMLINUX" ] && [ -f "$VMLINUX" ]; then
    add_module "$VMLINUX" vmlinux.bin ""
fi
if [ -n "$DISKIMG" ] && [ -f "$DISKIMG" ]; then
    add_module "$DISKIMG" disk.img "disk"
fi

echo -e "${GREEN}[3/5]${NC} Signing..."
HAS_SIG=""
rm -f "$BUILD_DIR/quantavirt.sig"
if [ -n "${QV_SIGN_KEY:-}" ]; then
    if [ ! -x "$SIGN_TOOL" ]; then
        echo -e "${RED}Error: signer not found at $SIGN_TOOL (make -C tools/pqc-sign)${NC}"
        exit 1
    fi
    SIGN_ARGS=(--key "$QV_SIGN_KEY" --elf "$ISO_DIR/boot/quantavirt.elf"
               --output "$ISO_DIR/boot/quantavirt.sig" --svn "${QV_SVN:-1}"
               --cmdline "$HV_CMDLINE")
    for i in "${!MOD_PATHS[@]}"; do
        SIGN_ARGS+=(--module "$ISO_DIR/boot/${MOD_PATHS[$i]}=${MOD_CMDS[$i]}")
    done
    "$SIGN_TOOL" "${SIGN_ARGS[@]}"
    cp "$ISO_DIR/boot/quantavirt.sig" "$BUILD_DIR/quantavirt.sig"
    HAS_SIG="yes"
else
    echo -e "         ${YELLOW}QV_SIGN_KEY not set: unsigned ISO (only boots a kernel built with QV_SECURE_BOOT_ENFORCE=OFF)${NC}"
fi

echo -e "${GREEN}[4/5]${NC} Creating GRUB configuration..."
TITLE="QuantaVirt Hypervisor"
[ -n "$VMLINUZ" ] && TITLE="QuantaVirt Hypervisor + Linux Guest"
{
    echo "# QuantaVirt GRUB2 Configuration"
    echo "set timeout=0"
    echo "set default=0"
    echo ""
    echo "menuentry \"$TITLE\" {"
    echo "    multiboot2 /boot/quantavirt.elf${HV_CMDLINE:+ $HV_CMDLINE}"
    for i in "${!MOD_PATHS[@]}"; do
        if [ -n "${MOD_CMDS[$i]}" ]; then
            echo "    module2 /boot/${MOD_PATHS[$i]} ${MOD_CMDS[$i]}"
        else
            echo "    module2 /boot/${MOD_PATHS[$i]}"
        fi
    done
    [ -n "$HAS_SIG" ] && echo "    module2 /boot/quantavirt.sig"
    echo "    boot"
    echo "}"
} > "$ISO_DIR/boot/grub/grub.cfg"

echo -e "${GREEN}[5/5]${NC} Creating bootable ISO..."
grub-mkrescue -o "$ISO_OUTPUT" "$ISO_DIR" 2>/dev/null

if [ -f "$ISO_OUTPUT" ]; then
    echo ""
    echo -e "${GREEN} ISO created:${NC} ${YELLOW}$ISO_OUTPUT${NC} ($(du -h "$ISO_OUTPUT" | cut -f1))"
    echo "Test with QEMU:"
    echo "  qemu-system-x86_64 -cdrom $ISO_OUTPUT -m 1024M -serial stdio -display none -no-reboot"
else
    echo -e "${RED}Error: Failed to create ISO${NC}"
    exit 1
fi
