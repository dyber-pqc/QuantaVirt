#!/bin/bash
# QuantaVirt Test ISO Creator
# Creates a bootable GRUB2 ISO for testing the multiboot2 kernel in QEMU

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
ISO_OUTPUT="$BUILD_DIR/quantavirt.iso"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo -e "${GREEN}========================================${NC}"
echo -e "${GREEN} QuantaVirt Test ISO Creator${NC}"
echo -e "${GREEN}========================================${NC}"

# Check for kernel
if [ ! -f "$KERNEL" ]; then
    echo -e "${RED}Error: quantavirt-mb.elf not found at $KERNEL${NC}"
    echo "Build the kernel first: make kernel"
    exit 1
fi

# Check for grub-mkrescue
if ! command -v grub-mkrescue &> /dev/null; then
    echo -e "${RED}Error: grub-mkrescue not found${NC}"
    echo ""
    echo "Install required packages:"
    echo "  sudo apt install grub-pc-bin grub-common xorriso mtools"
    exit 1
fi

# Check for xorriso
if ! command -v xorriso &> /dev/null; then
    echo -e "${RED}Error: xorriso not found${NC}"
    echo ""
    echo "Install with: sudo apt install xorriso"
    exit 1
fi

echo -e "${GREEN}[1/4]${NC} Creating ISO directory structure..."
rm -rf "$ISO_DIR"
mkdir -p "$ISO_DIR/boot/grub"

echo -e "${GREEN}[2/4]${NC} Copying kernel..."
cp "$KERNEL" "$ISO_DIR/boot/quantavirt.elf"

# Copy PQC signature if present
HAS_SIG=""
SIG_FILE="$BUILD_DIR/quantavirt.sig"
if [ -f "$SIG_FILE" ]; then
    cp "$SIG_FILE" "$ISO_DIR/boot/quantavirt.sig"
    SIG_SIZE=$(du -h "$SIG_FILE" | cut -f1)
    echo -e "         PQC signature: ${YELLOW}$SIG_SIZE${NC} ($SIG_FILE)"
    HAS_SIG="yes"
fi

# Copy optional Linux kernel and initrd
LINUX_MODULES=""
if [ -n "$VMLINUZ" ] && [ -f "$VMLINUZ" ]; then
    cp "$VMLINUZ" "$ISO_DIR/boot/vmlinuz"
    VMLINUZ_SIZE=$(du -h "$VMLINUZ" | cut -f1)
    echo -e "         Linux kernel: ${YELLOW}$VMLINUZ_SIZE${NC} ($VMLINUZ)"
    LINUX_MODULES="yes"
fi
if [ -n "$INITRD" ] && [ -f "$INITRD" ]; then
    cp "$INITRD" "$ISO_DIR/boot/initrd.img"
    INITRD_SIZE=$(du -h "$INITRD" | cut -f1)
    echo -e "         Initrd:       ${YELLOW}$INITRD_SIZE${NC} ($INITRD)"
fi
# Copy optional vmlinux.bin (pre-decompressed ELF for direct 64-bit boot)
HAS_VMLINUX=""
if [ -n "$VMLINUX" ] && [ -f "$VMLINUX" ]; then
    cp "$VMLINUX" "$ISO_DIR/boot/vmlinux.bin"
    VMLINUX_SIZE=$(du -h "$VMLINUX" | cut -f1)
    echo -e "         vmlinux.bin:  ${YELLOW}$VMLINUX_SIZE${NC} ($VMLINUX)"
    HAS_VMLINUX="yes"
fi
# Copy optional disk image for VirtIO-blk
HAS_DISKIMG=""
if [ -n "$DISKIMG" ] && [ -f "$DISKIMG" ]; then
    cp "$DISKIMG" "$ISO_DIR/boot/disk.img"
    DISKIMG_SIZE=$(du -h "$DISKIMG" | cut -f1)
    echo -e "         disk.img:    ${YELLOW}$DISKIMG_SIZE${NC} ($DISKIMG)"
    HAS_DISKIMG="yes"
fi

echo -e "${GREEN}[3/4]${NC} Creating GRUB configuration..."
if [ -n "$LINUX_MODULES" ]; then
    # GRUB config with Linux kernel as multiboot2 module
    cat > "$ISO_DIR/boot/grub/grub.cfg" << 'GRUBCFG'
# QuantaVirt GRUB2 Configuration - Linux Guest Boot
set timeout=0
set default=0

menuentry "QuantaVirt Hypervisor + Linux Guest" {
    multiboot2 /boot/quantavirt.elf
    module2 /boot/vmlinuz console=ttyS0 earlyprintk=serial,ttyS0,115200 nokaslr noapic pci=noacpi lpj=1000000 tsc=reliable clocksource=jiffies
GRUBCFG
    if [ -f "$ISO_DIR/boot/initrd.img" ]; then
        echo '    module2 /boot/initrd.img' >> "$ISO_DIR/boot/grub/grub.cfg"
    fi
    if [ -n "$HAS_VMLINUX" ]; then
        echo '    module2 /boot/vmlinux.bin' >> "$ISO_DIR/boot/grub/grub.cfg"
    fi
    if [ -n "$HAS_DISKIMG" ]; then
        echo '    module2 /boot/disk.img disk' >> "$ISO_DIR/boot/grub/grub.cfg"
    fi
    if [ -n "$HAS_SIG" ]; then
        echo '    module2 /boot/quantavirt.sig' >> "$ISO_DIR/boot/grub/grub.cfg"
    fi
    cat >> "$ISO_DIR/boot/grub/grub.cfg" << 'GRUBCFG'
    boot
}
GRUBCFG
else
    cat > "$ISO_DIR/boot/grub/grub.cfg" << 'GRUBCFG'
# QuantaVirt GRUB2 Configuration
set timeout=0
set default=0

menuentry "QuantaVirt Hypervisor" {
    multiboot2 /boot/quantavirt.elf
GRUBCFG
    if [ -n "$HAS_SIG" ]; then
        echo '    module2 /boot/quantavirt.sig' >> "$ISO_DIR/boot/grub/grub.cfg"
    fi
    cat >> "$ISO_DIR/boot/grub/grub.cfg" << 'GRUBCFG'
    boot
}
GRUBCFG
fi

echo -e "${GREEN}[4/4]${NC} Creating bootable ISO..."
grub-mkrescue -o "$ISO_OUTPUT" "$ISO_DIR" 2>/dev/null

if [ -f "$ISO_OUTPUT" ]; then
    ISO_SIZE=$(du -h "$ISO_OUTPUT" | cut -f1)
    echo ""
    echo -e "${GREEN}========================================${NC}"
    echo -e "${GREEN} ISO Created Successfully!${NC}"
    echo -e "${GREEN}========================================${NC}"
    echo -e " Output: ${YELLOW}$ISO_OUTPUT${NC}"
    echo -e " Size:   ${YELLOW}$ISO_SIZE${NC}"
    echo ""
    echo "Test with QEMU:"
    if [ -n "$LINUX_MODULES" ]; then
        echo "  qemu-system-x86_64 -cdrom $ISO_OUTPUT -m 1024M -serial stdio -display none -no-reboot"
    else
        echo "  qemu-system-x86_64 -cdrom $ISO_OUTPUT -m 128M -serial stdio -display none"
    fi
else
    echo -e "${RED}Error: Failed to create ISO${NC}"
    exit 1
fi
