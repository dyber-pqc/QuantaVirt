#!/bin/bash
# QuantaVirt Test ISO Creator
# Creates a bootable GRUB2 ISO for testing the multiboot2 kernel in QEMU

set -e

# Paths
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
BUILD_DIR="${1:-$ROOT_DIR/build-kernel}"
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

echo -e "${GREEN}[3/4]${NC} Creating GRUB configuration..."
cat > "$ISO_DIR/boot/grub/grub.cfg" << 'GRUBCFG'
# QuantaVirt GRUB2 Configuration
set timeout=0
set default=0

menuentry "QuantaVirt Hypervisor" {
    multiboot2 /boot/quantavirt.elf
    boot
}
GRUBCFG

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
    echo "  qemu-system-x86_64 -cdrom $ISO_OUTPUT -m 128M -serial stdio -display none"
else
    echo -e "${RED}Error: Failed to create ISO${NC}"
    exit 1
fi
