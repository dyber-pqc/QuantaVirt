#!/bin/bash
# QuantaVirt Test ISO Creator
# Creates a bootable ISO with GRUB for testing the multiboot kernel

set -e

# Paths
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
BUILD_DIR="$ROOT_DIR/build"
BOOT_BIN="$BUILD_DIR/boot/bin"
ISO_DIR="$BUILD_DIR/iso"
ISO_OUTPUT="$BUILD_DIR/quantavirt-test.iso"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo -e "${GREEN}========================================${NC}"
echo -e "${GREEN} QuantaVirt Test ISO Creator${NC}"
echo -e "${GREEN}========================================${NC}"

# Check for required files
if [ ! -f "$BOOT_BIN/quantavirt-mb.elf" ]; then
    echo -e "${RED}Error: quantavirt-mb.elf not found${NC}"
    echo "Run 'make all' in the boot directory first"
    exit 1
fi

# Check for grub-mkrescue
if ! command -v grub-mkrescue &> /dev/null; then
    echo -e "${YELLOW}Warning: grub-mkrescue not found${NC}"
    echo "Install with: sudo apt install grub-pc-bin grub-common xorriso"
    echo ""
    echo "Attempting alternative method with manual ISO creation..."
    
    # Create minimal ISO structure for QEMU -cdrom boot
    mkdir -p "$ISO_DIR/boot/grub"
    cp "$BOOT_BIN/quantavirt-mb.elf" "$ISO_DIR/boot/quantavirt.elf"
    
    # Create GRUB config
    cat > "$ISO_DIR/boot/grub/grub.cfg" << 'GRUBCFG'
set timeout=3
set default=0

menuentry "QuantaVirt Hypervisor" {
    multiboot2 /boot/quantavirt.elf
    boot
}

menuentry "QuantaVirt (Serial Console)" {
    multiboot2 /boot/quantavirt.elf console=serial
    boot
}
GRUBCFG

    echo -e "${YELLOW}ISO directory prepared at: $ISO_DIR${NC}"
    echo ""
    echo "To create ISO manually, run:"
    echo "  grub-mkrescue -o $ISO_OUTPUT $ISO_DIR"
    echo ""
    echo "Or test directly with QEMU using multiboot:"
    echo "  qemu-system-x86_64 -kernel $BOOT_BIN/quantavirt-mb.elf -m 128M -serial stdio"
    exit 0
fi

echo -e "${GREEN}[1/4]${NC} Creating ISO directory structure..."
rm -rf "$ISO_DIR"
mkdir -p "$ISO_DIR/boot/grub"

echo -e "${GREEN}[2/4]${NC} Copying kernel..."
cp "$BOOT_BIN/quantavirt-mb.elf" "$ISO_DIR/boot/quantavirt.elf"

echo -e "${GREEN}[3/4]${NC} Creating GRUB configuration..."
cat > "$ISO_DIR/boot/grub/grub.cfg" << 'GRUBCFG'
# QuantaVirt GRUB Configuration
set timeout=3
set default=0

# Color scheme
set menu_color_normal=white/black
set menu_color_highlight=black/light-gray

menuentry "QuantaVirt Hypervisor v1.0.0" {
    echo "Loading QuantaVirt..."
    multiboot2 /boot/quantavirt.elf
    boot
}

menuentry "QuantaVirt (Serial Console Debug)" {
    echo "Loading QuantaVirt with serial console..."
    multiboot2 /boot/quantavirt.elf console=serial debug=1
    boot
}

menuentry "QuantaVirt (VGA Only)" {
    echo "Loading QuantaVirt with VGA output..."
    multiboot2 /boot/quantavirt.elf console=vga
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
    echo "  qemu-system-x86_64 -cdrom $ISO_OUTPUT -m 128M -serial stdio"
    echo ""
    echo "Or with VGA display:"
    echo "  qemu-system-x86_64 -cdrom $ISO_OUTPUT -m 128M"
else
    echo -e "${RED}Error: Failed to create ISO${NC}"
    exit 1
fi
