#!/bin/bash
# Quick QEMU test for QuantaVirt multiboot kernel
# Uses QEMU's built-in multiboot support

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
KERNEL="$ROOT_DIR/build/boot/bin/quantavirt-mb.elf"

if [ ! -f "$KERNEL" ]; then
    echo "Error: Kernel not found at $KERNEL"
    echo "Run 'make all' in boot/ directory first"
    exit 1
fi

echo "========================================="
echo " QuantaVirt QEMU Test"
echo "========================================="
echo "Kernel: $KERNEL"
echo ""
echo "Press Ctrl+A then X to exit QEMU"
echo "========================================="
echo ""

# Method 1: Try with -kernel and multiboot quirks
# The key is using -machine type with multiboot support
qemu-system-x86_64 \
    -machine q35 \
    -cpu qemu64,+rdrand \
    -m 128M \
    -kernel "$KERNEL" \
    -append "console=serial" \
    -serial stdio \
    -display none \
    -no-reboot \
    -d guest_errors \
    2>&1 || {
        echo ""
        echo "Direct kernel boot failed. Trying alternative method..."
        echo ""
        
        # Method 2: Create a minimal disk image with GRUB
        # This requires grub-mkrescue to be installed
        if command -v grub-mkrescue &> /dev/null; then
            "$SCRIPT_DIR/create-test-iso.sh"
            ISO="$ROOT_DIR/build/quantavirt-test.iso"
            if [ -f "$ISO" ]; then
                qemu-system-x86_64 \
                    -cdrom "$ISO" \
                    -m 128M \
                    -serial stdio \
                    -display none \
                    -no-reboot
            fi
        else
            echo "Install GRUB tools: sudo apt install grub-pc-bin grub-common xorriso"
            exit 1
        fi
    }
