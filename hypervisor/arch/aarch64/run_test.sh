#!/bin/bash
# ===========================================================================
# QuantaVirt AArch64 - QEMU Test Setup and Run
# ===========================================================================

set -e

echo "============================================"
echo "  QuantaVirt AArch64 QEMU Test"
echo "============================================"
echo ""

# Check for QEMU
if ! command -v qemu-system-aarch64 &> /dev/null; then
    echo "ERROR: qemu-system-aarch64 not found!"
    echo ""
    echo "Install with:"
    echo "  sudo apt install qemu-system-arm"
    exit 1
fi

# Check for cross compiler
if ! command -v aarch64-linux-gnu-gcc &> /dev/null; then
    echo "ERROR: aarch64-linux-gnu-gcc not found!"
    echo ""
    echo "Install with:"
    echo "  sudo apt install gcc-aarch64-linux-gnu"
    exit 1
fi

# Check if library exists
if [ ! -f "../build/out/libarch_aarch64.a" ]; then
    echo "ERROR: libarch_aarch64.a not found!"
    echo ""
    echo "Build the main library first:"
    echo "  cd /mnt/d/quantavirt/quantavirt/hypervisor/arch/aarch64"
    echo "  make clean && make"
    exit 1
fi

echo "Building test..."
make clean
make

echo ""
echo "============================================"
echo "  Starting QEMU..."
echo "  (Press Ctrl+A, then X to exit)"
echo "============================================"
echo ""

make run
