#!/bin/bash
# ===========================================================================
# QuantaVirt Boot System Test Script
# Run from WSL: cd /mnt/d/QuantaVirt/quantavirt/boot && ./test_boot.sh
# ===========================================================================

set -e  # Exit on error

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR"

echo "=========================================="
echo " QuantaVirt Boot System Test"
echo "=========================================="
echo ""

# Check dependencies
echo "[1/5] Checking dependencies..."
MISSING=""
command -v nasm >/dev/null 2>&1 || MISSING="$MISSING nasm"
command -v gcc >/dev/null 2>&1 || MISSING="$MISSING gcc"
command -v make >/dev/null 2>&1 || MISSING="$MISSING make"
command -v qemu-system-x86_64 >/dev/null 2>&1 || MISSING="$MISSING qemu-system-x86"

if [ -n "$MISSING" ]; then
    echo "ERROR: Missing dependencies:$MISSING"
    echo ""
    echo "Install with: sudo apt install$MISSING"
    exit 1
fi
echo "      Dependencies OK"
echo ""

# Clean previous build
echo "[2/5] Cleaning previous build..."
make clean >/dev/null 2>&1 || true
echo "      Clean complete"
echo ""

# Build boot components
echo "[3/5] Building boot components..."
if make all 2>&1; then
    echo "      Build SUCCESSFUL"
else
    echo "ERROR: Build failed!"
    exit 1
fi
echo ""

# Build test artifacts
echo "[4/5] Building test artifacts..."
cd test
if make all 2>&1; then
    echo "      Test build SUCCESSFUL"
else
    echo "ERROR: Test build failed!"
    exit 1
fi
echo ""

# Verify builds
echo "[5/5] Verifying builds..."
make verify-bootloader 2>&1 | grep -E "(Size|Boot signature|PASS|FAIL)"
make verify-kernel 2>&1 | grep -E "(Size|Magic|PASS)"
echo ""

echo "=========================================="
echo " BUILD COMPLETE - Ready for Testing"
echo "=========================================="
echo ""
echo "To run the BIOS boot test with display:"
echo "  cd test && make test-bios-gui"
echo ""
echo "To run without display (serial output):"
echo "  cd test && make test-bios"
echo ""
echo "To debug with GDB:"
echo "  cd test && make test-bios-debug"
echo "  # In another terminal:"
echo "  # gdb -ex 'target remote :1234' -ex 'set arch i8086'"
echo ""

# Ask if user wants to run test now
read -p "Run BIOS boot test now? [Y/n] " -n 1 -r
echo ""
if [[ $REPLY =~ ^[Yy]$ ]] || [[ -z $REPLY ]]; then
    echo ""
    echo "Starting QEMU... (Close window or Ctrl+C to exit)"
    echo ""
    make test-bios-gui
fi
