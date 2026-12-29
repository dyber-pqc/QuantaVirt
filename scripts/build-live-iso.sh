#!/bin/bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
# Copyright (c) 2024-2026 Dyber, Inc. All rights reserved.
#
# QuantaVirt Live ISO Builder
# Creates a hybrid bootable ISO (BIOS + UEFI) for bare-metal deployment.
# The ISO can be burned to DVD or written to USB with dd.
#
# Usage: ./scripts/build-live-iso.sh [output.iso]

set -euo pipefail

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
readonly BUILD_DIR="$ROOT_DIR/build-kernel"
readonly KERNEL_ELF="$BUILD_DIR/kernel/quantavirt-mb.elf"
readonly BIOS_BIN="$ROOT_DIR/firmware/dyber-bios/bios.bin"
readonly PQC_SIG="$BUILD_DIR/quantavirt.sig"
readonly CONFIG_EXAMPLE="$ROOT_DIR/tools/quantacenter/quantacenter.toml.example"
readonly GRUB_THEME="$ROOT_DIR/boot/grub/themes/dyber"
readonly QUANTAVIRT_VERSION="1.0.1"

# Colors
readonly RED='\033[0;31m'
readonly GREEN='\033[0;32m'
readonly YELLOW='\033[1;33m'
readonly CYAN='\033[0;36m'
readonly NC='\033[0m'

# ---------------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------------
log_info()  { echo -e "${GREEN}[INFO]${NC}  $*"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC}  $*"; }
log_error() { echo -e "${RED}[ERROR]${NC} $*"; }
die()       { log_error "$@"; exit 1; }

usage() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS] [output.iso]

Build a hybrid bootable ISO containing the QuantaVirt hypervisor.
Supports both BIOS and UEFI boot. Can be burned to DVD or written to USB.

Options:
  --include-tools     Include Rust management tools (if built)
  -h, --help          Show this help message

Examples:
  $(basename "$0")                          # quantavirt-live.iso
  $(basename "$0") quantavirt-v1.0.1.iso    # custom output name
EOF
    exit 0
}

cleanup() {
    rm -rf "${ISO_STAGING:-}" 2>/dev/null || true
}
trap cleanup EXIT

# ---------------------------------------------------------------------------
# Parse arguments
# ---------------------------------------------------------------------------
OUTPUT_ISO="quantavirt-live.iso"
INCLUDE_TOOLS=false
while [[ $# -gt 0 ]]; do
    case "$1" in
        --include-tools) INCLUDE_TOOLS=true; shift ;;
        -h|--help)       usage ;;
        -*)              die "Unknown option: $1" ;;
        *)               OUTPUT_ISO="$1"; shift ;;
    esac
done

# ---------------------------------------------------------------------------
# Prerequisite checks
# ---------------------------------------------------------------------------
echo -e "${CYAN}========================================${NC}"
echo -e "${CYAN} QuantaVirt Live ISO Builder${NC}"
echo -e "${CYAN}========================================${NC}"
echo ""

log_info "Checking prerequisites..."

for cmd in xorriso grub-mkrescue; do
    if ! command -v "$cmd" &>/dev/null; then
        die "$cmd not found. Install with:
  sudo apt install grub-pc-bin grub-efi-amd64-bin grub-common xorriso mtools"
    fi
done

if [ ! -f "$KERNEL_ELF" ]; then
    die "Kernel not found at $KERNEL_ELF
Build the kernel first:
  cd build-kernel && make -j\$(nproc) quantavirt-mb.elf"
fi

# ---------------------------------------------------------------------------
# Step 1: Create staging directory
# ---------------------------------------------------------------------------
log_info "[1/4] Creating ISO directory structure..."
ISO_STAGING=$(mktemp -d /tmp/qv-iso.XXXXXX)

mkdir -p "$ISO_STAGING/boot/grub"
mkdir -p "$ISO_STAGING/etc/quantavirt"
mkdir -p "$ISO_STAGING/usr/bin"

# ---------------------------------------------------------------------------
# Step 2: Copy files
# ---------------------------------------------------------------------------
log_info "[2/4] Copying files..."

# Hypervisor kernel (required)
cp "$KERNEL_ELF" "$ISO_STAGING/boot/quantavirt-mb.elf"
log_info "  Copied: quantavirt-mb.elf ($(du -h "$KERNEL_ELF" | cut -f1))"

# PQC boot manifest. These images load no modules besides the signature, so
# the manifest covers the hypervisor alone. Sign with QV_SIGN_KEY (an
# ML-DSA-65 secret key matching the public key the kernel was built with);
# otherwise use a prebuilt $PQC_SIG made for this exact ELF.
SIGNED_SIG=""
if [ -n "${QV_SIGN_KEY:-}" ]; then
    SIGN_TOOL="${QV_SIGN_TOOL:-$ROOT_DIR/tools/pqc-sign/sign-kernel}"
    [ -x "$SIGN_TOOL" ] || make -C "$ROOT_DIR/tools/pqc-sign" sign-kernel >/dev/null
    SIGNED_SIG="$(mktemp)"
    # Sign each hypervisor command line the GRUB menu below uses (also the
    # ones install-to-disk.sh writes, since it copies this signature).
    "$SIGN_TOOL" --key "$QV_SIGN_KEY" --elf "$KERNEL_ELF" --svn "${QV_SVN:-1}" --output "$SIGNED_SIG" \
        --cmdline "" --cmdline "debug" --cmdline "console=ttyS0,115200"
elif [ -f "$PQC_SIG" ]; then
    SIGNED_SIG="$PQC_SIG"
    log_warn "  Using prebuilt $PQC_SIG: it must have been signed for this exact kernel ELF"
else
    log_warn "  No signature (set QV_SIGN_KEY): a kernel built with QV_SECURE_BOOT_ENFORCE=ON will refuse to boot"
fi
HAS_SIG=""
if [ -n "$SIGNED_SIG" ]; then
    cp "$SIGNED_SIG" "$ISO_STAGING/boot/quantavirt.sig"
    log_info "  Copied: quantavirt.sig ($(du -h "$SIGNED_SIG" | cut -f1))"
    HAS_SIG="yes"
fi

# Boot menu theme
mkdir -p "$ISO_STAGING/boot/grub/themes"
cp -r "$GRUB_THEME" "$ISO_STAGING/boot/grub/themes/"
rm -f "$ISO_STAGING/boot/grub/themes/dyber/make-assets.py"
log_info "  Copied: boot menu theme"

# Dyber BIOS firmware (optional)
if [ -f "$BIOS_BIN" ]; then
    cp "$BIOS_BIN" "$ISO_STAGING/boot/bios.bin"
    log_info "  Copied: bios.bin ($(du -h "$BIOS_BIN" | cut -f1))"
fi

# Default configuration
if [ -f "$CONFIG_EXAMPLE" ]; then
    cp "$CONFIG_EXAMPLE" "$ISO_STAGING/etc/quantavirt/quantacenter.toml"
    log_info "  Copied: quantacenter.toml"
fi

# Include the disk installer script
INSTALLER="$ROOT_DIR/scripts/install-to-disk.sh"
if [ -f "$INSTALLER" ]; then
    cp "$INSTALLER" "$ISO_STAGING/usr/bin/quantavirt-install"
    chmod 755 "$ISO_STAGING/usr/bin/quantavirt-install"
    log_info "  Copied: quantavirt-install (disk installer)"
fi

# Rust management tools (optional)
if [ "$INCLUDE_TOOLS" = true ]; then
    RUST_TARGET_DIR="$ROOT_DIR/target/release"
    for bin in quantacenterd quantavirt quantavirt-agent; do
        bin_path="$RUST_TARGET_DIR/$bin"
        if [ -f "$bin_path" ]; then
            cp "$bin_path" "$ISO_STAGING/usr/bin/$bin"
            chmod 755 "$ISO_STAGING/usr/bin/$bin"
            log_info "  Copied: $bin ($(du -h "$bin_path" | cut -f1))"
        else
            log_warn "  Skipped: $bin (not built)"
        fi
    done
fi

# ---------------------------------------------------------------------------
# Step 3: GRUB configuration
# ---------------------------------------------------------------------------
log_info "[3/4] Creating GRUB configuration..."

SIG_MODULE=""
if [ -n "$HAS_SIG" ]; then
    SIG_MODULE="    module2 /boot/quantavirt.sig"
fi

cat > "$ISO_STAGING/boot/grub/grub.cfg" <<GRUBEOF
# QuantaVirt Live ISO — GRUB2 Configuration
# Generated by build-live-iso.sh

set timeout=5
set default=0

insmod all_video
insmod gfxterm

if loadfont unicode ; then
    set gfxmode=auto
    terminal_output gfxterm
    if [ -f /boot/grub/themes/dyber/theme.cfg ]; then
        source /boot/grub/themes/dyber/theme.cfg
    fi
fi

menuentry "QuantaVirt Hypervisor v${QUANTAVIRT_VERSION}" {
    multiboot2 /boot/quantavirt-mb.elf
${SIG_MODULE}
    boot
}

menuentry "QuantaVirt Hypervisor (Debug)" {
    multiboot2 /boot/quantavirt-mb.elf debug
${SIG_MODULE}
    boot
}

menuentry "QuantaVirt Hypervisor (Serial Console)" {
    multiboot2 /boot/quantavirt-mb.elf console=ttyS0,115200
${SIG_MODULE}
    boot
}

menuentry "Reboot" {
    reboot
}

menuentry "Halt" {
    halt
}
GRUBEOF

# ---------------------------------------------------------------------------
# Step 4: Build hybrid ISO
# ---------------------------------------------------------------------------
log_info "[4/4] Building hybrid ISO with grub-mkrescue..."

grub-mkrescue -o "$OUTPUT_ISO" "$ISO_STAGING" \
    -- -volid "QUANTAVIRT" 2>/dev/null

if [ ! -f "$OUTPUT_ISO" ]; then
    die "Failed to create ISO"
fi

ISO_SIZE=$(du -h "$OUTPUT_ISO" | cut -f1)

echo ""
echo -e "${GREEN}========================================${NC}"
echo -e "${GREEN} Live ISO Created Successfully!${NC}"
echo -e "${GREEN}========================================${NC}"
echo ""
echo -e " Output: ${YELLOW}$OUTPUT_ISO${NC}"
echo -e " Size:   ${YELLOW}$ISO_SIZE${NC}"
echo -e " Boot:   ${YELLOW}BIOS + UEFI (hybrid)${NC}"
echo ""
echo -e " ${CYAN}Test with QEMU:${NC}"
echo -e "   qemu-system-x86_64 -cdrom $OUTPUT_ISO -m 128M -serial stdio -display none"
echo ""
echo -e " ${CYAN}Write to USB drive:${NC}"
echo -e "   sudo dd if=$OUTPUT_ISO of=/dev/sdX bs=4M status=progress"
echo ""
echo -e " ${CYAN}Burn to DVD:${NC}"
echo -e "   wodim -v dev=/dev/sr0 $OUTPUT_ISO"
echo ""
echo -e " ${CYAN}Boot on bare metal:${NC}"
echo -e "   1. Insert USB/DVD"
echo -e "   2. Enter BIOS/UEFI setup (F2/F12/DEL)"
echo -e "   3. Set boot priority to USB/DVD"
echo -e "   4. Save and reboot"
echo ""
echo -e " ${CYAN}Supported hardware:${NC}"
echo -e "   - AMD EPYC / Ryzen (SVM + NPT)"
echo -e "   - Intel Xeon / Core (VMX + EPT)"
echo ""
