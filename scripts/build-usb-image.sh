#!/bin/bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
# Copyright (c) 2024-2026 Dyber, Inc. All rights reserved.
#
# QuantaVirt USB Image Builder
# Creates a bootable USB disk image for bare-metal deployment
# on AMD EPYC (SVM+NPT) or Intel Xeon (VMX+EPT) hardware.
#
# Usage: ./scripts/build-usb-image.sh [output.img] [--size SIZE]
#
# The resulting .img can be written to a USB drive with:
#   sudo dd if=quantavirt-usb.img of=/dev/sdX bs=4M status=progress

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

# Defaults
OUTPUT_IMG="quantavirt-usb.img"
IMG_SIZE="2G"
ESP_SIZE_MB=512

# ---------------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------------
log_info()  { echo -e "${GREEN}[INFO]${NC}  $*"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC}  $*"; }
log_error() { echo -e "${RED}[ERROR]${NC} $*"; }
die()       { log_error "$@"; exit 1; }

usage() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS] [output.img]

Build a bootable USB disk image containing the QuantaVirt hypervisor.

Options:
  --size SIZE       Image size (default: 2G). Accepts K, M, G suffixes.
  --no-uefi         Skip EFI System Partition (BIOS-only boot)
  -h, --help        Show this help message

Examples:
  $(basename "$0")                              # quantavirt-usb.img, 2G
  $(basename "$0") deploy.img --size 4G         # deploy.img, 4G
  $(basename "$0") --size 1G /tmp/test.img      # /tmp/test.img, 1G
EOF
    exit 0
}

cleanup() {
    local exit_code=$?
    if [ -n "${LOOP_DEV:-}" ]; then
        log_info "Cleaning up loop device $LOOP_DEV ..."
        sudo umount "${MNT_ESP:-}" 2>/dev/null || true
        sudo umount "${MNT_ROOT:-}" 2>/dev/null || true
        sudo losetup -d "$LOOP_DEV" 2>/dev/null || true
    fi
    [ -n "${MNT_ESP:-}" ]  && rmdir "$MNT_ESP"  2>/dev/null || true
    [ -n "${MNT_ROOT:-}" ] && rmdir "$MNT_ROOT" 2>/dev/null || true
    if [ $exit_code -ne 0 ] && [ -f "$OUTPUT_IMG" ]; then
        rm -f "$OUTPUT_IMG"
    fi
    exit $exit_code
}
trap cleanup EXIT

# ---------------------------------------------------------------------------
# Parse arguments
# ---------------------------------------------------------------------------
NO_UEFI=false
while [[ $# -gt 0 ]]; do
    case "$1" in
        --size)     IMG_SIZE="$2"; shift 2 ;;
        --no-uefi)  NO_UEFI=true; shift ;;
        -h|--help)  usage ;;
        -*)         die "Unknown option: $1" ;;
        *)          OUTPUT_IMG="$1"; shift ;;
    esac
done

# ---------------------------------------------------------------------------
# Prerequisite checks
# ---------------------------------------------------------------------------
echo -e "${CYAN}========================================${NC}"
echo -e "${CYAN} QuantaVirt USB Image Builder${NC}"
echo -e "${CYAN}========================================${NC}"
echo ""

log_info "Checking prerequisites..."

MISSING_PKGS=()
for cmd in parted mkfs.ext4 mkfs.vfat grub-install losetup; do
    if ! command -v "$cmd" &>/dev/null; then
        MISSING_PKGS+=("$cmd")
    fi
done

if [ ${#MISSING_PKGS[@]} -gt 0 ]; then
    die "Missing required tools: ${MISSING_PKGS[*]}
Install with:
  sudo apt install grub-pc-bin grub-efi-amd64-bin grub-common \\
                   parted dosfstools e2fsprogs mtools"
fi

if [ ! -f "$KERNEL_ELF" ]; then
    die "Kernel not found at $KERNEL_ELF
Build the kernel first:
  cd build-kernel && make -j\$(nproc) quantavirt-mb.elf"
fi

if [ "$(id -u)" -ne 0 ] && ! sudo -n true 2>/dev/null; then
    log_warn "This script requires sudo for partitioning and loop devices."
    log_warn "You may be prompted for your password."
fi

# ---------------------------------------------------------------------------
# Step 1: Create raw disk image
# ---------------------------------------------------------------------------
log_info "[1/6] Creating ${IMG_SIZE} disk image: $OUTPUT_IMG"
truncate -s "$IMG_SIZE" "$OUTPUT_IMG"

# ---------------------------------------------------------------------------
# Step 2: Partition the image
# ---------------------------------------------------------------------------
log_info "[2/6] Partitioning image..."

if [ "$NO_UEFI" = true ]; then
    # MBR-only: single ext4 partition
    sudo parted -s "$OUTPUT_IMG" \
        mklabel msdos \
        mkpart primary ext4 1MiB 100%
    sudo parted -s "$OUTPUT_IMG" set 1 boot on
else
    # GPT: ESP (FAT32) + root (ext4), with BIOS boot partition for legacy
    sudo parted -s "$OUTPUT_IMG" \
        mklabel gpt \
        mkpart bios_grub 1MiB 2MiB \
        mkpart esp fat32 2MiB "${ESP_SIZE_MB}MiB" \
        mkpart root ext4 "${ESP_SIZE_MB}MiB" 100%
    sudo parted -s "$OUTPUT_IMG" \
        set 1 bios_grub on \
        set 2 esp on
fi

# ---------------------------------------------------------------------------
# Step 3: Set up loop device and format
# ---------------------------------------------------------------------------
log_info "[3/6] Setting up loop device and formatting partitions..."
LOOP_DEV=$(sudo losetup --find --show --partscan "$OUTPUT_IMG")
log_info "  Loop device: $LOOP_DEV"

# Wait for partition devices to appear
sleep 1

if [ "$NO_UEFI" = true ]; then
    PART_ROOT="${LOOP_DEV}p1"
    sudo mkfs.ext4 -q -L "quantavirt" "$PART_ROOT"
else
    PART_BIOS="${LOOP_DEV}p1"   # bios_grub - no filesystem
    PART_ESP="${LOOP_DEV}p2"
    PART_ROOT="${LOOP_DEV}p3"
    sudo mkfs.vfat -F 32 -n "QVESP" "$PART_ESP"
    sudo mkfs.ext4 -q -L "quantavirt" "$PART_ROOT"
fi

# ---------------------------------------------------------------------------
# Step 4: Mount and copy files
# ---------------------------------------------------------------------------
log_info "[4/6] Mounting partitions and copying files..."

MNT_ROOT=$(mktemp -d /tmp/qv-root.XXXXXX)
sudo mount "$PART_ROOT" "$MNT_ROOT"

if [ "$NO_UEFI" = false ]; then
    MNT_ESP=$(mktemp -d /tmp/qv-esp.XXXXXX)
    sudo mount "$PART_ESP" "$MNT_ESP"
fi

# --- Root partition layout ---
sudo mkdir -p "$MNT_ROOT/boot/grub"
sudo mkdir -p "$MNT_ROOT/etc/quantavirt"
sudo mkdir -p "$MNT_ROOT/usr/bin"
sudo mkdir -p "$MNT_ROOT/var/lib/quantavirt"
sudo mkdir -p "$MNT_ROOT/var/log/quantavirt"

# Hypervisor kernel
sudo cp "$KERNEL_ELF" "$MNT_ROOT/boot/quantavirt-mb.elf"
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
    # Sign each hypervisor command line the GRUB menu below uses, plus the
    # serial-console one install-to-disk.sh writes (it copies this signature).
    "$SIGN_TOOL" --key "$QV_SIGN_KEY" --elf "$KERNEL_ELF" --svn "${QV_SVN:-1}" --output "$SIGNED_SIG" \
        --cmdline "" --cmdline "debug" --cmdline "console=ttyS0,115200"
elif [ -f "$PQC_SIG" ]; then
    SIGNED_SIG="$PQC_SIG"
    log_warn "  Using prebuilt $PQC_SIG: it must have been signed for this exact kernel ELF"
else
    log_warn "  No signature (set QV_SIGN_KEY): a kernel built with QV_SECURE_BOOT_ENFORCE=ON will refuse to boot"
fi
if [ -n "$SIGNED_SIG" ]; then
    sudo cp "$SIGNED_SIG" "$MNT_ROOT/boot/quantavirt.sig"
    log_info "  Copied: quantavirt.sig ($(du -h "$SIGNED_SIG" | cut -f1))"
fi

# Boot menu theme
sudo mkdir -p "$MNT_ROOT/boot/grub/themes"
sudo cp -r "$GRUB_THEME" "$MNT_ROOT/boot/grub/themes/"
sudo rm -f "$MNT_ROOT/boot/grub/themes/dyber/make-assets.py"
log_info "  Copied: boot menu theme"

# Dyber BIOS firmware (optional)
if [ -f "$BIOS_BIN" ]; then
    sudo cp "$BIOS_BIN" "$MNT_ROOT/boot/bios.bin"
    log_info "  Copied: bios.bin ($(du -h "$BIOS_BIN" | cut -f1))"
fi

# Default configuration
if [ -f "$CONFIG_EXAMPLE" ]; then
    sudo cp "$CONFIG_EXAMPLE" "$MNT_ROOT/etc/quantavirt/quantacenter.toml"
    log_info "  Copied: quantacenter.toml"
fi

# Rust management tools (optional, if built)
RUST_TARGET_DIR="$ROOT_DIR/target/release"
for bin in quantacenterd quantavirt quantavirt-agent; do
    bin_path="$RUST_TARGET_DIR/$bin"
    if [ -f "$bin_path" ]; then
        sudo cp "$bin_path" "$MNT_ROOT/usr/bin/$bin"
        sudo chmod 755 "$MNT_ROOT/usr/bin/$bin"
        log_info "  Copied: $bin ($(du -h "$bin_path" | cut -f1))"
    else
        log_warn "  Skipped: $bin (not built — run 'cargo build --release')"
    fi
done

# ---------------------------------------------------------------------------
# Step 5: GRUB configuration and installation
# ---------------------------------------------------------------------------
log_info "[5/6] Installing GRUB bootloader..."

# Write GRUB configuration
SIG_MODULE=""
if [ -n "$SIGNED_SIG" ]; then
    SIG_MODULE="    module2 /boot/quantavirt.sig"
fi

sudo tee "$MNT_ROOT/boot/grub/grub.cfg" > /dev/null <<GRUBEOF
# QuantaVirt GRUB2 Configuration — Bare-Metal Deployment
# Generated by build-usb-image.sh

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

menuentry "Reboot" {
    reboot
}

menuentry "Halt" {
    halt
}
GRUBEOF

# Install GRUB for BIOS boot
GRUB_INSTALL_ARGS=(
    --target=i386-pc
    --boot-directory="$MNT_ROOT/boot"
    --recheck
    --no-floppy
)
sudo grub-install "${GRUB_INSTALL_ARGS[@]}" "$LOOP_DEV" 2>/dev/null \
    && log_info "  GRUB BIOS: installed" \
    || log_warn "  GRUB BIOS: skipped (grub-pc-bin may not be installed)"

# Install GRUB for UEFI boot
if [ "$NO_UEFI" = false ]; then
    sudo mkdir -p "$MNT_ESP/EFI/BOOT"
    # Copy grub EFI binary
    GRUB_EFI_SRC=""
    for candidate in \
        /usr/lib/grub/x86_64-efi/monolithic/grubx64.efi \
        /usr/lib/grub/x86_64-efi-signed/grubx64.efi.signed \
        /usr/share/grub/x86_64-efi/grubx64.efi; do
        if [ -f "$candidate" ]; then
            GRUB_EFI_SRC="$candidate"
            break
        fi
    done

    if [ -n "$GRUB_EFI_SRC" ]; then
        sudo cp "$GRUB_EFI_SRC" "$MNT_ESP/EFI/BOOT/BOOTX64.EFI"
        log_info "  GRUB UEFI: installed from $GRUB_EFI_SRC"
    else
        # Build a standalone GRUB EFI image
        if command -v grub-mkstandalone &>/dev/null; then
            sudo grub-mkstandalone \
                --format=x86_64-efi \
                --output="$MNT_ESP/EFI/BOOT/BOOTX64.EFI" \
                --locales="" \
                --fonts="" \
                "boot/grub/grub.cfg=$MNT_ROOT/boot/grub/grub.cfg" \
                2>/dev/null \
                && log_info "  GRUB UEFI: built standalone EFI image" \
                || log_warn "  GRUB UEFI: failed (install grub-efi-amd64-bin)"
        else
            log_warn "  GRUB UEFI: skipped (no EFI binary found)"
            log_warn "  Install: sudo apt install grub-efi-amd64-bin"
        fi
    fi

    # Also place grub.cfg on the ESP for UEFI discovery
    sudo mkdir -p "$MNT_ESP/boot/grub"
    sudo cp "$MNT_ROOT/boot/grub/grub.cfg" "$MNT_ESP/boot/grub/grub.cfg"
fi

# ---------------------------------------------------------------------------
# Step 6: Unmount and finalize
# ---------------------------------------------------------------------------
log_info "[6/6] Finalizing image..."

sync
if [ "$NO_UEFI" = false ] && [ -n "${MNT_ESP:-}" ]; then
    sudo umount "$MNT_ESP"
fi
sudo umount "$MNT_ROOT"
sudo losetup -d "$LOOP_DEV"
LOOP_DEV=""  # Prevent cleanup trap from double-detaching

IMG_ACTUAL_SIZE=$(du -h "$OUTPUT_IMG" | cut -f1)

echo ""
echo -e "${GREEN}========================================${NC}"
echo -e "${GREEN} USB Image Created Successfully!${NC}"
echo -e "${GREEN}========================================${NC}"
echo ""
echo -e " Output: ${YELLOW}$OUTPUT_IMG${NC}"
echo -e " Size:   ${YELLOW}$IMG_ACTUAL_SIZE${NC} (sparse, ${IMG_SIZE} max)"
echo -e " Boot:   ${YELLOW}BIOS + UEFI${NC}"
echo ""
echo -e " ${CYAN}Write to USB drive:${NC}"
echo -e "   Linux:   sudo dd if=$OUTPUT_IMG of=/dev/sdX bs=4M status=progress"
echo -e "   Windows: Use Rufus or balenaEtcher to write $OUTPUT_IMG"
echo ""
echo -e " ${CYAN}Boot on bare metal:${NC}"
echo -e "   1. Insert USB drive"
echo -e "   2. Enter BIOS/UEFI setup (F2/F12/DEL)"
echo -e "   3. Set boot priority to USB"
echo -e "   4. Save and reboot"
echo ""
echo -e " ${CYAN}Supported hardware:${NC}"
echo -e "   - AMD EPYC / Ryzen (SVM + NPT)"
echo -e "   - Intel Xeon / Core (VMX + EPT)"
echo ""
