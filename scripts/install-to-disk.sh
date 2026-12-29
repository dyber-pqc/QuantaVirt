#!/bin/bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
# Copyright (c) 2024-2026 Dyber, Inc. All rights reserved.
#
# QuantaVirt Disk Installer
# Run from the QuantaVirt live USB/ISO to install to a target disk.
# Similar to Proxmox VE installer but text-mode.
#
# Usage: ./install-to-disk.sh /dev/sdX
#   or:  quantavirt-install /dev/sdX

set -euo pipefail

readonly QUANTAVIRT_VERSION="1.0.1"

# Source paths — when running from live media these are on the ISO/USB
readonly LIVE_KERNEL="/boot/quantavirt-mb.elf"
readonly LIVE_SIG="/boot/quantavirt.sig"
readonly LIVE_BIOS="/boot/bios.bin"
readonly LIVE_CONFIG="/etc/quantavirt/quantacenter.toml"
readonly LIVE_TOOLS_DIR="/usr/bin"
readonly LIVE_THEME="/boot/grub/themes/dyber"

# Target layout
readonly ESP_SIZE_MB=512
readonly SWAP_SIZE_MB=4096

# Colors
readonly RED='\033[0;31m'
readonly GREEN='\033[0;32m'
readonly YELLOW='\033[1;33m'
readonly CYAN='\033[0;36m'
readonly BOLD='\033[1m'
readonly NC='\033[0m'

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
log_info()  { echo -e "${GREEN}[INFO]${NC}  $*"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC}  $*"; }
log_error() { echo -e "${RED}[ERROR]${NC} $*"; }
die()       { log_error "$@"; exit 1; }

usage() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS] /dev/sdX

Install QuantaVirt hypervisor to a target disk.
Run this from the QuantaVirt live USB or ISO environment.

  WARNING: This will ERASE ALL DATA on the target disk!

Options:
  --no-swap           Skip swap partition
  --swap-size SIZE    Swap partition size in MB (default: 4096)
  --yes               Skip confirmation prompt
  -h, --help          Show this help message

Examples:
  $(basename "$0") /dev/sda
  $(basename "$0") --swap-size 8192 /dev/nvme0n1
  $(basename "$0") --no-swap --yes /dev/vda
EOF
    exit 0
}

cleanup() {
    local exit_code=$?
    log_info "Cleaning up mounts..."
    umount "${MNT_TARGET}/boot/efi" 2>/dev/null || true
    umount "${MNT_TARGET}" 2>/dev/null || true
    [ -n "${MNT_TARGET:-}" ] && rmdir "$MNT_TARGET" 2>/dev/null || true
    exit $exit_code
}
trap cleanup EXIT

# ---------------------------------------------------------------------------
# Parse arguments
# ---------------------------------------------------------------------------
TARGET_DISK=""
NO_SWAP=false
SWAP_MB=$SWAP_SIZE_MB
AUTO_YES=false

while [[ $# -gt 0 ]]; do
    case "$1" in
        --no-swap)     NO_SWAP=true; shift ;;
        --swap-size)   SWAP_MB="$2"; shift 2 ;;
        --yes)         AUTO_YES=true; shift ;;
        -h|--help)     usage ;;
        -*)            die "Unknown option: $1" ;;
        /dev/*)        TARGET_DISK="$1"; shift ;;
        *)             die "Invalid argument: $1 (expected /dev/sdX)" ;;
    esac
done

# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------
echo -e "${CYAN}========================================${NC}"
echo -e "${CYAN} QuantaVirt Disk Installer v${QUANTAVIRT_VERSION}${NC}"
echo -e "${CYAN}========================================${NC}"
echo ""

if [ "$(id -u)" -ne 0 ]; then
    die "This installer must be run as root (sudo)."
fi

if [ -z "$TARGET_DISK" ]; then
    log_error "No target disk specified."
    echo ""
    echo "Available disks:"
    lsblk -d -o NAME,SIZE,MODEL,TRAN 2>/dev/null || fdisk -l 2>/dev/null | grep "^Disk /dev/"
    echo ""
    die "Usage: $(basename "$0") /dev/sdX"
fi

if [ ! -b "$TARGET_DISK" ]; then
    die "$TARGET_DISK is not a valid block device."
fi

# Refuse to install on the boot disk
BOOT_DISK=""
if [ -f /proc/mounts ]; then
    BOOT_DISK=$(grep ' / ' /proc/mounts | head -1 | awk '{print $1}' | sed 's/[0-9]*$//' | sed 's/p[0-9]*$//')
fi
if [ -n "$BOOT_DISK" ] && [ "$TARGET_DISK" = "$BOOT_DISK" ]; then
    die "Refusing to install on $TARGET_DISK — it is the currently booted disk!"
fi

# Check that we have the kernel to install
KERNEL_SRC=""
for candidate in "$LIVE_KERNEL" "/cdrom/boot/quantavirt-mb.elf" "/mnt/boot/quantavirt-mb.elf"; do
    if [ -f "$candidate" ]; then
        KERNEL_SRC="$candidate"
        break
    fi
done
if [ -z "$KERNEL_SRC" ]; then
    die "Cannot find quantavirt-mb.elf. Are you running from the live ISO/USB?"
fi

# ---------------------------------------------------------------------------
# Confirmation
# ---------------------------------------------------------------------------
DISK_SIZE=$(lsblk -dn -o SIZE "$TARGET_DISK" 2>/dev/null || echo "unknown")
DISK_MODEL=$(lsblk -dn -o MODEL "$TARGET_DISK" 2>/dev/null || echo "unknown")

echo -e " ${BOLD}Target disk:${NC}  $TARGET_DISK"
echo -e " ${BOLD}Disk size:${NC}    $DISK_SIZE"
echo -e " ${BOLD}Disk model:${NC}   $DISK_MODEL"
echo ""
echo -e " ${RED}${BOLD}WARNING: ALL DATA ON $TARGET_DISK WILL BE DESTROYED!${NC}"
echo ""

if [ "$AUTO_YES" != true ]; then
    read -rp "Type 'yes' to continue: " CONFIRM
    if [ "$CONFIRM" != "yes" ]; then
        echo "Installation cancelled."
        exit 0
    fi
fi

echo ""

# ---------------------------------------------------------------------------
# Step 1: Partition the target disk
# ---------------------------------------------------------------------------
log_info "[1/5] Partitioning $TARGET_DISK..."

# Wipe existing partition table
wipefs -a -f "$TARGET_DISK" >/dev/null 2>&1 || true

if [ "$NO_SWAP" = true ]; then
    parted -s "$TARGET_DISK" \
        mklabel gpt \
        mkpart bios_grub 1MiB 2MiB \
        mkpart esp fat32 2MiB "${ESP_SIZE_MB}MiB" \
        mkpart root ext4 "${ESP_SIZE_MB}MiB" 100%
    parted -s "$TARGET_DISK" \
        set 1 bios_grub on \
        set 2 esp on
else
    SWAP_START_MB=$ESP_SIZE_MB
    SWAP_END_MB=$((SWAP_START_MB + SWAP_MB))
    parted -s "$TARGET_DISK" \
        mklabel gpt \
        mkpart bios_grub 1MiB 2MiB \
        mkpart esp fat32 2MiB "${ESP_SIZE_MB}MiB" \
        mkpart swap linux-swap "${SWAP_START_MB}MiB" "${SWAP_END_MB}MiB" \
        mkpart root ext4 "${SWAP_END_MB}MiB" 100%
    parted -s "$TARGET_DISK" \
        set 1 bios_grub on \
        set 2 esp on
fi

# Determine partition naming scheme (sdX1 vs nvme0n1p1)
if [[ "$TARGET_DISK" =~ nvme|mmcblk|loop ]]; then
    PART_PREFIX="${TARGET_DISK}p"
else
    PART_PREFIX="${TARGET_DISK}"
fi

sleep 1
partprobe "$TARGET_DISK" 2>/dev/null || true
sleep 1

# ---------------------------------------------------------------------------
# Step 2: Format partitions
# ---------------------------------------------------------------------------
log_info "[2/5] Formatting partitions..."

PART_ESP="${PART_PREFIX}2"

if [ "$NO_SWAP" = true ]; then
    PART_ROOT="${PART_PREFIX}3"
else
    PART_SWAP="${PART_PREFIX}3"
    PART_ROOT="${PART_PREFIX}4"

    mkswap -L "qv-swap" "$PART_SWAP" >/dev/null
    log_info "  Swap:  $PART_SWAP (${SWAP_MB}MB)"
fi

mkfs.vfat -F 32 -n "QVESP" "$PART_ESP" >/dev/null
log_info "  ESP:   $PART_ESP (FAT32, ${ESP_SIZE_MB}MB)"

mkfs.ext4 -q -L "quantavirt" "$PART_ROOT"
log_info "  Root:  $PART_ROOT (ext4)"

# ---------------------------------------------------------------------------
# Step 3: Mount and copy files
# ---------------------------------------------------------------------------
log_info "[3/5] Installing QuantaVirt to $TARGET_DISK..."

MNT_TARGET=$(mktemp -d /tmp/qv-install.XXXXXX)
mount "$PART_ROOT" "$MNT_TARGET"

# Create directory structure
mkdir -p "$MNT_TARGET/boot/grub"
mkdir -p "$MNT_TARGET/boot/efi"
mkdir -p "$MNT_TARGET/etc/quantavirt"
mkdir -p "$MNT_TARGET/usr/bin"
mkdir -p "$MNT_TARGET/var/lib/quantavirt/images"
mkdir -p "$MNT_TARGET/var/lib/quantavirt/templates"
mkdir -p "$MNT_TARGET/var/log/quantavirt"

# Mount ESP
mount "$PART_ESP" "$MNT_TARGET/boot/efi"
mkdir -p "$MNT_TARGET/boot/efi/EFI/BOOT"

# Copy kernel
cp "$KERNEL_SRC" "$MNT_TARGET/boot/quantavirt-mb.elf"
log_info "  Installed: quantavirt-mb.elf"

# PQC signature
for sig_candidate in "$LIVE_SIG" "/cdrom/boot/quantavirt.sig" "/mnt/boot/quantavirt.sig"; do
    if [ -f "$sig_candidate" ]; then
        cp "$sig_candidate" "$MNT_TARGET/boot/quantavirt.sig"
        log_info "  Installed: quantavirt.sig"
        break
    fi
done

# Boot menu theme
for theme_candidate in "$LIVE_THEME" "/cdrom$LIVE_THEME" "/mnt$LIVE_THEME"; do
    if [ -f "$theme_candidate/theme.cfg" ]; then
        mkdir -p "$MNT_TARGET/boot/grub/themes"
        cp -r "$theme_candidate" "$MNT_TARGET/boot/grub/themes/"
        log_info "  Installed: boot menu theme"
        break
    fi
done

# BIOS firmware
for bios_candidate in "$LIVE_BIOS" "/cdrom/boot/bios.bin" "/mnt/boot/bios.bin"; do
    if [ -f "$bios_candidate" ]; then
        cp "$bios_candidate" "$MNT_TARGET/boot/bios.bin"
        log_info "  Installed: bios.bin"
        break
    fi
done

# Configuration
for cfg_candidate in "$LIVE_CONFIG" "/cdrom/etc/quantavirt/quantacenter.toml" "/mnt/etc/quantavirt/quantacenter.toml"; do
    if [ -f "$cfg_candidate" ]; then
        cp "$cfg_candidate" "$MNT_TARGET/etc/quantavirt/quantacenter.toml"
        # Point DB to persistent storage
        sed -i 's|path = "quantacenter.db"|path = "/var/lib/quantavirt/quantacenter.db"|' \
            "$MNT_TARGET/etc/quantavirt/quantacenter.toml" 2>/dev/null || true
        log_info "  Installed: quantacenter.toml"
        break
    fi
done

# Management tools
for bin in quantacenterd quantavirt quantavirt-agent; do
    for dir in "$LIVE_TOOLS_DIR" "/cdrom/usr/bin" "/mnt/usr/bin"; do
        if [ -f "$dir/$bin" ]; then
            cp "$dir/$bin" "$MNT_TARGET/usr/bin/$bin"
            chmod 755 "$MNT_TARGET/usr/bin/$bin"
            log_info "  Installed: $bin"
            break
        fi
    done
done

# ---------------------------------------------------------------------------
# Step 4: Install GRUB bootloader
# ---------------------------------------------------------------------------
log_info "[4/5] Installing GRUB bootloader..."

# Determine if PQC signature is present
SIG_MODULE=""
if [ -f "$MNT_TARGET/boot/quantavirt.sig" ]; then
    SIG_MODULE="    module2 /boot/quantavirt.sig"
fi

# Write GRUB config
cat > "$MNT_TARGET/boot/grub/grub.cfg" <<GRUBEOF
# QuantaVirt GRUB2 Configuration — Installed System
# Generated by install-to-disk.sh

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

# Install GRUB for BIOS
grub-install \
    --target=i386-pc \
    --boot-directory="$MNT_TARGET/boot" \
    --recheck \
    --no-floppy \
    "$TARGET_DISK" 2>/dev/null \
    && log_info "  GRUB BIOS: installed" \
    || log_warn "  GRUB BIOS: skipped (grub-pc-bin not available)"

# Install GRUB for UEFI
if command -v grub-install &>/dev/null; then
    grub-install \
        --target=x86_64-efi \
        --efi-directory="$MNT_TARGET/boot/efi" \
        --boot-directory="$MNT_TARGET/boot" \
        --removable \
        --recheck \
        "$TARGET_DISK" 2>/dev/null \
        && log_info "  GRUB UEFI: installed" \
        || log_warn "  GRUB UEFI: skipped (grub-efi-amd64-bin not available)"
fi

# Also copy grub.cfg and its theme to EFI partition for UEFI discovery
mkdir -p "$MNT_TARGET/boot/efi/boot/grub"
cp "$MNT_TARGET/boot/grub/grub.cfg" "$MNT_TARGET/boot/efi/boot/grub/grub.cfg"
if [ -d "$MNT_TARGET/boot/grub/themes" ]; then
    cp -r "$MNT_TARGET/boot/grub/themes" "$MNT_TARGET/boot/efi/boot/grub/"
fi

# ---------------------------------------------------------------------------
# Step 5: Write fstab and finalize
# ---------------------------------------------------------------------------
log_info "[5/5] Finalizing installation..."

# Generate fstab
ROOT_UUID=$(blkid -s UUID -o value "$PART_ROOT")
ESP_UUID=$(blkid -s UUID -o value "$PART_ESP")

mkdir -p "$MNT_TARGET/etc"
cat > "$MNT_TARGET/etc/fstab" <<FSTAB
# QuantaVirt filesystem table — generated by install-to-disk.sh
# <device>                              <mount>      <type>  <options>        <dump> <pass>
UUID=$ROOT_UUID    /            ext4    errors=remount-ro 0      1
UUID=$ESP_UUID                          /boot/efi    vfat    umask=0077       0      2
FSTAB

if [ "$NO_SWAP" != true ] && [ -n "${PART_SWAP:-}" ]; then
    SWAP_UUID=$(blkid -s UUID -o value "$PART_SWAP")
    echo "UUID=$SWAP_UUID                          none         swap    sw               0      0" \
        >> "$MNT_TARGET/etc/fstab"
fi

log_info "  Created: /etc/fstab"

# Sync and unmount
sync
umount "$MNT_TARGET/boot/efi"
umount "$MNT_TARGET"
MNT_TARGET=""  # Prevent cleanup from double-unmounting

echo ""
echo -e "${GREEN}========================================${NC}"
echo -e "${GREEN} QuantaVirt Installation Complete!${NC}"
echo -e "${GREEN}========================================${NC}"
echo ""
echo -e " ${BOLD}Installed to:${NC}  $TARGET_DISK"
echo -e " ${BOLD}Boot mode:${NC}     BIOS + UEFI"
echo ""
echo -e " ${CYAN}Next steps:${NC}"
echo -e "   1. Remove the installation media (USB/DVD)"
echo -e "   2. Reboot the system"
echo -e "   3. Enter BIOS/UEFI and set $TARGET_DISK as first boot device"
echo -e "   4. Boot into QuantaVirt"
echo ""
echo -e " ${CYAN}After boot:${NC}"
echo -e "   - Configuration: /etc/quantavirt/quantacenter.toml"
echo -e "   - VM images:     /var/lib/quantavirt/images/"
echo -e "   - Logs:          /var/log/quantavirt/"
echo ""
