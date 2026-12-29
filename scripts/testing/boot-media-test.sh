#!/bin/bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
# Copyright (c) 2026 Dyber, Inc. All rights reserved.
#
# Builds the live ISO and the USB image, installs from the ISO to a disk, and
# boots all three in QEMU with BIOS and with UEFI. Each must start the
# hypervisor from the default menu entry, without a key press; if the media
# are signed, the hypervisor must also have verified its manifest.
#
# Usage: sudo -E ./scripts/testing/boot-media-test.sh
# Needs: build-kernel/kernel/quantavirt-mb.elf, root (loop devices, mounts),
#        qemu-system-x86_64, ovmf, grub-pc-bin, grub-efi-amd64-bin, xorriso,
#        mtools, parted, dosfstools. QEMU sets the emulator (default
#        qemu-system-x86_64), QV_SIGN_KEY signs the media.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
QEMU="${QEMU:-qemu-system-x86_64}"
TIMEOUT=240
WANT="QuantaVirt Bootloader"
[ -z "${QV_SIGN_KEY:-}" ] || WANT="[PQC] VERIFIED"
WORK="$(mktemp -d)"
LOOP=""
FAILS=0

cleanup() {
    umount /cdrom 2>/dev/null || true
    [ -z "$LOOP" ] || losetup -d "$LOOP" 2>/dev/null || true
    rm -rf "$WORK"
}
trap cleanup EXIT

[ "$(id -u)" -eq 0 ] || { echo "must run as root"; exit 1; }
OVMF_CODE=/usr/share/OVMF/OVMF_CODE_4M.fd
OVMF_VARS=/usr/share/OVMF/OVMF_VARS_4M.fd

cd "$ROOT_DIR"
bash scripts/build-live-iso.sh "$WORK/live.iso"
bash scripts/build-usb-image.sh "$WORK/usb.img"

truncate -s 3G "$WORK/disk.img"
LOOP="$(losetup -fP --show "$WORK/disk.img")"
mkdir -p /cdrom
mount -o loop,ro "$WORK/live.iso" /cdrom
bash /cdrom/usr/bin/quantavirt-install --yes --no-swap "$LOOP"
umount /cdrom
losetup -d "$LOOP"
LOOP=""

# boot NAME bios|uefi QEMU-ARGS...
boot() {
    local name="$1" firmware="$2" log="$WORK/$1-$2.log" args=() pid
    shift 2
    if [ "$firmware" = uefi ]; then
        cp "$OVMF_VARS" "$WORK/vars.fd"
        args=(-drive "if=pflash,format=raw,readonly=on,file=$OVMF_CODE"
              -drive "if=pflash,format=raw,file=$WORK/vars.fd")
    fi
    "$QEMU" -M q35 -cpu max -m 512 -display none -net none -no-reboot \
        -serial "file:$log" "${args[@]}" "$@" &
    pid=$!
    for _ in $(seq "$TIMEOUT"); do
        if grep -aqF "$WANT" "$log" 2>/dev/null; then break; fi
        kill -0 "$pid" 2>/dev/null || break
        sleep 1
    done
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    if grep -aqF "$WANT" "$log"; then
        echo "PASS: $name ($firmware)"
    else
        echo "::error::$name ($firmware): no \"$WANT\" on the serial port"
        tail -c 1500 "$log" || true
        FAILS=$((FAILS + 1))
    fi
}

for firmware in bios uefi; do
    boot live-iso "$firmware" -cdrom "$WORK/live.iso"
    boot usb-image "$firmware" -drive "file=$WORK/usb.img,format=raw"
    boot installed-disk "$firmware" -drive "file=$WORK/disk.img,format=raw"
done

[ "$FAILS" -eq 0 ] || exit 1
