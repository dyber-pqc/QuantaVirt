#!/bin/bash
# QuantaVirt UEFI boot tests: UEFI Secure Boot + qvboot.efi (boot/efi).
#
#   uefi-boot-tests.sh BUILD_DIR BOOT_SK QVBOOT_EFI
#
# BUILD_DIR has kernel/quantavirt-mb.elf (built to trust BOOT_SK's public
# key); QVBOOT_EFI was built with the same public key. Boots OVMF with UEFI
# Secure Boot on and a throwaway Secure Boot key (PK = KEK = db) made here,
# and checks that:
#   - the signed loader runs under Secure Boot, verifies the ML-DSA-65
#     manifest, and starts the hypervisor, which verifies it again and runs
#     its guest self-tests;
#   - firmware refuses an unsigned loader;
#   - the loader refuses a changed hypervisor, entry point, module, module
#     command line, hypervisor command line, an unlisted module, a manifest
#     signed with another key, and a broken signature, before the hypervisor
#     runs.
# Needs: qemu-system-x86_64, OVMF (secboot build), virt-fw-vars, sbsign,
# openssl, mtools, sfdisk. QV_SVN sets the manifest security version.

set -euo pipefail

BUILD_DIR=${1:?usage: $0 BUILD_DIR BOOT_SK QVBOOT_EFI}
BOOT_SK=${2:?usage: $0 BUILD_DIR BOOT_SK QVBOOT_EFI}
QVBOOT=${3:?usage: $0 BUILD_DIR BOOT_SK QVBOOT_EFI}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
KERNEL="$BUILD_DIR/kernel/quantavirt-mb.elf"
SIGN="$ROOT/tools/pqc-sign/sign-kernel"
KEYGEN="$ROOT/tools/pqc-sign/pqc-keygen"
SVN=${QV_SVN:-1}
OVMF_CODE=${OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.secboot.fd}
OVMF_VARS=${OVMF_VARS:-/usr/share/OVMF/OVMF_VARS_4M.fd}
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

for f in "$KERNEL" "$BOOT_SK" "$QVBOOT" "$SIGN" "$OVMF_CODE" "$OVMF_VARS"; do
    [ -f "$f" ] || { echo "::error::missing $f"; exit 1; }
done

# ---- UEFI Secure Boot: a throwaway key enrolled as PK, KEK and db --------
openssl req -new -x509 -newkey rsa:2048 -nodes -days 2 -sha256 \
    -subj "/CN=QuantaVirt CI Secure Boot key/" \
    -keyout "$WORK/sb.key" -out "$WORK/sb.crt" 2>/dev/null
SB_GUID=7d2c3a1e-5f4b-4c8e-9a6d-0b1c2d3e4f50
virt-fw-vars --input "$OVMF_VARS" --output "$WORK/vars.fd" \
    --set-pk "$SB_GUID" "$WORK/sb.crt" \
    --add-kek "$SB_GUID" "$WORK/sb.crt" \
    --add-db "$SB_GUID" "$WORK/sb.crt" \
    --secure-boot
sbsign --key "$WORK/sb.key" --cert "$WORK/sb.crt" \
    --output "$WORK/BOOTX64.signed.efi" "$QVBOOT"

# ---- The boot files -------------------------------------------------------
STAGE="$WORK/stage"
mkdir -p "$STAGE/boot"
cp "$KERNEL" "$STAGE/boot/quantavirt.elf"
head -c 65536 /dev/urandom > "$STAGE/boot/disk.img"
"$SIGN" --key "$BOOT_SK" --elf "$STAGE/boot/quantavirt.elf" \
    --output "$STAGE/boot/quantavirt.sig" --svn "$SVN" \
    --cmdline "" --cmdline "console=ttyS0,115200" \
    --module "$STAGE/boot/disk.img=disk" >/dev/null
cat > "$STAGE/qvboot.cfg" <<'EOF'
# QuantaVirt UEFI loader configuration (test)
kernel   /boot/quantavirt.elf
module   /boot/disk.img disk
manifest /boot/quantavirt.sig
EOF

# make_disk DIR EFI_BINARY -> DIR/disk.raw: GPT disk with one FAT32 ESP.
make_disk() {
    local d=$1 efi=$2 fat="$1/fat.img"
    rm -f "$fat" "$d/disk.raw"
    truncate -s 64M "$fat"
    mformat -i "$fat" -F ::
    mmd -i "$fat" ::/EFI ::/EFI/BOOT ::/EFI/quantavirt ::/boot
    mcopy -i "$fat" "$efi" ::/EFI/BOOT/BOOTX64.EFI
    mcopy -i "$fat" "$d/qvboot.cfg" ::/EFI/quantavirt/qvboot.cfg
    local f
    for f in "$d"/boot/*; do
        mcopy -i "$fat" "$f" "::/boot/$(basename "$f")"
    done
    truncate -s 66M "$d/disk.raw"
    printf 'label: gpt\nstart=2048, size=131072, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B\n' \
        | sfdisk -q "$d/disk.raw"
    dd if="$fat" of="$d/disk.raw" bs=1M seek=1 conv=notrunc status=none
}

# boot_disk DISK LOG SECONDS STOP_REGEX
boot_disk() {
    local disk=$1 log=$2 secs=$3 stop=$4
    cp "$WORK/vars.fd" "$WORK/vars.run.fd"
    : > "$log"
    qemu-system-x86_64 \
        -machine q35,smm=on -global driver=cfi.pflash01,property=secure,value=on \
        -drive if=pflash,format=raw,unit=0,file="$OVMF_CODE",readonly=on \
        -drive if=pflash,format=raw,unit=1,file="$WORK/vars.run.fd" \
        -cpu qemu64,+svm,+npt,+rdrand -m 1G \
        -drive if=none,id=esp,format=raw,file="$disk" \
        -device virtio-blk-pci,drive=esp,bootindex=0 \
        -serial "file:$log" -display none -no-reboot -net none &
    local pid=$!
    for _ in $(seq 1 "$secs"); do
        if grep -qaE "$stop" "$log"; then
            sleep 2
            break
        fi
        kill -0 "$pid" 2>/dev/null || break
        sleep 1
    done
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
}

copy_stage() {
    local d="$WORK/case-$1"
    rm -rf "$d"
    cp -r "$STAGE" "$d"
    echo "$d"
}

symbol_offset() {  # ELF SYMBOL -> file offset of the symbol
    python3 - "$1" "$2" <<'PY'
import struct, sys
d = open(sys.argv[1], 'rb').read()
want = sys.argv[2].encode()
is64 = d[4] == 2
if is64:
    shoff, = struct.unpack_from('<Q', d, 0x28); shentsize, shnum = struct.unpack_from('<HH', d, 0x3A)
else:
    shoff, = struct.unpack_from('<I', d, 0x20); shentsize, shnum = struct.unpack_from('<HH', d, 0x2E)
def sh(i):
    o = shoff + i * shentsize
    if is64:
        name, typ, flags, addr, off, size, link, info, align, entsize = struct.unpack_from('<IIQQQQIIQQ', d, o)
    else:
        name, typ, flags, addr, off, size, link, info, align, entsize = struct.unpack_from('<IIIIIIIIII', d, o)
    return typ, addr, off, size, link, entsize
for i in range(shnum):
    typ, addr, off, size, link, entsize = sh(i)
    if typ != 2:
        continue
    stroff = sh(link)[2]
    for s in range(size // entsize):
        e = off + s * entsize
        if is64:
            nm, info, other, shndx, value, sz = struct.unpack_from('<IBBHQQ', d, e)
        else:
            nm, value, sz, info, other, shndx = struct.unpack_from('<IIIBBH', d, e)
        end = d.index(b'\0', stroff + nm)
        if d[stroff + nm:end] == want:
            _, saddr, soff, _, _, _ = sh(shndx)
            print(soff + value - saddr)
            sys.exit(0)
print('symbol not found', file=sys.stderr)
sys.exit(1)
PY
}

flip_byte() {  # FILE OFFSET
    python3 - "$1" "$2" <<'PY'
import sys
p, o = sys.argv[1], int(sys.argv[2])
d = bytearray(open(p, 'rb').read())
d[o] ^= 0x01
open(p, 'wb').write(d)
PY
}

FAILED=0
pass() { echo "PASS  $1"; }
fail() { echo "::error::FAIL $1"; FAILED=1; }

# ---- 1. Signed loader, valid manifest: boots all the way -------------------
make_disk "$STAGE" "$WORK/BOOTX64.signed.efi"
LOG=serial-uefi-secureboot.log
boot_disk "$STAGE/disk.raw" "$LOG" 420 \
    "All guest execution tests passed!|guest test\(s\) failed|PANIC|Triple fault|BOOT REFUSED"
echo "----- serial log, UEFI Secure Boot (head) -----"
grep -a '\[qvboot\]' "$LOG" | head -n 20 || true
echo "----- (tail) -----"
tail -n 40 "$LOG"
echo "-----------------------------------------------"
if ! grep -qa '\[qvboot\] UEFI Secure Boot: enabled' "$LOG"; then
    fail "secure-boot: firmware did not report UEFI Secure Boot enabled to the loader"
elif ! grep -qa '\[qvboot\] VERIFIED' "$LOG"; then
    fail "secure-boot: the loader did not verify the boot manifest"
elif ! grep -qa '\[PQC\] VERIFIED' "$LOG"; then
    fail "secure-boot: the hypervisor did not verify the boot manifest after the UEFI hand-off"
elif ! grep -qa 'All guest execution tests passed!' "$LOG"; then
    fail "secure-boot: the hypervisor did not pass its guest self-tests after the UEFI hand-off"
else
    pass "secure-boot: signed loader -> verified manifest -> hypervisor -> guest self-tests"
fi

# ---- 2. Firmware refuses an unsigned loader --------------------------------
D=$(copy_stage unsigned-loader)
make_disk "$D" "$QVBOOT"
boot_disk "$D/disk.raw" "$D/serial.log" 90 'Access Denied|\[qvboot\]'
if grep -qa '\[qvboot\]' "$D/serial.log"; then
    fail "unsigned-loader: firmware ran an unsigned qvboot.efi under Secure Boot"
else
    pass "unsigned-loader: firmware refused to run it ($(grep -ao 'Access Denied' "$D/serial.log" | head -n1 || echo 'did not run'))"
fi

# ---- 3. The loader refuses tampered boots -----------------------------------
# expect_refused NAME DIR ERROR_TEXT
expect_refused() {
    local name=$1 d=$2 want=$3
    make_disk "$d" "$WORK/BOOTX64.signed.efi"
    boot_disk "$d/disk.raw" "$d/serial.log" 120 'BOOT REFUSED|QuantaVirt: Multiboot2 entry|\[PQC\]'
    local err
    err=$(grep -a '\[qvboot\] ERROR' "$d/serial.log" | head -n1 | tr -d '\r' || true)
    if grep -qa 'Multiboot2 entry\|\[PQC\]' "$d/serial.log"; then
        fail "$name: the hypervisor was started"
    elif ! grep -qa 'BOOT REFUSED' "$d/serial.log"; then
        fail "$name: no refusal from the loader"; tail -n 20 "$d/serial.log"
    elif ! grep -qaF "$want" "$d/serial.log"; then
        fail "$name: refused for another reason: $err (wanted: $want)"
    else
        pass "$name: refused ($err)"
    fi
}

D=$(copy_stage tampered-kernel)
flip_byte "$D/boot/quantavirt.elf" "$(symbol_offset "$D/boot/quantavirt.elf" kernel_main)"
expect_refused tampered-kernel "$D" "hypervisor image does not match"

D=$(copy_stage tampered-data)
flip_byte "$D/boot/quantavirt.elf" "$(symbol_offset "$D/boot/quantavirt.elf" pqc_boot_data_marker)"
expect_refused tampered-data "$D" "hypervisor image does not match"

D=$(copy_stage changed-entry)
python3 - "$D/boot/quantavirt.elf" <<'PY'
import struct, sys
p = sys.argv[1]
d = bytearray(open(p, 'rb').read())
if d[4] == 2:
    e, = struct.unpack_from('<Q', d, 0x18); struct.pack_into('<Q', d, 0x18, e + 16)
else:
    e, = struct.unpack_from('<I', d, 0x18); struct.pack_into('<I', d, 0x18, e + 16)
open(p, 'wb').write(d)
PY
expect_refused changed-entry "$D" "entry point is not the signed one"

D=$(copy_stage tampered-module)
flip_byte "$D/boot/disk.img" 100
expect_refused tampered-module "$D" "boot module contents do not match"

D=$(copy_stage tampered-module-cmdline)
sed -i 's|^module   /boot/disk.img disk$|module   /boot/disk.img disk init=/bin/sh|' "$D/qvboot.cfg"
grep -q 'init=/bin/sh' "$D/qvboot.cfg" || { echo "::error::cfg edit failed"; exit 1; }
expect_refused tampered-module-cmdline "$D" "boot module command line does not match"

D=$(copy_stage tampered-hv-cmdline)
echo "cmdline  qv.debug=1" >> "$D/qvboot.cfg"
expect_refused tampered-hv-cmdline "$D" "hypervisor command line is not in the signed manifest"

D=$(copy_stage unlisted-module)
head -c 4096 /dev/urandom > "$D/boot/extra.img"
sed -i 's|^manifest |module   /boot/extra.img\nmanifest |' "$D/qvboot.cfg"
expect_refused unlisted-module "$D" "configured modules do not match"

D=$(copy_stage wrong-key)
mkdir -p "$WORK/otherkey"
"$KEYGEN" --output-dir "$WORK/otherkey" >/dev/null
"$SIGN" --key "$WORK/otherkey/boot_sk.bin" --elf "$D/boot/quantavirt.elf" \
    --output "$D/boot/quantavirt.sig" --svn "$SVN" \
    --module "$D/boot/disk.img=disk" >/dev/null
expect_refused wrong-key "$D" "manifest signature is not valid"

D=$(copy_stage bad-signature)
SZ=$(stat -c %s "$D/boot/quantavirt.sig")
flip_byte "$D/boot/quantavirt.sig" $((SZ - 100))
expect_refused bad-signature "$D" "manifest signature is not valid"

if [ "$FAILED" -ne 0 ]; then
    echo "UEFI boot tests FAILED."
    exit 1
fi
echo "All UEFI boot tests passed."
