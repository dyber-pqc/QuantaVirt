#!/bin/bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
#
# PQC secure boot negative tests. Starts from the signed ISO tree that
# create-test-iso.sh left in BUILD_DIR/iso (signed with QV_SIGN_KEY, security
# version QV_SVN, one "disk" module) and boots tampered copies. Each must
# stop at the boot-manifest check and never reach the guest self-tests.
#
#   secure-boot-tests.sh BUILD_DIR SIGN_KEY
#
# Needs: grub-mkrescue, qemu-system-x86_64, python3, the signer
# (QV_SIGN_TOOL, default tools/pqc-sign/sign-kernel), pqc-keygen next to it.
set -u

BUILD_DIR="$1"
KEY="$2"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SIGN_TOOL="${QV_SIGN_TOOL:-$ROOT_DIR/tools/pqc-sign/sign-kernel}"
KEYGEN="$(dirname "$SIGN_TOOL")/pqc-keygen"
SVN="${QV_SVN:-1}"
SRC="$BUILD_DIR/iso"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

[ -f "$SRC/boot/quantavirt.sig" ] || { echo "::error::no signed ISO tree in $SRC"; exit 1; }
[ -f "$SRC/boot/disk.img" ] || { echo "::error::expected a signed disk module in $SRC"; exit 1; }

# Re-sign the tree in $1 (kernel + disk module) with key $2 and SVN $3.
resign() {
    "$SIGN_TOOL" --key "$2" --elf "$1/boot/quantavirt.elf" \
        --output "$1/boot/quantavirt.sig" --svn "$3" \
        --module "$1/boot/disk.img=disk" > /dev/null
}

flip_byte() {  # file offset (negative = from end)
    python3 - "$1" "$2" <<'PY'
import sys
p, off = sys.argv[1], int(sys.argv[2])
b = bytearray(open(p, 'rb').read())
b[off] ^= 0x01
open(p, 'wb').write(b)
PY
}

rodata_offset() {  # middle of the ELF's .rodata, as a file offset
    python3 - "$1" <<'PY'
import sys, struct
d = open(sys.argv[1], 'rb').read()
is64 = d[4] == 2
if is64:
    shoff, = struct.unpack_from('<Q', d, 0x28); shentsize, shnum, shstrndx = struct.unpack_from('<HHH', d, 0x3A)
else:
    shoff, = struct.unpack_from('<I', d, 0x20); shentsize, shnum, shstrndx = struct.unpack_from('<HHH', d, 0x2E)
def sh(i):
    o = shoff + i * shentsize
    if is64:
        name, typ, flags, addr, off, size = struct.unpack_from('<IIQQQQ', d, o)
    else:
        name, typ, flags, addr, off, size = struct.unpack_from('<IIIIII', d, o)
    return name, off, size
_, stroff, _ = sh(shstrndx)
for i in range(shnum):
    name, off, size = sh(i)
    n = d[stroff + name:d.index(b'\0', stroff + name)]
    if n == b'.rodata' and size:
        print(off + size // 2); break
else:
    sys.exit('no .rodata')
PY
}

symbol_offset() {  # ELF symbol -> file offset of its first byte
    python3 - "$1" "$2" <<'PY'
import sys, struct
d = open(sys.argv[1], 'rb').read()
want = sys.argv[2].encode()
if d[4] != 2:
    sys.exit('64-bit ELF expected')
shoff, = struct.unpack_from('<Q', d, 0x28); shentsize, shnum = struct.unpack_from('<HH', d, 0x3A)
secs = [struct.unpack_from('<IIQQQQIIQQ', d, shoff + i * shentsize) for i in range(shnum)]
for s in secs:
    if s[1] != 2:            # SHT_SYMTAB
        continue
    strtab = secs[s[6]]
    for k in range(s[5] // 24):
        name, info, other, shndx, value, size = struct.unpack_from('<IBBHQQ', d, s[4] + k * 24)
        p = strtab[4] + name
        if d[p:d.index(b'\0', p)] == want:
            sec = secs[shndx]   # sh_addr, sh_offset of the section holding it
            print(sec[4] + (value - sec[3])); sys.exit(0)
sys.exit('symbol not found: ' + sys.argv[2])
PY
}

# Boot an ISO tree; pass if the manifest check halts the boot.
FAILS=0
expect_refused() {  # name tree
    local name="$1" tree="$2" iso="$WORK/$1.iso" log="serial-secureboot-$1.log"
    grub-mkrescue -o "$iso" "$tree" 2>/dev/null || { echo "::error::$name: grub-mkrescue failed"; FAILS=$((FAILS+1)); return; }
    : > "$log"
    qemu-system-x86_64 -machine q35 -cpu qemu64,+svm,+npt,+rdrand -m 256M \
        -cdrom "$iso" -serial "file:$log" -display none -no-reboot &
    local pid=$!
    for _ in $(seq 1 180); do
        grep -qE "Secure boot is enforced; halting|All guest execution tests passed!|PANIC|Triple fault" "$log" && break
        kill -0 "$pid" 2>/dev/null || break
        sleep 1
    done
    sleep 1
    kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
    if grep -q "Secure boot is enforced; halting" "$log" &&
       ! grep -q "All guest execution tests passed!" "$log"; then
        echo "PASS  $name: refused ($(grep -m1 'ERROR\|No signature' "$log" | sed 's/^ *//'))"
    else
        echo "::error::$name: tampered boot was NOT refused"
        tail -n 40 "$log"
        FAILS=$((FAILS+1))
    fi
}

copy_tree() { rm -rf "$WORK/$1"; cp -r "$SRC" "$WORK/$1"; echo "$WORK/$1"; }

# 1. No signature module at all.
T=$(copy_tree unsigned)
rm "$T/boot/quantavirt.sig"
sed -i '/quantavirt.sig/d' "$T/boot/grub/grub.cfg"
expect_refused unsigned "$T"

# 2. Signature bytes altered.
T=$(copy_tree bad-signature)
flip_byte "$T/boot/quantavirt.sig" -1
expect_refused bad-signature "$T"

# 3. Hypervisor image altered after signing.
T=$(copy_tree tampered-kernel)
flip_byte "$T/boot/quantavirt.elf" "$(rodata_offset "$T/boot/quantavirt.elf")"
expect_refused tampered-kernel "$T"

# 4. Guest module altered after signing.
T=$(copy_tree tampered-module)
flip_byte "$T/boot/disk.img" 0
expect_refused tampered-module "$T"

# 5. Module command line altered (grub.cfg is not trusted).
T=$(copy_tree tampered-cmdline)
sed -i 's|module2 /boot/disk.img disk|module2 /boot/disk.img disk init=/bin/sh|' "$T/boot/grub/grub.cfg"
expect_refused tampered-cmdline "$T"

# 6. Extra module that is not in the manifest.
T=$(copy_tree unlisted-module)
head -c 4096 /dev/urandom > "$T/boot/extra.bin"
sed -i 's|^\(    module2 /boot/quantavirt.sig\)|    module2 /boot/extra.bin\n\1|' "$T/boot/grub/grub.cfg"
expect_refused unlisted-module "$T"

# 7. Valid signature from a key the kernel does not trust.
T=$(copy_tree wrong-key)
mkdir -p "$WORK/otherkey"
"$KEYGEN" --output-dir "$WORK/otherkey" > /dev/null
resign "$T" "$WORK/otherkey/boot_sk.bin" "$SVN"
expect_refused wrong-key "$T"

# 8. Rollback: correctly signed, but below the kernel's minimum version.
if [ "$SVN" -gt 1 ]; then
    T=$(copy_tree rollback)
    resign "$T" "$KEY" $((SVN - 1))
    expect_refused rollback "$T"
fi

# 9. Hypervisor command line altered (the manifest signs only "").
T=$(copy_tree tampered-hv-cmdline)
sed -i 's|^\(    multiboot2 /boot/quantavirt.elf\)$|\1 qv.debug=1|' "$T/boot/grub/grub.cfg"
grep -q 'quantavirt.elf qv.debug=1' "$T/boot/grub/grub.cfg" || { echo "::error::could not edit the multiboot2 line"; exit 1; }
expect_refused tampered-hv-cmdline "$T"

# 10. Hypervisor .data altered after signing. Flips a byte of a .data array
# nothing reads (pqc_boot_data_marker), so the kernel still reaches the check.
T=$(copy_tree tampered-data)
OFF=$(symbol_offset "$T/boot/quantavirt.elf" pqc_boot_data_marker) || { echo "::error::no pqc_boot_data_marker in the kernel ELF"; exit 1; }
flip_byte "$T/boot/quantavirt.elf" "$OFF"
expect_refused tampered-data "$T"

[ "$FAILS" -eq 0 ] && echo "All secure boot negative tests passed." || exit 1
