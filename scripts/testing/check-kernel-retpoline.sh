#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
#
# Retpoline and return-thunk check for the bootable kernel.
#
# The kernel's C code is built with -mindirect-branch=thunk (CMakeLists.txt,
# QV_RETPOLINE), so it must contain no bare indirect call or jump: each one
# goes through a __x86_indirect_thunk_* retpoline instead. A bare one comes
# from inline assembly or a file built without the flag, and is a branch a
# guest could steer by training the indirect branch predictor.
#
# The C code is also always built
# with -mfunction-return=thunk-extern: every return is a JMP to
# __x86_return_thunk (boot/common/retbleed.asm), which is untrained on VM
# exit on CPUs Retbleed affects. A bare RET bypasses that.
#
# The SRSO (Inception) safe-RET thunks must be there, laid out as the CPU
# needs them, and wired in: boot patches __x86_return_thunk to one of them on
# affected AMD CPUs (security/side_channel/srso_select.h), and the VM-exit
# path's hand-written returns go through __x86_return_thunk too.
#
# Usage: check-kernel-retpoline.sh <kernel build dir>
# Disassembles the kernel's static libraries (the C code; most NASM files
# hold 16/32-bit code that objdump cannot decode as 64-bit) and fails on any
# indirect call/jmp outside the retpoline thunks and on any RET outside the
# thunks. Then checks the 64-bit NASM objects of the VM-exit path, and the
# linked kernel's return thunks.

set -euo pipefail

BUILD_DIR=${1:?usage: $0 <kernel build dir>}
OBJDUMP=${OBJDUMP:-objdump}

mapfile -t libs < <(find "$BUILD_DIR" -name 'libquantavirt_*.a' | sort)
if [ "${#libs[@]}" -eq 0 ]; then
    echo "::error::no libquantavirt_*.a under $BUILD_DIR"
    exit 1
fi

# -r: in unlinked objects a jump to __x86_return_thunk shows only as its
# relocation.
dis=$("$OBJDUMP" -dr --no-show-raw-insn "${libs[@]}")

echo "== Indirect branches outside retpoline thunks (${#libs[@]} libraries)"
bad=$(printf '%s\n' "$dis" | awk '
    /^In archive / { next }
    /^[^ ]+:[ \t]+file format/ { obj = $1; next }
    /^[0-9a-f]+ <[^>]+>:$/ {
        fn = $2; gsub(/[<>:]/, "", fn); next
    }
    /:\t(notrack |bnd |rex64 )*(jmp|call)[a-z]* +\*/ {
        if (fn ~ /^__x86_indirect_(call_)?thunk/ || fn ~ /^__x86_return_thunk/)
            next
        sub(/^[ \t]+/, "")
        printf "%s %s: %s\n", obj, fn, $0
    }
')
thunks=$("$OBJDUMP" -t "${libs[@]}" | grep -c '__x86_indirect_thunk' || true)

if [ -n "$bad" ]; then
    echo "$bad"
    echo "::error::$(echo "$bad" | wc -l) indirect branch(es) without a retpoline"
    exit 1
fi
if [ "$thunks" -eq 0 ]; then
    echo "::error::no __x86_indirect_thunk symbols: was the kernel built with QV_RETPOLINE?"
    exit 1
fi
echo "   none; $thunks retpoline thunk symbol(s)"

echo "== Returns outside the return thunk"
rets=$(printf '%s\n' "$dis" | awk '
    /^In archive / { next }
    /^[^ ]+:[ \t]+file format/ { obj = $1; next }
    /^[0-9a-f]+ <[^>]+>:$/ {
        fn = $2; gsub(/[<>:]/, "", fn); next
    }
    /:\t(bnd |rep |repz )?ret[qlw]?([ \t]|$)/ {
        if (fn ~ /^__x86_indirect_(call_)?thunk/ || fn ~ /^__x86_return_thunk/)
            next
        sub(/^[ \t]+/, "")
        printf "%s %s: %s\n", obj, fn, $0
    }
')
jumps=$(printf '%s\n' "$dis" | grep -cE 'R_X86_64_(PLT|PC)32[[:space:]]+__x86_return_thunk' || true)
if [ -n "$rets" ]; then
    echo "$rets"
    echo "::error::$(echo "$rets" | wc -l) bare return(s) outside the return thunk"
    exit 1
fi
if [ "$jumps" -eq 0 ]; then
    echo "::error::no jumps to __x86_return_thunk: was the kernel built with -mfunction-return=thunk-extern?"
    exit 1
fi
echo "   none; $jumps return-thunk jump(s)"

echo "== The C code references the SRSO thunks and the code that installs them"
for sym in qv_srso_return_thunk qv_srso_alias_return_thunk qv_text_write8 qv_wrmsr_safe \
           qv_rdmsr_safe qv_vmexit_hygiene_selftest; do
    n=$(printf '%s\n' "$dis" | grep -cE "R_X86_64_[A-Z0-9_]+[[:space:]]+${sym}([-+]|\$)" || true)
    if [ "$n" -eq 0 ]; then
        echo "::error::no reference to $sym in the C code"
        exit 1
    fi
    echo "   $sym: $n reference(s)"
done

echo "== Returns in the VM-exit path's assembly (svm_asm, retbleed, cpu_safe)"
mapfile -t asmobjs < <(find "$BUILD_DIR" \( -name 'svm_asm_*.o' -o -name 'retbleed_*.o' \
                                            -o -name 'cpu_safe_*.o' \) | sort)
if [ "${#asmobjs[@]}" -ne 3 ]; then
    echo "::error::expected the svm_asm, retbleed and cpu_safe objects, found: ${asmobjs[*]:-none}"
    exit 1
fi
adis=$("$OBJDUMP" -dr --no-show-raw-insn "${asmobjs[@]}")
# Only the thunks' own RETs may be bare: the shared one, and the two safe RETs.
arets=$(printf '%s\n' "$adis" | awk '
    /^[^ ]+:[ \t]+file format/ { obj = $1; next }
    /^[0-9a-f]+ <[^>]+>:$/ { fn = $2; gsub(/[<>:]/, "", fn); next }
    /:\t(bnd |rep |repz )?ret[qlw]?([ \t]|$)/ {
        if (fn == "__x86_return_thunk" || fn == "qv_srso_safe_ret" || fn == "qv_srso_alias_safe_ret")
            next
        sub(/^[ \t]+/, "")
        printf "%s %s: %s\n", obj, fn, $0
    }
')
if [ -n "$arets" ]; then
    echo "$arets"
    echo "::error::bare return(s) in the VM-exit path's assembly"
    exit 1
fi
echo "   none outside the thunks; $(printf '%s\n' "$adis" | grep -cE 'R_X86_64_(PLT|PC)32[[:space:]]+__x86_return_thunk' || true) jump(s) to __x86_return_thunk"

echo "== SRSO return thunks in the linked kernel"
ELF=$(find "$BUILD_DIR" -name quantavirt-mb.elf | head -n1)
if [ -z "$ELF" ]; then
    echo "::error::no quantavirt-mb.elf under $BUILD_DIR"
    exit 1
fi
NM=${NM:-nm}
syms=$("$NM" "$ELF")
addr() {
    local a
    a=$(printf '%s\n' "$syms" | awk -v s="$1" '$3 == s { print $1; exit }')
    if [ -z "$a" ]; then
        echo "::error::$1 is not in $ELF" >&2
        exit 1
    fi
    echo $((16#$a))
}
# The n bytes at an address, as one lowercase hex string.
bytes() {
    "$OBJDUMP" -s --start-address="$1" --stop-address=$(($1 + $2)) "$ELF" |
        awk '/^ [0-9a-f]+ / { for (i = 2; i <= 5; i++) if ($i ~ /^[0-9a-f]+$/) printf "%s", $i }' |
        cut -c1-$(($2 * 2))
}
expect() {  # what address want-hex
    local got
    got=$(bytes "$2" $((${#3} / 2)))
    if [ "$got" != "$3" ]; then
        echo "::error::$1 at $(printf 0x%x "$2"): bytes $got, expected $3"
        exit 1
    fi
    echo "   $1 at $(printf 0x%x "$2"): $got"
}
thunk=$(addr __x86_return_thunk)
untrain=$(addr qv_srso_untrain)
safe=$(addr qv_srso_safe_ret)
a_untrain=$(addr qv_srso_alias_untrain)
a_safe=$(addr qv_srso_alias_safe_ret)
hyg=$(addr qv_vmexit_return_hygiene)
hyg_end=$(addr qv_vmexit_hygiene_selftest)
addr qv_srso_return_thunk >/dev/null
addr qv_srso_alias_return_thunk >/dev/null

[ $((thunk & 63)) -eq 0 ] || { echo "::error::__x86_return_thunk is not 64-byte aligned (boot patches 8 bytes there)"; exit 1; }
[ $((safe & 63)) -eq 0 ] || { echo "::error::qv_srso_safe_ret does not start a 64-byte line"; exit 1; }
[ "$untrain" -eq $((safe - 2)) ] || { echo "::error::qv_srso_untrain is not 2 bytes before qv_srso_safe_ret"; exit 1; }
[ $((a_untrain & 0x1fffff)) -eq 0 ] || { echo "::error::qv_srso_alias_untrain is not 2 MiB aligned"; exit 1; }
[ "$a_safe" -eq $((a_untrain | 0x104104)) ] || { echo "::error::qv_srso_alias_safe_ret is not qv_srso_alias_untrain | 0x104104"; exit 1; }
echo "   layout: thunk 64-byte aligned; safe RET 64-byte aligned; alias pair $(printf 0x%x "$a_untrain") / $(printf 0x%x "$a_safe")"

expect "__x86_return_thunk (RET as built; boot patches it)" "$thunk" c3cc
expect "qv_srso_untrain (MOVABS over the safe RET)" "$untrain" 48b8488d642408c3cccc
expect "qv_srso_alias_untrain (NOP2; LFENCE; JMP)" "$a_untrain" 66900faee8e9
expect "qv_srso_alias_safe_ret (LEA RSP+8; RET)" "$a_safe" 488d642408c3

tdis=$("$OBJDUMP" -d "$ELF" --start-address=$(addr qv_srso_return_thunk) --stop-address=$(($(addr qv_srso_return_thunk) + 7)))
printf '%s\n' "$tdis" | grep -q 'call.*<qv_srso_safe_ret>' \
    || { echo "::error::qv_srso_return_thunk does not call qv_srso_safe_ret"; exit 1; }
tdis=$("$OBJDUMP" -d "$ELF" --start-address=$(addr qv_srso_alias_return_thunk) --stop-address=$(($(addr qv_srso_alias_return_thunk) + 7)))
printf '%s\n' "$tdis" | grep -q 'call.*<qv_srso_alias_safe_ret>' \
    || { echo "::error::qv_srso_alias_return_thunk does not call qv_srso_alias_safe_ret"; exit 1; }

hdis=$("$OBJDUMP" -d "$ELF" --start-address="$hyg" --stop-address="$hyg_end")
for want in '<qv_retbleed_untrain>' '<qv_srso_untrain>' '<qv_srso_alias_untrain>' \
            '<__x86_return_thunk>' 'wrmsr'; do
    printf '%s\n' "$hdis" | grep -q -- "$want" \
        || { echo "::error::the VM-exit hygiene routine has no $want"; exit 1; }
done
echo "   VM-exit hygiene reaches all three untrainings, IBPB and the thunk"
