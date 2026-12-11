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
# With QV_RETBLEED=thunk (the default) or count, the C code is also built
# with -mfunction-return=thunk-extern: every return is a JMP to
# __x86_return_thunk (boot/common/retbleed.asm), which is untrained on VM
# exit on CPUs Retbleed affects. A bare RET bypasses that.
#
# Usage: check-kernel-retpoline.sh <kernel build dir>
# Disassembles the kernel's static libraries (the C code; the NASM files
# hold 16/32-bit code that objdump cannot decode as 64-bit) and fails on any
# indirect call/jmp outside the retpoline thunks and, in return-thunk
# builds, on any RET outside the thunks.

set -euo pipefail

BUILD_DIR=${1:?usage: $0 <kernel build dir>}
OBJDUMP=${OBJDUMP:-objdump}

mapfile -t libs < <(find "$BUILD_DIR" -name 'libquantavirt_*.a' | sort)
if [ "${#libs[@]}" -eq 0 ]; then
    echo "::error::no libquantavirt_*.a under $BUILD_DIR"
    exit 1
fi

retbleed=$(sed -n 's/^QV_RETBLEED:[A-Z]*=//p' "$BUILD_DIR/CMakeCache.txt" 2>/dev/null || true)
dis=$("$OBJDUMP" -d --no-show-raw-insn "${libs[@]}")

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

if [ "$retbleed" = "none" ]; then
    echo "== Returns: not checked (QV_RETBLEED=none, built without return thunks)"
    exit 0
fi
echo "== Returns outside the return thunk (QV_RETBLEED=${retbleed:-thunk})"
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
jumps=$(printf '%s\n' "$dis" | grep -cE 'jmp +[0-9a-f]* *<__x86_return_thunk' || true)
if [ -n "$rets" ]; then
    echo "$rets"
    echo "::error::$(echo "$rets" | wc -l) bare return(s) outside the return thunk"
    exit 1
fi
if [ "$jumps" -eq 0 ]; then
    echo "::error::no jumps to __x86_return_thunk: was the kernel built with QV_RETBLEED=thunk?"
    exit 1
fi
echo "   none; $jumps return-thunk jump(s)"
