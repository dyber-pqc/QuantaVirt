#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
#
# Link-hygiene check for the bootable kernel ELF.
#
# The kernel links its static libraries with --allow-multiple-definition and
# --warn-unresolved-symbols, so two classes of mistake build "successfully"
# and only show up as a hang at boot:
#   1. host/libc code (malloc, free, printf, ...) linked into the kernel:
#      unresolved, so every call jumps to address 0;
#   2. a second definition of a core symbol (kmalloc, kfree, memcpy, ...)
#      silently replacing the real one.
# This is exactly how a userspace unit test in boot/common/ once took over
# the kernel's kfree/kzalloc.
#
# Usage: check-kernel-link.sh <kernel.elf> [<build-dir with lib*.a>]
# Fails on any unresolved symbol (pointing at the referencing objects for
# host libc ones) and reports duplicate core symbols. The kernel links with
# zero unresolved symbols; keep it that way, since an API that is declared
# but never defined (as the crypto_* helpers once were) otherwise builds and
# jumps to address 0.

set -euo pipefail

ELF=${1:?usage: $0 <kernel.elf> [build-dir]}
BUILD_DIR=${2:-$(dirname "$ELF")}
NM=${NM:-nm}
status=0

echo "== Unresolved symbols in $ELF"
mapfile -t undef < <("$NM" -u "$ELF" | awk '{print $NF}' | sort -u)
echo "   ${#undef[@]} unresolved symbol(s) (each call would jump to address 0)"

# Host C library entry points that must never be referenced by the kernel.
FATAL_LIBC='^(malloc|calloc|realloc|free|aligned_alloc|posix_memalign|printf|fprintf|sprintf|snprintf|vprintf|vfprintf|puts|fputs|putchar|fopen|fclose|fread|fwrite|abort|exit|_exit|atexit|__assert_fail|__stack_chk_fail|open|close|read|write|mmap|munmap|ioctl)$'
fatal=()
others=()
for s in "${undef[@]}"; do
    if [[ "$s" =~ $FATAL_LIBC ]]; then
        fatal+=("$s")
    else
        others+=("$s")
    fi
done
if ((${#fatal[@]})); then
    echo "::error::kernel references host libc symbols: ${fatal[*]}"
    echo "   Some host-only (userspace/test) code is being linked into the kernel."
    for s in "${fatal[@]}"; do
        echo "   --- objects referencing $s:"
        find "$BUILD_DIR" -name '*.a' -print0 | while IFS= read -r -d '' lib; do
            "$NM" -A -u "$lib" 2>/dev/null | awk -v s="$s" '$NF==s {print "      " $1}'
        done | sort -u | head -20 || true
    done
    status=1
fi
if ((${#others[@]})); then
    echo "::error::${#others[@]} unresolved kernel symbol(s): every call to one jumps to address 0"
    printf '   %s\n' "${others[@]}" | head -200 || true
    status=1
fi

echo
echo "== Duplicate definitions of core symbols across kernel libraries"
CORE='^(kmalloc|kzalloc|_kzalloc|kcalloc|kfree|krealloc|memset|memcpy|memmove|memcmp|strlen|heap_init|page_alloc|page_alloc_contiguous|page_free|page_free_contiguous|slab_alloc|slab_free|slab_cache_create|kprintf)$'
dups=$(find "$BUILD_DIR" -name '*.a' -print0 |
    xargs -0 -r "$NM" -A --defined-only 2>/dev/null |
    awk '$(NF-1) ~ /^[TW]$/ {print $NF "\t" $1}' |
    awk -F'\t' -v re="$CORE" '$1 ~ re' |
    sort | awk -F'\t' '{n[$1]++; w[$1]=w[$1] "\n      " $2} END {for (s in n) if (n[s] > 1) print s w[s]}' || true)
if [[ -n "$dups" ]]; then
    echo "$dups" | sed 's/^/   /'
    # Which object actually won the link for the allocator entry points?
    if [[ -f "$BUILD_DIR/quantavirt-mb.map" ]]; then
        echo "   linker map: definitions used"
        grep -E '^\s+0x[0-9a-f]+\s+(kmalloc|kfree|kzalloc|_kzalloc|heap_init)$' -B3 \
            "$BUILD_DIR/quantavirt-mb.map" | grep -E '\.o\)?$|^\s+0x' | sed 's/^/      /' | head -40 || true
    fi
    echo "::warning::core kernel symbols are defined more than once (resolved by link order)"
else
    echo "   none"
fi

exit $status
