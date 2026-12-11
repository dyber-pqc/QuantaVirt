/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt - libFuzzer harness: AArch64 stage-2 page tables
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Drives hypervisor/arch/aarch64/stage2/stage2.c with a sequence of
 * operations from the input (page and 2 MiB block maps with read-write or
 * read-only attributes, unmaps, protect/unprotect) over an 8 MiB IPA
 * window, and keeps a shadow of what each IPA page should translate to.
 * After every operation it walks the tables (s2_translate,
 * s2_check_access) and checks:
 *
 *   - a successful operation did exactly what the shadow says: every
 *     page of a block maps to block PA + offset, unmapped pages fault,
 *     read-only pages refuse writes with a permission fault
 *   - a refused operation (a block over a table, a page unmap inside a
 *     block, a misaligned block) changed nothing
 *   - s2_destroy() returns every table page (no leaks), including when
 *     table allocation fails part-way
 *
 * Runs on the build host through tests/unit/aarch64_host.h.
 */

#include "../unit/aarch64_host.h"

#include "../../hypervisor/arch/aarch64/stage2/stage2.c"

#include <stdlib.h>

#define WIN_IPA 0x40000000ULL
#define WIN_PAGES 2048 /* 8 MiB: four 2 MiB blocks */
#define PA_BASE 0x80000000ULL

/* shadow: 0 = unmapped, else PA | 1 (RW) or PA | 3 (RO) */
static uint64_t shadow[WIN_PAGES];

static uint64_t walk(s2_context_t *s2, uint32_t page) {
    uint64_t ipa = WIN_IPA + (uint64_t)page * 4096;
    uint64_t pa = 0;
    if (s2_translate(s2, ipa, &pa) != 0)
        return 0;
    uint32_t wfsc = s2_check_access(s2, ipa, S2_ACCESS_WRITE, NULL);
    if (s2_check_access(s2, ipa, S2_ACCESS_READ, NULL) != S2_FSC_NONE)
        abort(); /* translated but not readable: nothing maps that */
    return (pa & ~0xFFFULL) | (wfsc == S2_FSC_NONE ? 1 : 3);
}

static void verify(s2_context_t *s2, uint32_t first, uint32_t n) {
    for (uint32_t p = first; p < first + n && p < WIN_PAGES; p++) {
        if (walk(s2, p) != shadow[p])
            abort();
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    s2_context_t s2;
    int base = host_pages_live;

    if (size < 1)
        return 0;
    host_log_reset();
    host_alloc_fail_after = data[0] < 16 ? data[0] : -1;
    data++;
    size--;

    memset(shadow, 0, sizeof(shadow));
    if (s2_init(&s2, 1, 40) != 0) {
        if (host_pages_live != base)
            abort();
        host_alloc_fail_after = -1;
        return 0;
    }

    while (size >= 4) {
        uint8_t op = data[0] % 6;
        uint32_t page = ((uint32_t)data[1] | (uint32_t)data[2] << 8) % WIN_PAGES;
        uint8_t arg = data[3];
        data += 4;
        size -= 4;

        uint64_t ipa = WIN_IPA + (uint64_t)page * 4096;
        uint64_t attrs = (arg & 1) ? S2_NORMAL_RO : S2_NORMAL_MEMORY;
        uint64_t ro = (arg & 1) ? 2 : 0;
        uint64_t pa = PA_BASE + (uint64_t)arg * 0x200000;
        uint32_t blk = page & ~511u;

        switch (op) {
        case 0: /* map one page */
            if (s2_map_page(&s2, ipa, pa, attrs) == 0)
                shadow[page] = pa | 1 | ro;
            verify(&s2, page, 1);
            break;
        case 1: /* map a 2 MiB block, maybe misaligned (arg & 2) */
            ipa = WIN_IPA + (uint64_t)((arg & 2) ? page : blk) * 4096;
            if (s2_map_block_2m(&s2, ipa, pa, attrs) == 0) {
                if (ipa & 0x1FFFFF)
                    abort(); /* misaligned block accepted */
                for (uint32_t i = 0; i < 512; i++)
                    shadow[blk + i] = (pa + (uint64_t)i * 4096) | 1 | ro;
            }
            verify(&s2, blk, 512);
            break;
        case 2: /* unmap one page */
            if (s2_unmap_page(&s2, ipa) == 0)
                shadow[page] = 0;
            verify(&s2, blk, 512);
            break;
        case 3: /* write-protect a 2 MiB-aligned range of whole leaves */
            if (s2_protect(&s2, WIN_IPA + (uint64_t)blk * 4096, 0x200000) == 0) {
                for (uint32_t i = 0; i < 512; i++)
                    if (shadow[blk + i])
                        shadow[blk + i] |= 2;
            }
            verify(&s2, blk, 512);
            break;
        case 4: /* make it writable again */
            if (s2_unprotect(&s2, WIN_IPA + (uint64_t)blk * 4096, 0x200000) == 0) {
                for (uint32_t i = 0; i < 512; i++)
                    shadow[blk + i] &= ~2ULL;
            }
            verify(&s2, blk, 512);
            break;
        default: /* check everything */
            verify(&s2, 0, WIN_PAGES);
            break;
        }
    }

    verify(&s2, 0, WIN_PAGES);
    s2_destroy(&s2);
    if (host_pages_live != base)
        abort(); /* leaked table pages */
    host_alloc_fail_after = -1;
    return 0;
}
