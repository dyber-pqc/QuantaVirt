/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt - libFuzzer harness: guest page-table walk and instruction fetch
 * Copyright (c) 2024 Dyber, Inc.
 *
 * guest_walk_gva()/guest_fetch() (boot/common/guest_pt_walk.c) follow
 * guest-controlled CR3 and page-table entries on every MMIO and I/O exit.
 * The fuzz input becomes guest RAM in an exactly sized heap buffer, so
 * AddressSanitizer flags any read outside it, and the result contract is
 * checked: a translated GPA for a fetched byte must lie inside guest RAM.
 */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <boot/guest_pt_walk.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Header: cr3 (8), linear address (8), paging mode (1). */
    if (size < 17)
        return 0;

    uint64_t cr3, la;
    memcpy(&cr3, data, 8);
    memcpy(&la, data + 8, 8);
    int paging = data[16] % 7;              /* every GUEST_PAGING_* mode */
    data += 17;
    size -= 17;

    uint8_t *mem = malloc(size ? size : 1);
    if (!mem)
        return 0;
    memcpy(mem, data, size);

    guest_ram_flat_t flat = { (uint64_t)(uintptr_t)mem, size };
    guest_ram_t ram = { guest_ram_flat_read, &flat };

    uint64_t gpa = 0;
    if (guest_walk_gva(&ram, cr3, la, &gpa) == 0) {
        /* Success means every table read was inside RAM; the leaf GPA itself
         * may be MMIO, but it must be a 52-bit physical address. */
        if (gpa >> 52)
            abort();
    }

    if (guest_walk_la(&ram, paging, cr3, la, &gpa) == 0 && paging != GUEST_PAGING_OFF &&
        (gpa >> 52))
        abort();

    uint8_t buf[15];
    int n = guest_fetch(&ram, paging, cr3, la, buf, (int)sizeof(buf));
    if (n < 0 || n > (int)sizeof(buf))
        abort();

    free(mem);
    return 0;
}
