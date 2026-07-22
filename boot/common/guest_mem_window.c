/* ===========================================================================
 * QuantaVirt — Guest RAM Window (device-emulation memory-safety chokepoint)
 * File: boot/common/guest_mem_window.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 */
#include <boot/guest_mem_window.h>

/* Host-address extent of the current guest's RAM. size 0 == unconfigured. */
static uint64_t g_ram_base;
static uint64_t g_ram_size;

void guest_mem_window_set(uint64_t host_base, uint64_t size)
{
    g_ram_base = host_base;
    g_ram_size = size;
}

bool guest_mem_window_valid(uint64_t gpa, uint64_t len)
{
    /* Fail open only when unconfigured. */
    if (g_ram_size == 0)
        return true;

    /* Overflow-safe containment check: gpa in [base, base+size) and the whole
     * [gpa, gpa+len) span fits. */
    if (len > g_ram_size)
        return false;
    if (gpa < g_ram_base)
        return false;
    return (gpa - g_ram_base) <= (g_ram_size - len);
}
