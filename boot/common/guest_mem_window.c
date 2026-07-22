/* ===========================================================================
 * QuantaVirt — Guest RAM Window (device-emulation memory-safety chokepoint)
 * File: boot/common/guest_mem_window.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 */
#include <boot/guest_mem_window.h>

/* Host base of guest RAM: guest physical address 0 maps to this host address.
 * size 0 == unconfigured (validation fails open, translation is the identity). */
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

    /* gpa is guest-relative; the whole [gpa, gpa+len) span must fit in
     * [0, size). Overflow-safe. */
    if (len > g_ram_size)
        return false;
    return gpa <= g_ram_size - len;
}

void *guest_mem_window_host(uint64_t gpa)
{
    /* GPA 0 lives at the host base. When unconfigured, g_ram_base is 0 and this
     * is the identity, matching the historical bare-GPA behavior. */
    return (void *)(uintptr_t)(g_ram_base + gpa);
}
