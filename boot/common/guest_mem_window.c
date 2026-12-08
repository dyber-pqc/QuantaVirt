/* ===========================================================================
 * QuantaVirt — Guest RAM Window (device-emulation memory-safety chokepoint)
 * File: boot/common/guest_mem_window.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 */
#include <boot/guest_mem_window.h>

/* Host base of guest RAM: guest physical address 0 maps to this host address.
 * size 0 == unconfigured: every access is rejected. */
static uint64_t g_ram_base;
static uint64_t g_ram_size;

void guest_mem_window_set(uint64_t host_base, uint64_t size)
{
    /* host_base 0 is legal: the built-in self-test guests run without
     * NPT/EPT translation (GPA == HPA) and publish an explicit, bounded
     * identity window. Only size 0 clears the window. */
    g_ram_base = host_base;
    g_ram_size = size;
}

void guest_mem_window_release(uint64_t host_base)
{
    /* Only drop the window if it still points at the RAM being freed, so
     * tearing down an unrelated context cannot unpublish the live guest. */
    if (g_ram_size != 0 && g_ram_base == host_base) {
        g_ram_base = 0;
        g_ram_size = 0;
    }
}

bool guest_mem_window_valid(uint64_t gpa, uint64_t len)
{
    /* SECURITY: fail CLOSED when no guest RAM window is published. Treating
     * an unconfigured window as "allow everything" let a guest hand the
     * device backends raw host addresses (any path that forgot to call
     * guest_mem_window_set(), e.g. the VMX/EPT Linux boot, became an
     * arbitrary hypervisor-memory read/write primitive). */
    if (g_ram_size == 0)
        return false;

    /* gpa is guest-relative; the whole [gpa, gpa+len) span must fit in
     * [0, size). Overflow-safe. */
    if (len > g_ram_size)
        return false;
    return gpa <= g_ram_size - len;
}

void *guest_mem_window_host(uint64_t gpa)
{
    /* GPA 0 lives at the host base. Callers must have checked the range with
     * guest_mem_window_valid(), which rejects everything while unconfigured. */
    return (void *)(uintptr_t)(g_ram_base + gpa);
}
