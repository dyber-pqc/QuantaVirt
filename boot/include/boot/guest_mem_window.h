/* ===========================================================================
 * QuantaVirt — Guest RAM Window (device-emulation memory-safety chokepoint)
 * File: boot/include/boot/guest_mem_window.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 *
 * The emulated device backends receive guest *physical* addresses (GPAs, from
 * virtqueue descriptors) that are relative to the guest's own address space
 * (GPA 0 .. size). NPT maps GPA 0 to a host base (guest_memory_base), so the
 * host pointer for a GPA is `guest_memory_base + gpa` — the same translation
 * the software page-table walker in vmexit.c performs. This module is the
 * single validated translation point so a backend can (a) reject any GPA that
 * escapes guest RAM and (b) convert a valid GPA to the correct host pointer,
 * instead of dereferencing the raw GPA as a host address.
 */
#ifndef QUANTAVIRT_BOOT_GUEST_MEM_WINDOW_H
#define QUANTAVIRT_BOOT_GUEST_MEM_WINDOW_H

#include <stdint.h>
#include <stdbool.h>

/* Identity window (host base 0) published only while the built-in real-mode
 * self-test guests run; they keep all guest data below 1MB. */
#define SELFTEST_GUEST_WINDOW_SIZE (1ULL << 20)

/* Configure the guest RAM window. @host_base is the host address at which the
 * guest's physical address 0 lives (NPT/EPT base); @size is the guest RAM size
 * in bytes. Passing size 0 clears the window, after which
 * every guest access is rejected. Every guest-boot path that wires up device
 * backends MUST call this before the guest runs. */
void guest_mem_window_set(uint64_t host_base, uint64_t size);

/* Clear the window if it currently points at @host_base. Call this before the
 * guest RAM at @host_base is freed so no backend can touch freed memory. */
void guest_mem_window_release(uint64_t host_base);

/* Return true if the guest-relative range [gpa, gpa+len) fits within guest RAM
 * ([0, size)). Overflow-safe. Fails CLOSED (false) when unconfigured. */
bool guest_mem_window_valid(uint64_t gpa, uint64_t len);

/* Translate a guest physical address to a host pointer (guest_memory_base+gpa).
 * Callers must have validated the GPA with guest_mem_window_valid() first. */
void *guest_mem_window_host(uint64_t gpa);

#endif /* QUANTAVIRT_BOOT_GUEST_MEM_WINDOW_H */
