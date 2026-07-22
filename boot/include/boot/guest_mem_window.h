/* ===========================================================================
 * QuantaVirt — Guest RAM Window (device-emulation memory-safety chokepoint)
 * File: boot/include/boot/guest_mem_window.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 *
 * The emulated device backends translate a guest-supplied physical address to
 * a host pointer under an identity map (host address == GPA). This module holds
 * the host-address extent of the current guest's RAM so those backends can
 * reject any descriptor address that would escape guest RAM before they touch
 * host memory — the single chokepoint that neutralizes arbitrary-host-pointer
 * bugs across every VirtIO backend.
 */
#ifndef QUANTAVIRT_BOOT_GUEST_MEM_WINDOW_H
#define QUANTAVIRT_BOOT_GUEST_MEM_WINDOW_H

#include <stdint.h>
#include <stdbool.h>

/* Configure the guest RAM window. @host_base is the host address at which the
 * guest's physical address 0 lives; @size is the guest RAM size in bytes.
 * Passing size 0 clears the window (validation then fails open). */
void guest_mem_window_set(uint64_t host_base, uint64_t size);

/* Return true if [gpa, gpa+len) lies entirely within the configured guest RAM
 * window. Overflow-safe. Fails OPEN (returns true) only when no window has been
 * configured (size 0) — a misconfiguration, not an attacker-reachable state —
 * so a backend that is wired before the window is set keeps working. */
bool guest_mem_window_valid(uint64_t gpa, uint64_t len);

#endif /* QUANTAVIRT_BOOT_GUEST_MEM_WINDOW_H */
