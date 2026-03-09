/* ===========================================================================
 * QuantaVirt Hypervisor - Guest VirtIO Balloon Device
 * File: boot/include/boot/guest_virtio_balloon.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * VirtIO balloon device for dynamic guest memory management.
 * Allows the hypervisor to reclaim memory from guests (inflate) and
 * return it (deflate) at runtime.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_BOOT_GUEST_VIRTIO_BALLOON_H
#define QUANTAVIRT_BOOT_GUEST_VIRTIO_BALLOON_H

#include <boot/types.h>

/**
 * Initialize the VirtIO balloon device.
 * Registers a VirtIO balloon device on PCI slot 4 with PIO BARs
 * at 0xF000-0xF3FF. Supports inflate/deflate/stats queues.
 *
 * @return 0 on success, negative error code on failure
 */
int guest_virtio_balloon_init(void);

/**
 * Set the balloon target (pages to reclaim from guest).
 *
 * @param num_pages  Number of 4KB pages the balloon should hold
 */
void guest_virtio_balloon_set_target(uint32_t num_pages);

/**
 * Get the current balloon size (pages held by balloon).
 *
 * @return Number of 4KB pages currently inflated
 */
uint32_t guest_virtio_balloon_get_actual(void);

#endif /* QUANTAVIRT_BOOT_GUEST_VIRTIO_BALLOON_H */