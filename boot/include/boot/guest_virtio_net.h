/* ===========================================================================
 * QuantaVirt Hypervisor - Guest VirtIO Network Device
 * File: boot/include/boot/guest_virtio_net.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 */

#ifndef QUANTAVIRT_BOOT_GUEST_VIRTIO_NET_H
#define QUANTAVIRT_BOOT_GUEST_VIRTIO_NET_H

#include <boot/types.h>

/**
 * Initialize the VirtIO-net device.
 * Registers a VirtIO network device on PCI slot 3 with PIO BARs
 * at 0xE000-0xE3FF. Operates in sink mode: accepts TX packets
 * (counted but discarded) and provides no RX traffic.
 *
 * @param mac  6-byte MAC address for the device (NULL for default)
 * @return 0 on success, negative error code on failure
 */
int guest_virtio_net_init(const uint8_t *mac);

#endif /* QUANTAVIRT_BOOT_GUEST_VIRTIO_NET_H */
