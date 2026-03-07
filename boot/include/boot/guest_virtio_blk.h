/* ===========================================================================
 * QuantaVirt Hypervisor - Guest VirtIO Block Device
 * File: boot/include/boot/guest_virtio_blk.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * VirtIO-blk device for guest Linux boot.
 * Serves a raw disk image loaded as a multiboot2 module.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_BOOT_GUEST_VIRTIO_BLK_H
#define QUANTAVIRT_BOOT_GUEST_VIRTIO_BLK_H

#include <boot/types.h>

/**
 * Initialize guest VirtIO-blk device
 *
 * @param disk_data   Pointer to raw disk image in memory
 * @param disk_size   Size of disk image in bytes
 * @return 0 on success, negative on error
 */
int guest_virtio_blk_init(void *disk_data, size_t disk_size);

#endif /* QUANTAVIRT_BOOT_GUEST_VIRTIO_BLK_H */
