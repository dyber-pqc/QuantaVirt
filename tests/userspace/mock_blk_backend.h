/* ===========================================================================
 * QuantaVirt Userspace Test — Mock Block Backend
 * File: tests/userspace/mock_blk_backend.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Memory-backed blk_backend_t for storage driver tests.
 * Implements read/write/flush against a malloc'd buffer.
 *
 * NOTE: Functions are non-static to satisfy extern prototypes in backend.h.
 * Include this header AFTER backend.h.
 * ===========================================================================
 */

#ifndef MOCK_BLK_BACKEND_H
#define MOCK_BLK_BACKEND_H

#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define MOCK_DISK_SIZE (1 * 1024 * 1024) /* 1 MB */

static uint8_t *mock_disk_data = NULL;
static uint64_t mock_disk_size = MOCK_DISK_SIZE;
static int mock_flush_count = 0;
static bool mock_read_only = false;

static void mock_backend_init(void) {
    if (!mock_disk_data) {
        mock_disk_data = calloc(1, mock_disk_size);
    }
    mock_flush_count = 0;
}

static void mock_backend_cleanup(void) {
    free(mock_disk_data);
    mock_disk_data = NULL;
}

/* --- blk_* API implementations (non-static, satisfy backend.h externs) --- */

ssize_t blk_read(blk_backend_t *backend, uint64_t offset,
                  void *buf, size_t len) {
    (void)backend;
    if (offset + len > mock_disk_size) return -1;
    memcpy(buf, mock_disk_data + offset, len);
    return (ssize_t)len;
}

ssize_t blk_write(blk_backend_t *backend, uint64_t offset,
                   const void *buf, size_t len) {
    (void)backend;
    if (offset + len > mock_disk_size) return -1;
    memcpy(mock_disk_data + offset, buf, len);
    return (ssize_t)len;
}

int blk_flush(blk_backend_t *backend) {
    (void)backend;
    mock_flush_count++;
    return 0;
}

uint64_t blk_get_size(blk_backend_t *backend) {
    (void)backend;
    return mock_disk_size;
}

bool blk_is_read_only(blk_backend_t *backend) {
    (void)backend;
    return mock_read_only;
}

bool blk_has_flag(blk_backend_t *backend, uint32_t flag) {
    (void)backend;
    (void)flag;
    return false;
}

int blk_discard(blk_backend_t *backend, uint64_t offset, uint64_t length) {
    (void)backend;
    if (offset + length > mock_disk_size) return -1;
    memset(mock_disk_data + offset, 0, length);
    return 0;
}

int blk_write_zeroes(blk_backend_t *backend, uint64_t offset,
                     uint64_t length, bool unmap) {
    (void)backend;
    (void)unmap;
    if (offset + length > mock_disk_size) return -1;
    memset(mock_disk_data + offset, 0, length);
    return 0;
}

/* Provide a dummy blk_backend_t instance */
static blk_backend_t mock_backend_instance;

static blk_backend_t *mock_backend_get(void) {
    memset(&mock_backend_instance, 0, sizeof(mock_backend_instance));
    mock_backend_instance.size = mock_disk_size;
    mock_backend_instance.sector_size = 512;
    return &mock_backend_instance;
}

#endif /* MOCK_BLK_BACKEND_H */
