/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - Storage Integration Tests
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Tests for disk image creation, storage backend attach/detach,
 * block read/write operations, and snapshot management.
 */

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* =========================================================================
 * Constants
 * =========================================================================
 */

#define BLOCK_SIZE          512
#define MAX_BLOCKS          256
#define MAX_DISKS           8
#define MAX_SNAPSHOTS       4
#define DISK_NAME_LEN       32

typedef enum {
    DISK_FORMAT_RAW = 0,
    DISK_FORMAT_QCOW2
} disk_format_t;

/* =========================================================================
 * Mock Structures
 * =========================================================================
 */

typedef struct {
    unsigned char data[MAX_BLOCKS][BLOCK_SIZE];
    int block_count;
} mock_snapshot_t;

typedef struct {
    int active;
    char name[DISK_NAME_LEN];
    disk_format_t format;
    unsigned long long size_blocks;
    unsigned char blocks[MAX_BLOCKS][BLOCK_SIZE];
    int attached;
    int readonly;
    mock_snapshot_t *snapshots[MAX_SNAPSHOTS];
    int snapshot_count;
} mock_disk_t;

static mock_disk_t g_disks[MAX_DISKS];

/* =========================================================================
 * Mock Functions
 * =========================================================================
 */

static void storage_reset(void) {
    for (int i = 0; i < MAX_DISKS; i++) {
        for (int s = 0; s < MAX_SNAPSHOTS; s++) {
            if (g_disks[i].snapshots[s]) {
                free(g_disks[i].snapshots[s]);
                g_disks[i].snapshots[s] = NULL;
            }
        }
    }
    memset(g_disks, 0, sizeof(g_disks));
}

static int disk_create(const char *name, disk_format_t format,
                       unsigned long long size_blocks) {
    if (size_blocks > MAX_BLOCKS) size_blocks = MAX_BLOCKS;
    for (int i = 0; i < MAX_DISKS; i++) {
        if (!g_disks[i].active) {
            memset(&g_disks[i], 0, sizeof(mock_disk_t));
            g_disks[i].active = 1;
            strncpy(g_disks[i].name, name, DISK_NAME_LEN - 1);
            g_disks[i].format = format;
            g_disks[i].size_blocks = size_blocks;
            return i;
        }
    }
    return -1;
}

static int disk_destroy(int disk_id) {
    if (disk_id < 0 || disk_id >= MAX_DISKS || !g_disks[disk_id].active)
        return -1;
    if (g_disks[disk_id].attached) return -1;
    for (int s = 0; s < MAX_SNAPSHOTS; s++) {
        if (g_disks[disk_id].snapshots[s]) {
            free(g_disks[disk_id].snapshots[s]);
            g_disks[disk_id].snapshots[s] = NULL;
        }
    }
    memset(&g_disks[disk_id], 0, sizeof(mock_disk_t));
    return 0;
}

static int disk_attach(int disk_id, int readonly) {
    if (disk_id < 0 || disk_id >= MAX_DISKS || !g_disks[disk_id].active)
        return -1;
    if (g_disks[disk_id].attached) return -1;
    g_disks[disk_id].attached = 1;
    g_disks[disk_id].readonly = readonly;
    return 0;
}

static int disk_detach(int disk_id) {
    if (disk_id < 0 || disk_id >= MAX_DISKS || !g_disks[disk_id].active)
        return -1;
    if (!g_disks[disk_id].attached) return -1;
    g_disks[disk_id].attached = 0;
    return 0;
}

static int disk_read(int disk_id, unsigned long long block,
                     unsigned char *buf) {
    if (disk_id < 0 || disk_id >= MAX_DISKS || !g_disks[disk_id].active)
        return -1;
    if (!g_disks[disk_id].attached) return -1;
    if (block >= g_disks[disk_id].size_blocks) return -1;
    memcpy(buf, g_disks[disk_id].blocks[block], BLOCK_SIZE);
    return 0;
}

static int disk_write(int disk_id, unsigned long long block,
                      const unsigned char *buf) {
    if (disk_id < 0 || disk_id >= MAX_DISKS || !g_disks[disk_id].active)
        return -1;
    if (!g_disks[disk_id].attached) return -1;
    if (g_disks[disk_id].readonly) return -1;
    if (block >= g_disks[disk_id].size_blocks) return -1;
    memcpy(g_disks[disk_id].blocks[block], buf, BLOCK_SIZE);
    return 0;
}

static int disk_snapshot_create(int disk_id) {
    if (disk_id < 0 || disk_id >= MAX_DISKS || !g_disks[disk_id].active)
        return -1;
    if (g_disks[disk_id].snapshot_count >= MAX_SNAPSHOTS) return -1;
    mock_snapshot_t *snap = (mock_snapshot_t *)calloc(1, sizeof(mock_snapshot_t));
    if (!snap) return -1;
    int blocks = (int)g_disks[disk_id].size_blocks;
    snap->block_count = blocks;
    for (int i = 0; i < blocks; i++)
        memcpy(snap->data[i], g_disks[disk_id].blocks[i], BLOCK_SIZE);
    int idx = g_disks[disk_id].snapshot_count++;
    g_disks[disk_id].snapshots[idx] = snap;
    return idx;
}

static int disk_snapshot_restore(int disk_id, int snap_id) {
    if (disk_id < 0 || disk_id >= MAX_DISKS || !g_disks[disk_id].active)
        return -1;
    if (snap_id < 0 || snap_id >= g_disks[disk_id].snapshot_count)
        return -1;
    mock_snapshot_t *snap = g_disks[disk_id].snapshots[snap_id];
    if (!snap) return -1;
    for (int i = 0; i < snap->block_count; i++)
        memcpy(g_disks[disk_id].blocks[i], snap->data[i], BLOCK_SIZE);
    return 0;
}

/* =========================================================================
 * Test Functions
 * =========================================================================
 */

static void test_disk_create_destroy(void) {
    storage_reset();
    int d = disk_create("root.img", DISK_FORMAT_RAW, 64);
    assert(d >= 0);
    assert(g_disks[d].active == 1);
    assert(g_disks[d].size_blocks == 64);
    assert(strcmp(g_disks[d].name, "root.img") == 0);
    assert(disk_destroy(d) == 0);
    assert(g_disks[d].active == 0);
    printf("  test_disk_create_destroy: PASSED\n");
}

static void test_disk_attach_detach(void) {
    storage_reset();
    int d = disk_create("data.img", DISK_FORMAT_QCOW2, 32);
    assert(d >= 0);
    assert(disk_attach(d, 0) == 0);
    assert(g_disks[d].attached == 1);
    /* Double attach fails */
    assert(disk_attach(d, 0) == -1);
    assert(disk_detach(d) == 0);
    assert(g_disks[d].attached == 0);
    printf("  test_disk_attach_detach: PASSED\n");
}

static void test_block_read_write(void) {
    storage_reset();
    int d = disk_create("rw.img", DISK_FORMAT_RAW, 16);
    assert(d >= 0);
    assert(disk_attach(d, 0) == 0);

    unsigned char wbuf[BLOCK_SIZE];
    unsigned char rbuf[BLOCK_SIZE];
    memset(wbuf, 0xAB, BLOCK_SIZE);
    assert(disk_write(d, 0, wbuf) == 0);
    assert(disk_read(d, 0, rbuf) == 0);
    assert(memcmp(wbuf, rbuf, BLOCK_SIZE) == 0);
    printf("  test_block_read_write: PASSED\n");
}

static void test_readonly_write_fails(void) {
    storage_reset();
    int d = disk_create("ro.img", DISK_FORMAT_RAW, 8);
    assert(d >= 0);
    assert(disk_attach(d, 1) == 0);
    unsigned char buf[BLOCK_SIZE];
    memset(buf, 0xFF, BLOCK_SIZE);
    assert(disk_write(d, 0, buf) == -1);
    printf("  test_readonly_write_fails: PASSED\n");
}

static void test_out_of_bounds_access(void) {
    storage_reset();
    int d = disk_create("small.img", DISK_FORMAT_RAW, 4);
    assert(d >= 0);
    assert(disk_attach(d, 0) == 0);
    unsigned char buf[BLOCK_SIZE];
    assert(disk_read(d, 4, buf) == -1);
    assert(disk_write(d, 100, buf) == -1);
    printf("  test_out_of_bounds_access: PASSED\n");
}

static void test_snapshot_create_restore(void) {
    storage_reset();
    int d = disk_create("snap.img", DISK_FORMAT_RAW, 8);
    assert(d >= 0);
    assert(disk_attach(d, 0) == 0);

    /* Write initial data */
    unsigned char orig[BLOCK_SIZE];
    memset(orig, 0xAA, BLOCK_SIZE);
    assert(disk_write(d, 0, orig) == 0);

    /* Take snapshot */
    int snap = disk_snapshot_create(d);
    assert(snap >= 0);

    /* Overwrite data */
    unsigned char modified[BLOCK_SIZE];
    memset(modified, 0xBB, BLOCK_SIZE);
    assert(disk_write(d, 0, modified) == 0);
    unsigned char rbuf[BLOCK_SIZE];
    assert(disk_read(d, 0, rbuf) == 0);
    assert(rbuf[0] == 0xBB);

    /* Restore snapshot */
    assert(disk_snapshot_restore(d, snap) == 0);
    assert(disk_read(d, 0, rbuf) == 0);
    assert(memcmp(rbuf, orig, BLOCK_SIZE) == 0);
    printf("  test_snapshot_create_restore: PASSED\n");
}

static void test_multiple_disks(void) {
    storage_reset();
    int d1 = disk_create("disk1.img", DISK_FORMAT_RAW, 16);
    int d2 = disk_create("disk2.img", DISK_FORMAT_QCOW2, 32);
    assert(d1 >= 0 && d2 >= 0 && d1 != d2);
    assert(g_disks[d1].format == DISK_FORMAT_RAW);
    assert(g_disks[d2].format == DISK_FORMAT_QCOW2);
    disk_destroy(d1);
    disk_destroy(d2);
    printf("  test_multiple_disks: PASSED\n");
}

static void test_destroy_attached_fails(void) {
    storage_reset();
    int d = disk_create("busy.img", DISK_FORMAT_RAW, 8);
    assert(d >= 0);
    assert(disk_attach(d, 0) == 0);
    /* Cannot destroy while attached */
    assert(disk_destroy(d) == -1);
    assert(disk_detach(d) == 0);
    assert(disk_destroy(d) == 0);
    printf("  test_destroy_attached_fails: PASSED\n");
}

static void test_unattached_io_fails(void) {
    storage_reset();
    int d = disk_create("noio.img", DISK_FORMAT_RAW, 8);
    assert(d >= 0);
    unsigned char buf[BLOCK_SIZE];
    /* IO without attach should fail */
    assert(disk_read(d, 0, buf) == -1);
    assert(disk_write(d, 0, buf) == -1);
    printf("  test_unattached_io_fails: PASSED\n");
}

static void test_snapshot_limit(void) {
    storage_reset();
    int d = disk_create("snapmax.img", DISK_FORMAT_RAW, 4);
    assert(d >= 0);
    assert(disk_attach(d, 0) == 0);
    for (int i = 0; i < MAX_SNAPSHOTS; i++)
        assert(disk_snapshot_create(d) >= 0);
    /* Exceeding limit should fail */
    assert(disk_snapshot_create(d) == -1);
    printf("  test_snapshot_limit: PASSED\n");
}

/* =========================================================================
 * Main
 * =========================================================================
 */

int main(void) {
    printf("=== Storage Integration Tests ===\n");

    test_disk_create_destroy();
    test_disk_attach_detach();
    test_block_read_write();
    test_readonly_write_fails();
    test_out_of_bounds_access();
    test_snapshot_create_restore();
    test_multiple_disks();
    test_destroy_attached_fails();
    test_unattached_io_fails();
    test_snapshot_limit();

    printf("=== All 10 Storage tests PASSED ===\n");
    return 0;
}
