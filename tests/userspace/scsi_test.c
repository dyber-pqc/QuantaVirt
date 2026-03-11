/* ===========================================================================
 * QuantaVirt Userspace Test — SCSI Target Emulation
 * File: tests/userspace/scsi_test.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Tests SCSI SPC-4/SBC-3: INQUIRY, READ CAPACITY, TEST UNIT READY,
 * READ/WRITE, and error handling.
 * ===========================================================================
 */

#include "compat.h"

/* Include backend header for types, then mock implementation */
#include "../../devices/storage/backends/backend.h"
#include "mock_blk_backend.h"

/* Pull in scsi.c directly to access static functions */
#include "../../devices/storage/scsi.c"

#include <assert.h>

static int passed = 0;

/* ===========================================================================
 * Test Helpers
 * ===========================================================================
 */

static scsi_device_t *setup_scsi_disk(void) {
    mock_backend_init();

    scsi_device_t *dev = scsi_device_create(SCSI_TYPE_DISK);
    assert(dev != NULL);

    blk_backend_t *be = mock_backend_get();
    scsi_device_attach_backend(dev, be);

    return dev;
}

static scsi_request_t make_request(uint8_t opcode) {
    scsi_request_t req;
    memset(&req, 0, sizeof(req));
    req.cdb[0] = opcode;
    req.cdb_len = 6;
    return req;
}

/* ===========================================================================
 * Tests — INQUIRY
 * ===========================================================================
 */

static void test_scsi_inquiry(void) {
    scsi_device_t *dev = setup_scsi_disk();

    uint8_t buf[96];
    memset(buf, 0, sizeof(buf));

    scsi_request_t req = make_request(SCSI_CMD_INQUIRY);
    req.cdb[4] = sizeof(buf); /* allocation length */
    req.buf = buf;
    req.buf_len = sizeof(buf);

    int ret = scsi_process_command(dev, &req);
    assert(ret == 0);
    assert(req.status == SCSI_STATUS_GOOD);
    assert(req.direction == SCSI_DIR_READ);

    /* Byte 0: peripheral type = DISK (0x00) */
    assert((buf[0] & 0x1F) == SCSI_TYPE_DISK);
    /* Vendor at offset 8 */
    assert(memcmp(buf + 8, "QVIRT", 5) == 0);

    scsi_device_destroy(dev);
    mock_backend_cleanup();
    passed++;
    printf("test_scsi_inquiry: PASSED\n");
}

/* ===========================================================================
 * Tests — READ CAPACITY
 * ===========================================================================
 */

static void test_scsi_read_capacity(void) {
    scsi_device_t *dev = setup_scsi_disk();

    uint8_t buf[8];
    memset(buf, 0, sizeof(buf));

    scsi_request_t req = make_request(SCSI_CMD_READ_CAPACITY_10);
    req.cdb_len = 10;
    req.buf = buf;
    req.buf_len = sizeof(buf);

    int ret = scsi_process_command(dev, &req);
    assert(ret == 0);
    assert(req.status == SCSI_STATUS_GOOD);

    /* Last LBA (big endian): 1MB / 512 - 1 = 2047 */
    uint32_t last_lba = (buf[0] << 24) | (buf[1] << 16) | (buf[2] << 8) | buf[3];
    assert(last_lba == (mock_disk_size / 512) - 1);

    /* Block size (big endian) = 512 */
    uint32_t block_size = (buf[4] << 24) | (buf[5] << 16) | (buf[6] << 8) | buf[7];
    assert(block_size == 512);

    scsi_device_destroy(dev);
    mock_backend_cleanup();
    passed++;
    printf("test_scsi_read_capacity: PASSED\n");
}

/* ===========================================================================
 * Tests — TEST UNIT READY
 * ===========================================================================
 */

static void test_scsi_test_unit_ready(void) {
    scsi_device_t *dev = setup_scsi_disk();

    scsi_request_t req = make_request(SCSI_CMD_TEST_UNIT_READY);

    int ret = scsi_process_command(dev, &req);
    assert(ret == 0);
    assert(req.status == SCSI_STATUS_GOOD);

    scsi_device_destroy(dev);
    mock_backend_cleanup();
    passed++;
    printf("test_scsi_test_unit_ready: PASSED\n");
}

/* ===========================================================================
 * Tests — READ(10)
 * ===========================================================================
 */

static void test_scsi_read_10(void) {
    scsi_device_t *dev = setup_scsi_disk();

    /* Pre-fill disk at LBA 0 */
    memset(mock_disk_data, 0xBB, 512);

    uint8_t buf[512];
    memset(buf, 0, sizeof(buf));

    scsi_request_t req;
    memset(&req, 0, sizeof(req));
    req.cdb[0] = SCSI_CMD_READ_10;
    req.cdb_len = 10;
    /* LBA 0 (bytes 2-5 big endian) */
    req.cdb[2] = 0; req.cdb[3] = 0; req.cdb[4] = 0; req.cdb[5] = 0;
    /* Transfer length 1 (bytes 7-8 big endian) */
    req.cdb[7] = 0; req.cdb[8] = 1;
    req.buf = buf;
    req.buf_len = sizeof(buf);

    int ret = scsi_process_command(dev, &req);
    assert(ret == 0);
    assert(req.status == SCSI_STATUS_GOOD);

    /* Verify data read from backend */
    uint8_t expected[512];
    memset(expected, 0xBB, 512);
    assert(memcmp(buf, expected, 512) == 0);

    scsi_device_destroy(dev);
    mock_backend_cleanup();
    passed++;
    printf("test_scsi_read_10: PASSED\n");
}

/* ===========================================================================
 * Tests — WRITE(10)
 * ===========================================================================
 */

static void test_scsi_write_10(void) {
    scsi_device_t *dev = setup_scsi_disk();

    uint8_t buf[512];
    memset(buf, 0xCC, sizeof(buf));

    scsi_request_t req;
    memset(&req, 0, sizeof(req));
    req.cdb[0] = SCSI_CMD_WRITE_10;
    req.cdb_len = 10;
    /* LBA 0 */
    req.cdb[2] = 0; req.cdb[3] = 0; req.cdb[4] = 0; req.cdb[5] = 0;
    /* Transfer length 1 */
    req.cdb[7] = 0; req.cdb[8] = 1;
    req.buf = buf;
    req.buf_len = sizeof(buf);

    int ret = scsi_process_command(dev, &req);
    assert(ret == 0);
    assert(req.status == SCSI_STATUS_GOOD);

    /* Verify data written to mock disk */
    uint8_t expected[512];
    memset(expected, 0xCC, 512);
    assert(memcmp(mock_disk_data, expected, 512) == 0);

    scsi_device_destroy(dev);
    mock_backend_cleanup();
    passed++;
    printf("test_scsi_write_10: PASSED\n");
}

/* ===========================================================================
 * Tests — Illegal Opcode
 * ===========================================================================
 */

static void test_scsi_illegal_opcode(void) {
    scsi_device_t *dev = setup_scsi_disk();

    scsi_request_t req = make_request(0xFF); /* invalid opcode */

    int ret = scsi_process_command(dev, &req);
    assert(ret == 0);
    assert(req.status == SCSI_STATUS_CHECK_CONDITION);

    /* Sense should be ILLEGAL REQUEST (key=5), ASC=0x20 (invalid opcode) */
    assert(dev->sense.key == SCSI_SENSE_ILLEGAL_REQUEST);
    assert(dev->sense.asc == 0x20);

    scsi_device_destroy(dev);
    mock_backend_cleanup();
    passed++;
    printf("test_scsi_illegal_opcode: PASSED\n");
}

/* ===========================================================================
 * Main
 * ===========================================================================
 */

int main(void) {
    printf("=== SCSI Target Tests ===\n");

    test_scsi_inquiry();
    test_scsi_read_capacity();
    test_scsi_test_unit_ready();
    test_scsi_read_10();
    test_scsi_write_10();
    test_scsi_illegal_opcode();

    printf("\nSCSI: %d/%d PASSED\n", passed, passed);
    return 0;
}
