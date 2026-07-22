/* ===========================================================================
 * QuantaVirt Hypervisor - SCSI Target Emulation
 * File: devices/storage/scsi.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * SCSI target emulation for virtual disk and CD-ROM devices.
 *
 * Features:
 *   - SCSI Primary Commands (SPC-4)
 *   - SCSI Block Commands (SBC-3)
 *   - SCSI Multimedia Commands (MMC-6) for CD-ROM
 *   - Multiple LUN support
 *   - Command queuing
 *   - Sense data handling
 * ===========================================================================
 */

#include "backends/backend.h"
#include <quantavirt/debug.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/types.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

/* SCSI Status Codes */
#define SCSI_STATUS_GOOD 0x00
#define SCSI_STATUS_CHECK_CONDITION 0x02
#define SCSI_STATUS_CONDITION_MET 0x04
#define SCSI_STATUS_BUSY 0x08
#define SCSI_STATUS_RESERVATION_CONFLICT 0x18
#define SCSI_STATUS_TASK_SET_FULL 0x28
#define SCSI_STATUS_ACA_ACTIVE 0x30
#define SCSI_STATUS_TASK_ABORTED 0x40

/* SCSI Sense Keys */
#define SCSI_SENSE_NO_SENSE 0x00
#define SCSI_SENSE_RECOVERED_ERROR 0x01
#define SCSI_SENSE_NOT_READY 0x02
#define SCSI_SENSE_MEDIUM_ERROR 0x03
#define SCSI_SENSE_HARDWARE_ERROR 0x04
#define SCSI_SENSE_ILLEGAL_REQUEST 0x05
#define SCSI_SENSE_UNIT_ATTENTION 0x06
#define SCSI_SENSE_DATA_PROTECT 0x07
#define SCSI_SENSE_BLANK_CHECK 0x08
#define SCSI_SENSE_VENDOR_SPECIFIC 0x09
#define SCSI_SENSE_COPY_ABORTED 0x0A
#define SCSI_SENSE_ABORTED_COMMAND 0x0B
#define SCSI_SENSE_VOLUME_OVERFLOW 0x0D
#define SCSI_SENSE_MISCOMPARE 0x0E

/* SCSI Commands */
#define SCSI_CMD_TEST_UNIT_READY 0x00
#define SCSI_CMD_REQUEST_SENSE 0x03
#define SCSI_CMD_FORMAT_UNIT 0x04
#define SCSI_CMD_READ_6 0x08
#define SCSI_CMD_WRITE_6 0x0A
#define SCSI_CMD_INQUIRY 0x12
#define SCSI_CMD_MODE_SELECT_6 0x15
#define SCSI_CMD_RESERVE_6 0x16
#define SCSI_CMD_RELEASE_6 0x17
#define SCSI_CMD_MODE_SENSE_6 0x1A
#define SCSI_CMD_START_STOP_UNIT 0x1B
#define SCSI_CMD_PREVENT_ALLOW_MEDIUM 0x1E
#define SCSI_CMD_READ_CAPACITY_10 0x25
#define SCSI_CMD_READ_10 0x28
#define SCSI_CMD_WRITE_10 0x2A
#define SCSI_CMD_SEEK_10 0x2B
#define SCSI_CMD_WRITE_VERIFY_10 0x2E
#define SCSI_CMD_VERIFY_10 0x2F
#define SCSI_CMD_SYNCHRONIZE_CACHE_10 0x35
#define SCSI_CMD_WRITE_BUFFER 0x3B
#define SCSI_CMD_READ_BUFFER 0x3C
#define SCSI_CMD_UNMAP 0x42
#define SCSI_CMD_READ_TOC 0x43
#define SCSI_CMD_GET_CONFIGURATION 0x46
#define SCSI_CMD_GET_EVENT_STATUS 0x4A
#define SCSI_CMD_LOG_SELECT 0x4C
#define SCSI_CMD_LOG_SENSE 0x4D
#define SCSI_CMD_MODE_SELECT_10 0x55
#define SCSI_CMD_MODE_SENSE_10 0x5A
#define SCSI_CMD_ATA_PASSTHROUGH_16 0x85
#define SCSI_CMD_READ_16 0x88
#define SCSI_CMD_WRITE_16 0x8A
#define SCSI_CMD_WRITE_SAME_16 0x93
#define SCSI_CMD_SERVICE_ACTION_IN 0x9E
#define SCSI_CMD_REPORT_LUNS 0xA0
#define SCSI_CMD_ATA_PASSTHROUGH_12 0xA1
#define SCSI_CMD_MAINTENANCE_IN 0xA3
#define SCSI_CMD_READ_12 0xA8
#define SCSI_CMD_WRITE_12 0xAA
#define SCSI_CMD_VERIFY_12 0xAF

/* Service Action In sub-commands */
#define SCSI_SAI_READ_CAPACITY_16 0x10
#define SCSI_SAI_GET_LBA_STATUS 0x12

/* Inquiry Page Codes */
#define SCSI_INQ_EVPD_SUPPORTED_PAGES 0x00
#define SCSI_INQ_EVPD_UNIT_SERIAL 0x80
#define SCSI_INQ_EVPD_DEVICE_ID 0x83
#define SCSI_INQ_EVPD_BLOCK_LIMITS 0xB0
#define SCSI_INQ_EVPD_BLOCK_DEVICE 0xB1
#define SCSI_INQ_EVPD_LBP 0xB2

/* Mode Page Codes */
#define SCSI_MODE_PAGE_RW_ERROR 0x01
#define SCSI_MODE_PAGE_DISCONNECT 0x02
#define SCSI_MODE_PAGE_FORMAT 0x03
#define SCSI_MODE_PAGE_GEOMETRY 0x04
#define SCSI_MODE_PAGE_CACHING 0x08
#define SCSI_MODE_PAGE_CONTROL 0x0A
#define SCSI_MODE_PAGE_POWER 0x1A
#define SCSI_MODE_PAGE_FAULT_REPORTING 0x1C
#define SCSI_MODE_PAGE_ALL 0x3F

/* Device Types */
#define SCSI_TYPE_DISK 0x00
#define SCSI_TYPE_TAPE 0x01
#define SCSI_TYPE_PRINTER 0x02
#define SCSI_TYPE_PROCESSOR 0x03
#define SCSI_TYPE_WORM 0x04
#define SCSI_TYPE_ROM 0x05
#define SCSI_TYPE_SCANNER 0x06
#define SCSI_TYPE_MOD 0x07
#define SCSI_TYPE_MEDIUM_CHANGER 0x08
#define SCSI_TYPE_STORAGE_ARRAY 0x0C
#define SCSI_TYPE_ENCLOSURE 0x0D
#define SCSI_TYPE_RBC 0x0E
#define SCSI_TYPE_OSD 0x11
#define SCSI_TYPE_NO_LUN 0x7F

/* Block Size */
#define SCSI_BLOCK_SIZE 512
#define SCSI_CDROM_BLOCK_SIZE 2048

/* Maximum CDB size */
#define SCSI_MAX_CDB_SIZE 16

/* Maximum sense data size */
#define SCSI_SENSE_SIZE 96

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* Sense data */
typedef struct scsi_sense {
    uint8_t key;  /* Sense key */
    uint8_t asc;  /* Additional sense code */
    uint8_t ascq; /* Additional sense code qualifier */
} scsi_sense_t;

/* SCSI request */
typedef struct scsi_request {
    uint8_t cdb[SCSI_MAX_CDB_SIZE];
    int cdb_len;

    void *buf;       /* Data buffer */
    size_t buf_len;  /* Buffer length */
    size_t xfer_len; /* Transfer length */

    int direction; /* Data direction */
#define SCSI_DIR_NONE 0
#define SCSI_DIR_READ 1
#define SCSI_DIR_WRITE 2

    uint8_t status;     /* SCSI status */
    scsi_sense_t sense; /* Sense data */

    /* Completion callback */
    void (*complete)(struct scsi_request *req, void *opaque);
    void *opaque;

} scsi_request_t;

/* SCSI device */
typedef struct scsi_device {
    uint8_t type; /* Device type */
    uint32_t lun; /* Logical unit number */

    /* Geometry */
    uint64_t num_blocks;
    uint32_t block_size;

    /* Backend */
    blk_backend_t *backend;

    /* Device identification */
    char vendor[9];
    char product[17];
    char version[5];
    char serial[21];

    /* State */
    bool present;
    bool removable;
    bool readonly;
    bool started;
    bool locked;

    /* Pending sense */
    scsi_sense_t sense;
    bool sense_valid;

    /* Statistics */
    uint64_t read_ops;
    uint64_t write_ops;

} scsi_device_t;

/* SCSI bus */
typedef struct scsi_bus {
    scsi_device_t *devices[256];
    int num_devices;

} scsi_bus_t;

/* ===========================================================================
 * Sense Data Handling
 * ===========================================================================
 */

static void scsi_set_sense(scsi_device_t *dev, uint8_t key, uint8_t asc,
                           uint8_t ascq) {
    dev->sense.key = key;
    dev->sense.asc = asc;
    dev->sense.ascq = ascq;
    dev->sense_valid = true;
}

static void scsi_clear_sense(scsi_device_t *dev) {
    dev->sense.key = SCSI_SENSE_NO_SENSE;
    dev->sense.asc = 0;
    dev->sense.ascq = 0;
    dev->sense_valid = false;
}

static int scsi_build_sense(scsi_device_t *dev, uint8_t *buf, int len) {
    int size = 18; /* Fixed format sense data */

    if (len < size)
        size = len;
    memset(buf, 0, size);

    buf[0] = 0x70; /* Current errors, fixed format */
    buf[2] = dev->sense.key;
    buf[7] = 10; /* Additional sense length */
    buf[12] = dev->sense.asc;
    buf[13] = dev->sense.ascq;

    return size;
}

/* ===========================================================================
 * Inquiry Response
 * ===========================================================================
 */

static int scsi_inquiry_standard(scsi_device_t *dev, uint8_t *buf, int len) {
    int size = 36;

    if (len < size)
        size = len;
    memset(buf, 0, size);

    buf[0] = dev->type;
    buf[1] = dev->removable ? 0x80 : 0;
    buf[2] = 5;  /* SPC-3 */
    buf[3] = 2;  /* Response format */
    buf[4] = 31; /* Additional length */
    buf[5] = 0;
    buf[6] = 0;
    buf[7] = 0x02; /* Command queuing */

    memcpy(&buf[8], dev->vendor, 8);
    memcpy(&buf[16], dev->product, 16);
    memcpy(&buf[32], dev->version, 4);

    return size;
}

static int scsi_inquiry_supported_pages(scsi_device_t *dev, uint8_t *buf,
                                        int len) {
    int size = 8;

    if (len < size)
        size = len;
    memset(buf, 0, size);

    buf[0] = dev->type;
    buf[1] = SCSI_INQ_EVPD_SUPPORTED_PAGES;
    buf[3] = 4; /* Page length */
    buf[4] = SCSI_INQ_EVPD_SUPPORTED_PAGES;
    buf[5] = SCSI_INQ_EVPD_UNIT_SERIAL;
    buf[6] = SCSI_INQ_EVPD_DEVICE_ID;
    buf[7] = SCSI_INQ_EVPD_BLOCK_LIMITS;

    return size;
}

static int scsi_inquiry_serial(scsi_device_t *dev, uint8_t *buf, int len) {
    int serial_len = strlen(dev->serial);
    int size = 4 + serial_len;

    if (len < size)
        size = len;
    memset(buf, 0, size);

    buf[0] = dev->type;
    buf[1] = SCSI_INQ_EVPD_UNIT_SERIAL;
    buf[3] = serial_len;
    memcpy(&buf[4], dev->serial, serial_len);

    return size;
}

static int scsi_inquiry_device_id(scsi_device_t *dev, uint8_t *buf, int len) {
    int serial_len = strlen(dev->serial);
    int size = 8 + serial_len;

    if (len < size)
        size = len;
    memset(buf, 0, size);

    buf[0] = dev->type;
    buf[1] = SCSI_INQ_EVPD_DEVICE_ID;
    buf[3] = 4 + serial_len;

    /* NAA identifier */
    buf[4] = 0x01; /* Binary, ASCII */
    buf[5] = 0x02; /* Vendor specific */
    buf[7] = serial_len;
    memcpy(&buf[8], dev->serial, serial_len);

    return size;
}

/* ===========================================================================
 * Mode Sense Response
 * ===========================================================================
 */

static int scsi_mode_sense_caching(scsi_device_t *dev, uint8_t *buf, int len) {
    int size = 20;

    if (len < size)
        size = len;
    memset(buf, 0, size);

    buf[0] = SCSI_MODE_PAGE_CACHING;
    buf[1] = 18;   /* Page length */
    buf[2] = 0x04; /* Write cache enabled */

    return size;
}

static int scsi_mode_sense_format(scsi_device_t *dev, uint8_t *buf, int len) {
    int size = 24;

    if (len < size)
        size = len;
    memset(buf, 0, size);

    buf[0] = SCSI_MODE_PAGE_FORMAT;
    buf[1] = 22; /* Page length */

    /* Sectors per track */
    buf[10] = 0;
    buf[11] = 63;

    /* Bytes per sector */
    buf[12] = (dev->block_size >> 8) & 0xFF;
    buf[13] = dev->block_size & 0xFF;

    return size;
}

/* ===========================================================================
 * Command Processing
 * ===========================================================================
 */

static void scsi_cmd_test_unit_ready(scsi_device_t *dev, scsi_request_t *req) {
    if (!dev->started) {
        scsi_set_sense(dev, SCSI_SENSE_NOT_READY, 0x04, 0x02); /* Starting */
        req->status = SCSI_STATUS_CHECK_CONDITION;
    } else {
        req->status = SCSI_STATUS_GOOD;
    }
    req->xfer_len = 0;
}

static void scsi_cmd_request_sense(scsi_device_t *dev, scsi_request_t *req) {
    int alloc_len = req->cdb[4];

    req->xfer_len = scsi_build_sense(dev, req->buf, alloc_len);
    req->status = SCSI_STATUS_GOOD;

    scsi_clear_sense(dev);
}

static void scsi_cmd_inquiry(scsi_device_t *dev, scsi_request_t *req) {
    bool evpd = req->cdb[1] & 0x01;
    uint8_t page = req->cdb[2];
    int alloc_len = (req->cdb[3] << 8) | req->cdb[4];

    if ((size_t)alloc_len > req->buf_len)
        alloc_len = req->buf_len;

    if (!evpd) {
        req->xfer_len = scsi_inquiry_standard(dev, req->buf, alloc_len);
    } else {
        switch (page) {
        case SCSI_INQ_EVPD_SUPPORTED_PAGES:
            req->xfer_len =
                scsi_inquiry_supported_pages(dev, req->buf, alloc_len);
            break;
        case SCSI_INQ_EVPD_UNIT_SERIAL:
            req->xfer_len = scsi_inquiry_serial(dev, req->buf, alloc_len);
            break;
        case SCSI_INQ_EVPD_DEVICE_ID:
            req->xfer_len = scsi_inquiry_device_id(dev, req->buf, alloc_len);
            break;
        default:
            scsi_set_sense(dev, SCSI_SENSE_ILLEGAL_REQUEST, 0x24, 0x00);
            req->status = SCSI_STATUS_CHECK_CONDITION;
            return;
        }
    }

    req->status = SCSI_STATUS_GOOD;
}

static void scsi_cmd_mode_sense(scsi_device_t *dev, scsi_request_t *req,
                                bool is_10) {
    uint8_t page = req->cdb[2] & 0x3F;
    int alloc_len;
    int header_len;
    uint8_t *buf = req->buf;
    int offset;

    if (is_10) {
        alloc_len = (req->cdb[7] << 8) | req->cdb[8];
        header_len = 8;
    } else {
        alloc_len = req->cdb[4];
        header_len = 4;
    }

    if ((size_t)alloc_len > req->buf_len)
        alloc_len = req->buf_len;

    memset(buf, 0, alloc_len);
    offset = header_len;

    /* Add block descriptor */
    if (dev->type == SCSI_TYPE_DISK && offset + 8 <= alloc_len) {
        uint64_t blocks = dev->num_blocks;
        uint32_t block_size = dev->block_size;

        if (blocks > 0xFFFFFFFF)
            blocks = 0xFFFFFFFF;

        buf[offset + 0] = (blocks >> 24) & 0xFF;
        buf[offset + 1] = (blocks >> 16) & 0xFF;
        buf[offset + 2] = (blocks >> 8) & 0xFF;
        buf[offset + 3] = blocks & 0xFF;
        buf[offset + 5] = (block_size >> 16) & 0xFF;
        buf[offset + 6] = (block_size >> 8) & 0xFF;
        buf[offset + 7] = block_size & 0xFF;
        offset += 8;
    }

    /* Add mode pages */
    switch (page) {
    case SCSI_MODE_PAGE_CACHING:
        if (offset + 20 <= alloc_len) {
            offset +=
                scsi_mode_sense_caching(dev, buf + offset, alloc_len - offset);
        }
        break;
    case SCSI_MODE_PAGE_FORMAT:
        if (offset + 24 <= alloc_len) {
            offset +=
                scsi_mode_sense_format(dev, buf + offset, alloc_len - offset);
        }
        break;
    case SCSI_MODE_PAGE_ALL:
        if (offset + 20 <= alloc_len) {
            offset +=
                scsi_mode_sense_caching(dev, buf + offset, alloc_len - offset);
        }
        break;
    default:
        /* Return empty for unknown pages */
        break;
    }

    /* Update header */
    if (is_10) {
        buf[0] = ((offset - 2) >> 8) & 0xFF;
        buf[1] = (offset - 2) & 0xFF;
        buf[6] = 0; /* Block descriptor length high */
        buf[7] = 8; /* Block descriptor length low */
    } else {
        buf[0] = offset - 1;
        buf[3] = 8; /* Block descriptor length */
    }

    req->xfer_len = offset;
    req->status = SCSI_STATUS_GOOD;
}

static void scsi_cmd_read_capacity_10(scsi_device_t *dev, scsi_request_t *req) {
    uint8_t *buf = req->buf;
    uint64_t last_block = dev->num_blocks - 1;

    if (last_block > 0xFFFFFFFF) {
        last_block = 0xFFFFFFFF;
    }

    buf[0] = (last_block >> 24) & 0xFF;
    buf[1] = (last_block >> 16) & 0xFF;
    buf[2] = (last_block >> 8) & 0xFF;
    buf[3] = last_block & 0xFF;
    buf[4] = (dev->block_size >> 24) & 0xFF;
    buf[5] = (dev->block_size >> 16) & 0xFF;
    buf[6] = (dev->block_size >> 8) & 0xFF;
    buf[7] = dev->block_size & 0xFF;

    req->xfer_len = 8;
    req->status = SCSI_STATUS_GOOD;
}

static void scsi_cmd_read_capacity_16(scsi_device_t *dev, scsi_request_t *req) {
    uint8_t *buf = req->buf;
    uint64_t last_block = dev->num_blocks - 1;
    int alloc_len = (req->cdb[10] << 24) | (req->cdb[11] << 16) |
                    (req->cdb[12] << 8) | req->cdb[13];

    if ((size_t)alloc_len > req->buf_len)
        alloc_len = req->buf_len;
    if (alloc_len < 32) {
        scsi_set_sense(dev, SCSI_SENSE_ILLEGAL_REQUEST, 0x24, 0x00);
        req->status = SCSI_STATUS_CHECK_CONDITION;
        return;
    }

    memset(buf, 0, 32);

    buf[0] = (last_block >> 56) & 0xFF;
    buf[1] = (last_block >> 48) & 0xFF;
    buf[2] = (last_block >> 40) & 0xFF;
    buf[3] = (last_block >> 32) & 0xFF;
    buf[4] = (last_block >> 24) & 0xFF;
    buf[5] = (last_block >> 16) & 0xFF;
    buf[6] = (last_block >> 8) & 0xFF;
    buf[7] = last_block & 0xFF;
    buf[8] = (dev->block_size >> 24) & 0xFF;
    buf[9] = (dev->block_size >> 16) & 0xFF;
    buf[10] = (dev->block_size >> 8) & 0xFF;
    buf[11] = dev->block_size & 0xFF;

    req->xfer_len = 32;
    req->status = SCSI_STATUS_GOOD;
}

static void scsi_cmd_read(scsi_device_t *dev, scsi_request_t *req,
                          int cdb_size) {
    uint64_t lba;
    uint32_t count;

    switch (cdb_size) {
    case 6:
        lba = ((req->cdb[1] & 0x1F) << 16) | (req->cdb[2] << 8) | req->cdb[3];
        count = req->cdb[4];
        if (count == 0)
            count = 256;
        break;
    case 10:
        lba = (req->cdb[2] << 24) | (req->cdb[3] << 16) | (req->cdb[4] << 8) |
              req->cdb[5];
        count = (req->cdb[7] << 8) | req->cdb[8];
        break;
    case 12:
        lba = (req->cdb[2] << 24) | (req->cdb[3] << 16) | (req->cdb[4] << 8) |
              req->cdb[5];
        count = (req->cdb[6] << 24) | (req->cdb[7] << 16) | (req->cdb[8] << 8) |
                req->cdb[9];
        break;
    case 16:
        lba = ((uint64_t)req->cdb[2] << 56) | ((uint64_t)req->cdb[3] << 48) |
              ((uint64_t)req->cdb[4] << 40) | ((uint64_t)req->cdb[5] << 32) |
              (req->cdb[6] << 24) | (req->cdb[7] << 16) | (req->cdb[8] << 8) |
              req->cdb[9];
        count = (req->cdb[10] << 24) | (req->cdb[11] << 16) |
                (req->cdb[12] << 8) | req->cdb[13];
        break;
    default:
        scsi_set_sense(dev, SCSI_SENSE_ILLEGAL_REQUEST, 0x20, 0x00);
        req->status = SCSI_STATUS_CHECK_CONDITION;
        return;
    }

    /* SECURITY: overflow-safe range check. lba is a full 64-bit value from the
     * 16-byte CDB, so `lba + count` can wrap and bypass a naive comparison. */
    if (lba >= dev->num_blocks || count > dev->num_blocks - lba) {
        scsi_set_sense(dev, SCSI_SENSE_ILLEGAL_REQUEST, 0x21, 0x00);
        req->status = SCSI_STATUS_CHECK_CONDITION;
        return;
    }

    size_t len = count * dev->block_size;
    if (len > req->buf_len)
        len = req->buf_len;

    blk_read(dev->backend, lba * dev->block_size, req->buf, len);
    dev->read_ops++;

    req->xfer_len = len;
    req->direction = SCSI_DIR_READ;
    req->status = SCSI_STATUS_GOOD;
}

static void scsi_cmd_write(scsi_device_t *dev, scsi_request_t *req,
                           int cdb_size) {
    uint64_t lba;
    uint32_t count;

    if (dev->readonly) {
        scsi_set_sense(dev, SCSI_SENSE_DATA_PROTECT, 0x27, 0x00);
        req->status = SCSI_STATUS_CHECK_CONDITION;
        return;
    }

    switch (cdb_size) {
    case 6:
        lba = ((req->cdb[1] & 0x1F) << 16) | (req->cdb[2] << 8) | req->cdb[3];
        count = req->cdb[4];
        if (count == 0)
            count = 256;
        break;
    case 10:
        lba = (req->cdb[2] << 24) | (req->cdb[3] << 16) | (req->cdb[4] << 8) |
              req->cdb[5];
        count = (req->cdb[7] << 8) | req->cdb[8];
        break;
    case 12:
        lba = (req->cdb[2] << 24) | (req->cdb[3] << 16) | (req->cdb[4] << 8) |
              req->cdb[5];
        count = (req->cdb[6] << 24) | (req->cdb[7] << 16) | (req->cdb[8] << 8) |
                req->cdb[9];
        break;
    case 16:
        lba = ((uint64_t)req->cdb[2] << 56) | ((uint64_t)req->cdb[3] << 48) |
              ((uint64_t)req->cdb[4] << 40) | ((uint64_t)req->cdb[5] << 32) |
              (req->cdb[6] << 24) | (req->cdb[7] << 16) | (req->cdb[8] << 8) |
              req->cdb[9];
        count = (req->cdb[10] << 24) | (req->cdb[11] << 16) |
                (req->cdb[12] << 8) | req->cdb[13];
        break;
    default:
        scsi_set_sense(dev, SCSI_SENSE_ILLEGAL_REQUEST, 0x20, 0x00);
        req->status = SCSI_STATUS_CHECK_CONDITION;
        return;
    }

    /* SECURITY: overflow-safe range check. lba is a full 64-bit value from the
     * 16-byte CDB, so `lba + count` can wrap and bypass a naive comparison. */
    if (lba >= dev->num_blocks || count > dev->num_blocks - lba) {
        scsi_set_sense(dev, SCSI_SENSE_ILLEGAL_REQUEST, 0x21, 0x00);
        req->status = SCSI_STATUS_CHECK_CONDITION;
        return;
    }

    size_t len = count * dev->block_size;
    if (len > req->buf_len)
        len = req->buf_len;

    blk_write(dev->backend, lba * dev->block_size, req->buf, len);
    dev->write_ops++;

    req->xfer_len = len;
    req->direction = SCSI_DIR_WRITE;
    req->status = SCSI_STATUS_GOOD;
}

static void scsi_cmd_synchronize_cache(scsi_device_t *dev,
                                       scsi_request_t *req) {
    blk_flush(dev->backend);

    req->xfer_len = 0;
    req->status = SCSI_STATUS_GOOD;
}

static void scsi_cmd_report_luns(scsi_device_t *dev, scsi_request_t *req) {
    int alloc_len = (req->cdb[6] << 24) | (req->cdb[7] << 16) |
                    (req->cdb[8] << 8) | req->cdb[9];
    uint8_t *buf = req->buf;

    if ((size_t)alloc_len > req->buf_len)
        alloc_len = req->buf_len;
    if (alloc_len < 16) {
        scsi_set_sense(dev, SCSI_SENSE_ILLEGAL_REQUEST, 0x24, 0x00);
        req->status = SCSI_STATUS_CHECK_CONDITION;
        return;
    }

    memset(buf, 0, alloc_len);

    /* LUN list length */
    buf[3] = 8; /* One LUN (8 bytes) */

    /* LUN 0 */
    buf[8] = 0; /* Single-level LUN */

    req->xfer_len = 16;
    req->status = SCSI_STATUS_GOOD;
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

scsi_device_t *scsi_device_create(uint8_t type) {
    scsi_device_t *dev;

    dev = kzalloc(sizeof(scsi_device_t), GFP_KERNEL);
    if (!dev)
        return NULL;

    dev->type = type;
    dev->block_size =
        (type == SCSI_TYPE_ROM) ? SCSI_CDROM_BLOCK_SIZE : SCSI_BLOCK_SIZE;
    dev->removable = (type == SCSI_TYPE_ROM);

    snprintf(dev->vendor, sizeof(dev->vendor), "QVIRT   ");
    snprintf(dev->product, sizeof(dev->product), "Virtual Disk    ");
    snprintf(dev->version, sizeof(dev->version), "1.0 ");
    snprintf(dev->serial, sizeof(dev->serial), "QV00000001          ");

    dev->started = true;

    return dev;
}

void scsi_device_destroy(scsi_device_t *dev) {
    if (!dev)
        return;
    kfree(dev);
}

int scsi_device_attach_backend(scsi_device_t *dev, blk_backend_t *backend) {
    if (!dev || !backend)
        return -EINVAL;

    dev->backend = backend;
    dev->num_blocks = blk_get_size(backend) / dev->block_size;
    dev->present = true;
    dev->readonly = blk_is_read_only(backend);

    return 0;
}

int scsi_process_command(scsi_device_t *dev, scsi_request_t *req) {
    if (!dev || !req)
        return -EINVAL;

    uint8_t opcode = req->cdb[0];

    req->status = SCSI_STATUS_GOOD;
    req->xfer_len = 0;
    req->direction = SCSI_DIR_NONE;

    switch (opcode) {
    case SCSI_CMD_TEST_UNIT_READY:
        scsi_cmd_test_unit_ready(dev, req);
        break;

    case SCSI_CMD_REQUEST_SENSE:
        scsi_cmd_request_sense(dev, req);
        req->direction = SCSI_DIR_READ;
        break;

    case SCSI_CMD_INQUIRY:
        scsi_cmd_inquiry(dev, req);
        req->direction = SCSI_DIR_READ;
        break;

    case SCSI_CMD_MODE_SENSE_6:
        scsi_cmd_mode_sense(dev, req, false);
        req->direction = SCSI_DIR_READ;
        break;

    case SCSI_CMD_MODE_SENSE_10:
        scsi_cmd_mode_sense(dev, req, true);
        req->direction = SCSI_DIR_READ;
        break;

    case SCSI_CMD_READ_CAPACITY_10:
        scsi_cmd_read_capacity_10(dev, req);
        req->direction = SCSI_DIR_READ;
        break;

    case SCSI_CMD_SERVICE_ACTION_IN:
        if ((req->cdb[1] & 0x1F) == SCSI_SAI_READ_CAPACITY_16) {
            scsi_cmd_read_capacity_16(dev, req);
            req->direction = SCSI_DIR_READ;
        } else {
            scsi_set_sense(dev, SCSI_SENSE_ILLEGAL_REQUEST, 0x20, 0x00);
            req->status = SCSI_STATUS_CHECK_CONDITION;
        }
        break;

    case SCSI_CMD_READ_6:
        scsi_cmd_read(dev, req, 6);
        break;

    case SCSI_CMD_READ_10:
        scsi_cmd_read(dev, req, 10);
        break;

    case SCSI_CMD_READ_12:
        scsi_cmd_read(dev, req, 12);
        break;

    case SCSI_CMD_READ_16:
        scsi_cmd_read(dev, req, 16);
        break;

    case SCSI_CMD_WRITE_6:
        scsi_cmd_write(dev, req, 6);
        break;

    case SCSI_CMD_WRITE_10:
        scsi_cmd_write(dev, req, 10);
        break;

    case SCSI_CMD_WRITE_12:
        scsi_cmd_write(dev, req, 12);
        break;

    case SCSI_CMD_WRITE_16:
        scsi_cmd_write(dev, req, 16);
        break;

    case SCSI_CMD_SYNCHRONIZE_CACHE_10:
        scsi_cmd_synchronize_cache(dev, req);
        break;

    case SCSI_CMD_REPORT_LUNS:
        scsi_cmd_report_luns(dev, req);
        req->direction = SCSI_DIR_READ;
        break;

    case SCSI_CMD_START_STOP_UNIT:
    case SCSI_CMD_PREVENT_ALLOW_MEDIUM:
    case SCSI_CMD_MODE_SELECT_6:
    case SCSI_CMD_MODE_SELECT_10:
        /* Accept but ignore */
        req->status = SCSI_STATUS_GOOD;
        break;

    default:
        pr_warn("scsi: Unknown command 0x%02x\n", opcode);
        scsi_set_sense(dev, SCSI_SENSE_ILLEGAL_REQUEST, 0x20, 0x00);
        req->status = SCSI_STATUS_CHECK_CONDITION;
        break;
    }

    return 0;
}

scsi_bus_t *scsi_bus_create(void) {
    scsi_bus_t *bus;

    bus = kzalloc(sizeof(scsi_bus_t), GFP_KERNEL);
    if (!bus)
        return NULL;

    pr_info("scsi: Created bus\n");
    return bus;
}

void scsi_bus_destroy(scsi_bus_t *bus) {
    if (!bus)
        return;

    for (int i = 0; i < bus->num_devices; i++) {
        if (bus->devices[i]) {
            scsi_device_destroy(bus->devices[i]);
        }
    }

    pr_info("scsi: Destroyed bus\n");
    kfree(bus);
}

int scsi_bus_attach(scsi_bus_t *bus, scsi_device_t *dev, int lun) {
    if (!bus || !dev || lun < 0 || lun >= 256)
        return -EINVAL;

    if (bus->devices[lun]) {
        return -EEXIST;
    }

    dev->lun = lun;
    bus->devices[lun] = dev;
    bus->num_devices++;

    pr_info("scsi: Attached device at LUN %d\n", lun);
    return 0;
}