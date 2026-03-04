/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - QUAC100 Firmware Loading and Version Management
 *
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Firmware loading, validation, versioning, and update support for the
 * QUAC100 PQC accelerator. The firmware image contains the microcode
 * for PQC algorithm acceleration and QRNG management.
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/log.h>
#include "quac100_core.h"

#include <stdio.h>

/* Firmware image constants */
#define QUAC100_FW_MAGIC            0x51414331  /* "QAC1" */
#define QUAC100_FW_HEADER_SIZE      64
#define QUAC100_FW_MAX_SIZE         (192 * 1024)    /* 192KB max firmware */
#define QUAC100_FW_MIN_SIZE         1024            /* Minimum valid size */
#define QUAC100_FW_ALIGNMENT        4               /* 4-byte alignment */

/* Firmware load timeout */
#define QUAC100_FW_LOAD_TIMEOUT_US  5000000 /* 5 seconds */
#define QUAC100_FW_POLL_INTERVAL_US 1000    /* 1ms poll interval */

/* Firmware version encoding: major.minor.patch */
#define QUAC100_FW_VER_MAJOR(v)     (((v) >> 24) & 0xFF)
#define QUAC100_FW_VER_MINOR(v)     (((v) >> 16) & 0xFF)
#define QUAC100_FW_VER_PATCH(v)     ((v) & 0xFFFF)
#define QUAC100_FW_VER_MAKE(ma, mi, pa) \
    (((uint32_t)(ma) << 24) | ((uint32_t)(mi) << 16) | (uint32_t)(pa))

/* Minimum required firmware version */
#define QUAC100_FW_MIN_VERSION      QUAC100_FW_VER_MAKE(1, 0, 0)

/* Firmware image header (at start of firmware binary) */
typedef struct __attribute__((packed)) {
    uint32_t magic;             /* Must be QUAC100_FW_MAGIC */
    uint32_t version;           /* Firmware version */
    uint32_t size;              /* Total image size (including header) */
    uint32_t checksum;          /* CRC32 of data after header */
    uint32_t entry_point;       /* Microcode entry offset */
    uint32_t data_offset;       /* Offset to firmware data */
    uint32_t data_size;         /* Size of firmware data */
    uint32_t flags;             /* Firmware flags */
    uint8_t  build_date[16];    /* Build date string */
    uint8_t  reserved[16];      /* Reserved for future use */
} quac100_fw_header_t;

/* Firmware flags */
#define QUAC100_FW_FLAG_DEBUG       (1 << 0)    /* Debug build */
#define QUAC100_FW_FLAG_SIGNED      (1 << 1)    /* Cryptographically signed */
#define QUAC100_FW_FLAG_COMPRESSED  (1 << 2)    /* Compressed payload */

/*
 * Compute CRC32 checksum for firmware verification
 */
static uint32_t quac100_fw_crc32(const uint8_t *data, size_t len)
{
    uint32_t crc = 0xFFFFFFFF;
    size_t i;
    int j;

    for (i = 0; i < len; i++) {
        crc ^= data[i];
        for (j = 0; j < 8; j++) {
            if (crc & 1)
                crc = (crc >> 1) ^ 0xEDB88320;
            else
                crc >>= 1;
        }
    }

    return ~crc;
}

/*
 * Validate firmware image header and integrity
 */
static int quac100_fw_validate(const void *fw_data, size_t fw_len)
{
    const quac100_fw_header_t *header;
    uint32_t computed_crc;

    if (!fw_data || fw_len < QUAC100_FW_HEADER_SIZE) {
        printf("QUAC100: Firmware image too small (%zu bytes)\n", fw_len);
        return -EINVAL;
    }

    header = (const quac100_fw_header_t *)fw_data;

    /* Check magic number */
    if (header->magic != QUAC100_FW_MAGIC) {
        printf("QUAC100: Invalid firmware magic (got 0x%08x, expected 0x%08x)\n",
               header->magic, QUAC100_FW_MAGIC);
        return -EINVAL;
    }

    /* Check size consistency */
    if (header->size != fw_len) {
        printf("QUAC100: Firmware size mismatch (header=%u, actual=%zu)\n",
               header->size, fw_len);
        return -EINVAL;
    }

    if (fw_len > QUAC100_FW_MAX_SIZE) {
        printf("QUAC100: Firmware too large (%zu > %u)\n",
               fw_len, QUAC100_FW_MAX_SIZE);
        return -ENOSPC;
    }

    if (fw_len < QUAC100_FW_MIN_SIZE) {
        printf("QUAC100: Firmware too small (%zu < %u)\n",
               fw_len, QUAC100_FW_MIN_SIZE);
        return -EINVAL;
    }

    /* Verify data offset and size */
    if (header->data_offset < QUAC100_FW_HEADER_SIZE ||
        header->data_offset + header->data_size > fw_len) {
        printf("QUAC100: Invalid firmware data bounds (offset=%u size=%u total=%zu)\n",
               header->data_offset, header->data_size, fw_len);
        return -EINVAL;
    }

    /* Verify checksum */
    computed_crc = quac100_fw_crc32(
        (const uint8_t *)fw_data + header->data_offset,
        header->data_size);

    if (computed_crc != header->checksum) {
        printf("QUAC100: Firmware checksum mismatch (computed=0x%08x expected=0x%08x)\n",
               computed_crc, header->checksum);
        return -EIO;
    }

    /* Check minimum version */
    if (header->version < QUAC100_FW_MIN_VERSION) {
        printf("QUAC100: Firmware version %u.%u.%u too old (minimum %u.%u.%u)\n",
               QUAC100_FW_VER_MAJOR(header->version),
               QUAC100_FW_VER_MINOR(header->version),
               QUAC100_FW_VER_PATCH(header->version),
               QUAC100_FW_VER_MAJOR(QUAC100_FW_MIN_VERSION),
               QUAC100_FW_VER_MINOR(QUAC100_FW_MIN_VERSION),
               QUAC100_FW_VER_PATCH(QUAC100_FW_MIN_VERSION));
        return -EINVAL;
    }

    printf("QUAC100: Firmware validated: v%u.%u.%u (size=%u, crc=0x%08x)\n",
            QUAC100_FW_VER_MAJOR(header->version),
            QUAC100_FW_VER_MINOR(header->version),
            QUAC100_FW_VER_PATCH(header->version),
            header->size, header->checksum);

    return 0;
}

/*
 * Write firmware data to device MMIO firmware region
 */
static int quac100_fw_write_to_device(struct quac100_device *dev,
                                       const void *fw_data, size_t fw_len)
{
    const quac100_fw_header_t *header;
    const uint8_t *payload;
    size_t payload_size;
    size_t offset;
    size_t chunk_size;

    header = (const quac100_fw_header_t *)fw_data;
    payload = (const uint8_t *)fw_data + header->data_offset;
    payload_size = header->data_size;

    printf("QUAC100: Writing %zu bytes of firmware to device\n", payload_size);

    /* Write firmware in 4-byte aligned chunks */
    for (offset = 0; offset < payload_size; offset += chunk_size) {
        chunk_size = payload_size - offset;
        if (chunk_size > 256)
            chunk_size = 256;

        /* Write chunk to firmware region */
        memcpy((uint8_t *)dev->mmio + QUAC100_FW_OFFSET + offset,
               payload + offset, chunk_size);

        /* Periodic flush (compiler barrier) */
        if ((offset % 4096) == 0)
            __asm__ volatile("" ::: "memory");
    }

    /* Final write barrier */
    __asm__ volatile("" ::: "memory");

    return 0;
}

/*
 * Wait for firmware load to complete
 */
static int quac100_fw_wait_load(struct quac100_device *dev)
{
    uint32_t status;
    uint32_t elapsed = 0;

    while (elapsed < QUAC100_FW_LOAD_TIMEOUT_US) {
        status = quac100_read32(dev, QUAC100_REG_STATUS);

        if (status & QUAC100_STATUS_FW_OK) {
            printf("QUAC100: Firmware loaded successfully\n");
            return 0;
        }

        if (status & QUAC100_STATUS_ERROR) {
            printf("QUAC100: Firmware load error (status=0x%08x)\n", status);
            return -EIO;
        }

        for (volatile int _d = 0; _d < QUAC100_FW_POLL_INTERVAL_US * 10; _d++) {}
        elapsed += QUAC100_FW_POLL_INTERVAL_US;
    }

    printf("QUAC100: Firmware load timeout after %u us\n", elapsed);
    return -ETIMEDOUT;
}

/*
 * Load firmware into the QUAC100 device
 *
 * Validates the firmware image, writes it to the device MMIO region,
 * triggers the firmware load sequence, and waits for completion.
 *
 * @param dev       Device context
 * @param fw_data   Firmware image data
 * @param fw_len    Firmware image size in bytes
 * @return          0 on success, negative errno on failure
 */
int quac100_load_firmware(struct quac100_device *dev,
                           const void *fw_data, size_t fw_len)
{
    const quac100_fw_header_t *header;
    int ret;

    if (!dev || !dev->mmio || !fw_data)
        return -EINVAL;

    printf("QUAC100: Loading firmware (%zu bytes)\n", fw_len);

    /* Validate firmware image */
    ret = quac100_fw_validate(fw_data, fw_len);
    if (ret)
        return ret;

    header = (const quac100_fw_header_t *)fw_data;

    /* Ensure device is in reset state before loading */
    quac100_write32(dev, QUAC100_REG_CONTROL, QUAC100_CTRL_RESET);
    for (volatile int _d = 0; _d < 10000; _d++) {}

    /* Write firmware data to device */
    ret = quac100_fw_write_to_device(dev, fw_data, fw_len);
    if (ret)
        return ret;

    /* Trigger firmware load */
    quac100_write32(dev, QUAC100_REG_CONTROL, QUAC100_CTRL_FW_LOAD);

    /* Wait for firmware to initialize */
    ret = quac100_fw_wait_load(dev);
    if (ret)
        return ret;

    /* Update device state */
    dev->fw_loaded = true;
    dev->version = header->version;

    /* Read capabilities after firmware is loaded */
    dev->capabilities = quac100_read32(dev, QUAC100_REG_CAPS);

    printf("QUAC100: Firmware v%u.%u.%u loaded, capabilities=0x%08x\n",
            QUAC100_FW_VER_MAJOR(header->version),
            QUAC100_FW_VER_MINOR(header->version),
            QUAC100_FW_VER_PATCH(header->version),
            dev->capabilities);

    return 0;
}

/*
 * Check if firmware is loaded and functional
 *
 * @param dev   Device context
 * @return      0 if firmware is loaded and ready, negative errno otherwise
 */
int quac100_check_firmware(struct quac100_device *dev)
{
    uint32_t status;
    uint32_t version;

    if (!dev || !dev->mmio)
        return -EINVAL;

    status = quac100_read32(dev, QUAC100_REG_STATUS);

    if (!(status & QUAC100_STATUS_FW_OK)) {
        printf("QUAC100: Firmware not loaded (status=0x%08x)\n", status);
        return -ENOENT;
    }

    if (status & QUAC100_STATUS_ERROR) {
        printf("QUAC100: Device in error state (status=0x%08x)\n", status);
        return -EIO;
    }

    version = quac100_read32(dev, QUAC100_REG_VERSION);

    printf("QUAC100: Firmware check OK (version=0x%08x status=0x%08x)\n",
            version, status);

    return 0;
}

/*
 * Get firmware version information
 *
 * @param dev       Device context
 * @param major     Output: major version
 * @param minor     Output: minor version
 * @param patch     Output: patch version
 * @return          0 on success
 */
int quac100_fw_get_version(struct quac100_device *dev,
                            uint8_t *major, uint8_t *minor, uint16_t *patch)
{
    uint32_t version;

    if (!dev || !dev->mmio)
        return -EINVAL;

    if (!dev->fw_loaded) {
        printf("QUAC100: Cannot get version - firmware not loaded\n");
        return -ENOENT;
    }

    version = dev->version;

    if (major)
        *major = QUAC100_FW_VER_MAJOR(version);
    if (minor)
        *minor = QUAC100_FW_VER_MINOR(version);
    if (patch)
        *patch = QUAC100_FW_VER_PATCH(version);

    return 0;
}

/*
 * Compare firmware versions
 *
 * @return  negative if a < b, 0 if equal, positive if a > b
 */
static int quac100_fw_version_compare(uint32_t a, uint32_t b)
{
    if (QUAC100_FW_VER_MAJOR(a) != QUAC100_FW_VER_MAJOR(b))
        return (int)QUAC100_FW_VER_MAJOR(a) - (int)QUAC100_FW_VER_MAJOR(b);

    if (QUAC100_FW_VER_MINOR(a) != QUAC100_FW_VER_MINOR(b))
        return (int)QUAC100_FW_VER_MINOR(a) - (int)QUAC100_FW_VER_MINOR(b);

    return (int)QUAC100_FW_VER_PATCH(a) - (int)QUAC100_FW_VER_PATCH(b);
}

/*
 * Check if a firmware update is needed
 *
 * Compares the provided firmware image version against the currently
 * loaded firmware. Returns 1 if an update is available, 0 if current
 * firmware is up to date.
 *
 * @param dev       Device context
 * @param fw_data   New firmware image data
 * @param fw_len    New firmware image size
 * @return          1 if update needed, 0 if up to date, negative on error
 */
int quac100_fw_check_update(struct quac100_device *dev,
                              const void *fw_data, size_t fw_len)
{
    const quac100_fw_header_t *header;
    int ret;

    if (!dev || !fw_data)
        return -EINVAL;

    /* Validate new firmware */
    ret = quac100_fw_validate(fw_data, fw_len);
    if (ret)
        return ret;

    header = (const quac100_fw_header_t *)fw_data;

    if (!dev->fw_loaded) {
        printf("QUAC100: No firmware loaded, update required\n");
        return 1;
    }

    /* Compare versions */
    ret = quac100_fw_version_compare(header->version, dev->version);
    if (ret > 0) {
        printf("QUAC100: Firmware update available: v%u.%u.%u -> v%u.%u.%u\n",
                QUAC100_FW_VER_MAJOR(dev->version),
                QUAC100_FW_VER_MINOR(dev->version),
                QUAC100_FW_VER_PATCH(dev->version),
                QUAC100_FW_VER_MAJOR(header->version),
                QUAC100_FW_VER_MINOR(header->version),
                QUAC100_FW_VER_PATCH(header->version));
        return 1;
    }

    printf("QUAC100: Firmware is up to date (v%u.%u.%u)\n",
            QUAC100_FW_VER_MAJOR(dev->version),
            QUAC100_FW_VER_MINOR(dev->version),
            QUAC100_FW_VER_PATCH(dev->version));

    return 0;
}

/*
 * Print firmware information to log
 */
void quac100_fw_dump_info(struct quac100_device *dev)
{
    uint32_t version, status, caps;

    if (!dev || !dev->mmio) {
        printf("QUAC100: Cannot dump firmware info - device not available\n");
        return;
    }

    version = quac100_read32(dev, QUAC100_REG_VERSION);
    status = quac100_read32(dev, QUAC100_REG_STATUS);
    caps = quac100_read32(dev, QUAC100_REG_CAPS);

    printf("QUAC100: === Firmware Info ===\n");
    printf("  Version    : %u.%u.%u (0x%08x)\n",
            QUAC100_FW_VER_MAJOR(version),
            QUAC100_FW_VER_MINOR(version),
            QUAC100_FW_VER_PATCH(version), version);
    printf("  Status     : 0x%08x%s%s%s%s\n", status,
            (status & QUAC100_STATUS_READY) ? " READY" : "",
            (status & QUAC100_STATUS_FW_OK) ? " FW_OK" : "",
            (status & QUAC100_STATUS_ERROR) ? " ERROR" : "",
            (status & QUAC100_STATUS_BUSY) ? " BUSY" : "");
    printf("  Caps       : 0x%08x\n", caps);
    printf("  ML-KEM     : 512=%s 768=%s 1024=%s\n",
            (caps & QUAC100_CAP_MLKEM512) ? "yes" : "no",
            (caps & QUAC100_CAP_MLKEM768) ? "yes" : "no",
            (caps & QUAC100_CAP_MLKEM1024) ? "yes" : "no");
    printf("  ML-DSA     : 44=%s 65=%s 87=%s\n",
            (caps & QUAC100_CAP_MLDSA44) ? "yes" : "no",
            (caps & QUAC100_CAP_MLDSA65) ? "yes" : "no",
            (caps & QUAC100_CAP_MLDSA87) ? "yes" : "no");
    printf("  SLH-DSA    : %s\n",
            (caps & QUAC100_CAP_SLHDSA) ? "yes" : "no");
    printf("  QRNG       : %s\n",
            (caps & QUAC100_CAP_QRNG) ? "yes" : "no");
    printf("  Keystore   : %s\n",
            (caps & QUAC100_CAP_KEYSTORE) ? "yes" : "no");
    printf("  FW loaded  : %s\n", dev->fw_loaded ? "yes" : "no");
    printf("QUAC100: === End Firmware Info ===\n");
}
