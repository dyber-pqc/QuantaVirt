/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - CRC32 Computation
 *
 * Table-driven CRC32 (IEEE 802.3 polynomial) for data integrity
 * verification of VM snapshots, migration data, and config checksums.
 */

#include <quantavirt/types.h>

/* ===========================================================================
 * CRC32 Lookup Table (IEEE 802.3)
 * =========================================================================== */

#define CRC32_POLYNOMIAL  0xEDB88320UL

static uint32_t crc32_table[256];
static bool crc32_table_initialized = false;

static void crc32_init_table(void)
{
    uint32_t i, j, crc;

    for (i = 0; i < 256; i++) {
        crc = i;
        for (j = 0; j < 8; j++) {
            if (crc & 1)
                crc = (crc >> 1) ^ CRC32_POLYNOMIAL;
            else
                crc >>= 1;
        }
        crc32_table[i] = crc;
    }

    crc32_table_initialized = true;
}

/* ===========================================================================
 * CRC32 Computation
 * =========================================================================== */

uint32_t crc32_update(uint32_t crc, const void *data, size_t len)
{
    const unsigned char *p = (const unsigned char *)data;

    if (!crc32_table_initialized)
        crc32_init_table();

    crc = ~crc;

    while (len >= 8) {
        crc = crc32_table[(crc ^ p[0]) & 0xFF] ^ (crc >> 8);
        crc = crc32_table[(crc ^ p[1]) & 0xFF] ^ (crc >> 8);
        crc = crc32_table[(crc ^ p[2]) & 0xFF] ^ (crc >> 8);
        crc = crc32_table[(crc ^ p[3]) & 0xFF] ^ (crc >> 8);
        crc = crc32_table[(crc ^ p[4]) & 0xFF] ^ (crc >> 8);
        crc = crc32_table[(crc ^ p[5]) & 0xFF] ^ (crc >> 8);
        crc = crc32_table[(crc ^ p[6]) & 0xFF] ^ (crc >> 8);
        crc = crc32_table[(crc ^ p[7]) & 0xFF] ^ (crc >> 8);
        p += 8;
        len -= 8;
    }

    while (len > 0) {
        crc = crc32_table[(crc ^ *p) & 0xFF] ^ (crc >> 8);
        p++;
        len--;
    }

    return ~crc;
}

uint32_t crc32_compute(const void *data, size_t len)
{
    return crc32_update(0, data, len);
}

bool crc32_verify(const void *data, size_t len, uint32_t expected)
{
    return crc32_compute(data, len) == expected;
}

/* ===========================================================================
 * CRC32C (Castagnoli)
 * =========================================================================== */

#define CRC32C_POLYNOMIAL 0x82F63B78UL

static uint32_t crc32c_table[256];
static bool crc32c_table_initialized = false;

static void crc32c_init_table(void)
{
    uint32_t i, j, crc;

    for (i = 0; i < 256; i++) {
        crc = i;
        for (j = 0; j < 8; j++) {
            if (crc & 1)
                crc = (crc >> 1) ^ CRC32C_POLYNOMIAL;
            else
                crc >>= 1;
        }
        crc32c_table[i] = crc;
    }

    crc32c_table_initialized = true;
}

uint32_t crc32c_update(uint32_t crc, const void *data, size_t len)
{
    const unsigned char *p = (const unsigned char *)data;

    if (!crc32c_table_initialized)
        crc32c_init_table();

    crc = ~crc;

    while (len >= 4) {
        crc = crc32c_table[(crc ^ p[0]) & 0xFF] ^ (crc >> 8);
        crc = crc32c_table[(crc ^ p[1]) & 0xFF] ^ (crc >> 8);
        crc = crc32c_table[(crc ^ p[2]) & 0xFF] ^ (crc >> 8);
        crc = crc32c_table[(crc ^ p[3]) & 0xFF] ^ (crc >> 8);
        p += 4;
        len -= 4;
    }

    while (len > 0) {
        crc = crc32c_table[(crc ^ *p) & 0xFF] ^ (crc >> 8);
        p++;
        len--;
    }

    return ~crc;
}

uint32_t crc32c_compute(const void *data, size_t len)
{
    return crc32c_update(0, data, len);
}

/* ===========================================================================
 * Self-Test
 * =========================================================================== */

int crc32_self_test(void)
{
    static const char test_data[] = "123456789";
    uint32_t crc;

    crc = crc32_compute(test_data, 9);
    if (crc != 0xCBF43926)
        return -1;

    /* Test incremental computation */
    crc = crc32_update(0, test_data, 5);
    crc = crc32_update(crc, test_data + 5, 4);
    if (crc != 0xCBF43926)
        return -1;

    /* Test empty buffer */
    crc = crc32_compute("", 0);
    if (crc != 0x00000000)
        return -1;

    return 0;
}
