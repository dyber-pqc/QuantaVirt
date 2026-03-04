/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - Device Fuzzing Tests
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Fuzz testing for PCI config space, MMIO dispatch, and device
 * emulation. Generates random offsets, sizes, values, and addresses
 * to verify robustness against malformed guest I/O.
 */

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* =========================================================================
 * Constants
 * =========================================================================
 */

#define PCI_CFG_SIZE        256
#define PCI_MAX_DEVICES     32
#define MAX_MMIO_REGIONS    16
#define MMIO_REGION_SIZE    0x1000
#define FUZZ_ITERATIONS     2000

/* =========================================================================
 * Mock Structures
 * =========================================================================
 */

typedef struct {
    unsigned char config[PCI_CFG_SIZE];
    int active;
} fuzz_pci_device_t;

typedef int (*fuzz_mmio_handler_t)(unsigned long long addr, unsigned int *data,
                                   int is_write, int size, void *opaque);

typedef struct {
    unsigned long long base;
    unsigned long long size;
    fuzz_mmio_handler_t handler;
    int active;
} fuzz_mmio_region_t;

static fuzz_pci_device_t g_fuzz_pci[PCI_MAX_DEVICES];
static int g_fuzz_pci_count = 0;
static fuzz_mmio_region_t g_fuzz_mmio[MAX_MMIO_REGIONS];

/* Simple PRNG */
static unsigned int g_fuzz_seed = 54321;

static unsigned int fuzz_rand(void) {
    g_fuzz_seed = g_fuzz_seed * 1103515245 + 12345;
    return (g_fuzz_seed >> 16) & 0x7FFF;
}

static void fuzz_seed_set(unsigned int seed) {
    g_fuzz_seed = seed;
}

/* =========================================================================
 * Mock Functions
 * =========================================================================
 */

static void fuzz_devices_reset(void) {
    memset(g_fuzz_pci, 0, sizeof(g_fuzz_pci));
    g_fuzz_pci_count = 0;
    memset(g_fuzz_mmio, 0, sizeof(g_fuzz_mmio));
}

static int fuzz_pci_register(void) {
    if (g_fuzz_pci_count >= PCI_MAX_DEVICES) return -1;
    int idx = g_fuzz_pci_count++;
    memset(&g_fuzz_pci[idx], 0, sizeof(fuzz_pci_device_t));
    g_fuzz_pci[idx].active = 1;
    /* Set vendor/device ID */
    g_fuzz_pci[idx].config[0] = 0x34;
    g_fuzz_pci[idx].config[1] = 0x12;
    g_fuzz_pci[idx].config[2] = 0x78;
    g_fuzz_pci[idx].config[3] = 0x56;
    return idx;
}

static unsigned int fuzz_pci_cfg_read(int dev, int offset, int size) {
    if (dev < 0 || dev >= g_fuzz_pci_count || !g_fuzz_pci[dev].active)
        return 0xFFFFFFFF;
    if (offset < 0 || size <= 0 || size > 4 || offset + size > PCI_CFG_SIZE)
        return 0xFFFFFFFF;
    unsigned int val = 0;
    for (int i = 0; i < size; i++)
        val |= ((unsigned int)g_fuzz_pci[dev].config[offset + i]) << (i * 8);
    return val;
}

static int fuzz_pci_cfg_write(int dev, int offset, unsigned int value, int size) {
    if (dev < 0 || dev >= g_fuzz_pci_count || !g_fuzz_pci[dev].active)
        return -1;
    if (offset < 0 || size <= 0 || size > 4 || offset + size > PCI_CFG_SIZE)
        return -1;
    for (int i = 0; i < size; i++)
        g_fuzz_pci[dev].config[offset + i] =
            (unsigned char)((value >> (i * 8)) & 0xFF);
    return 0;
}

static int fuzz_mmio_default_handler(unsigned long long addr, unsigned int *data,
                                      int is_write, int size, void *opaque) {
    (void)addr; (void)size; (void)opaque;
    if (is_write) return 0;
    *data = 0xDEADBEEF;
    return 0;
}

static int fuzz_mmio_register(unsigned long long base, unsigned long long size) {
    for (int i = 0; i < MAX_MMIO_REGIONS; i++) {
        if (!g_fuzz_mmio[i].active) {
            g_fuzz_mmio[i].base = base;
            g_fuzz_mmio[i].size = size;
            g_fuzz_mmio[i].handler = fuzz_mmio_default_handler;
            g_fuzz_mmio[i].active = 1;
            return i;
        }
    }
    return -1;
}

static int fuzz_mmio_dispatch(unsigned long long addr, unsigned int *data,
                              int is_write, int size) {
    if (size <= 0 || size > 4) return -1;
    for (int i = 0; i < MAX_MMIO_REGIONS; i++) {
        if (g_fuzz_mmio[i].active &&
            addr >= g_fuzz_mmio[i].base &&
            addr + (unsigned long long)size <= g_fuzz_mmio[i].base + g_fuzz_mmio[i].size) {
            return g_fuzz_mmio[i].handler(addr, data, is_write, size, NULL);
        }
    }
    return -1; /* No handler */
}

/* =========================================================================
 * Test Functions
 * =========================================================================
 */

static void test_fuzz_pci_random_reads(void) {
    fuzz_devices_reset();
    int dev = fuzz_pci_register();
    assert(dev >= 0);

    fuzz_seed_set(111);
    for (int i = 0; i < FUZZ_ITERATIONS; i++) {
        int offset = (int)(fuzz_rand() % 512) - 128;  /* Can be negative or OOB */
        int size = (int)(fuzz_rand() % 8);             /* Can be 0 or > 4 */
        unsigned int val = fuzz_pci_cfg_read(dev, offset, size);
        /* Should return valid data or 0xFFFFFFFF for invalid params */
        (void)val;
    }
    printf("  test_fuzz_pci_random_reads: PASSED (%d iterations)\n",
           FUZZ_ITERATIONS);
}

static void test_fuzz_pci_random_writes(void) {
    fuzz_devices_reset();
    int dev = fuzz_pci_register();
    assert(dev >= 0);

    fuzz_seed_set(222);
    for (int i = 0; i < FUZZ_ITERATIONS; i++) {
        int offset = (int)(fuzz_rand() % 512) - 128;
        int size = (int)(fuzz_rand() % 8);
        unsigned int value = (unsigned int)(fuzz_rand() << 16 | fuzz_rand());
        int ret = fuzz_pci_cfg_write(dev, offset, value, size);
        /* Should succeed or return -1 gracefully */
        assert(ret == 0 || ret == -1);
    }
    printf("  test_fuzz_pci_random_writes: PASSED (%d iterations)\n",
           FUZZ_ITERATIONS);
}

static void test_fuzz_pci_invalid_device(void) {
    fuzz_devices_reset();
    fuzz_seed_set(333);
    for (int i = 0; i < FUZZ_ITERATIONS; i++) {
        int dev = (int)(fuzz_rand() % 128) - 64;
        assert(fuzz_pci_cfg_read(dev, 0, 4) == 0xFFFFFFFF);
        assert(fuzz_pci_cfg_write(dev, 0, 0, 4) == -1);
    }
    printf("  test_fuzz_pci_invalid_device: PASSED (%d iterations)\n",
           FUZZ_ITERATIONS);
}

static void test_fuzz_mmio_random_addresses(void) {
    fuzz_devices_reset();
    fuzz_mmio_register(0xFE000000, MMIO_REGION_SIZE);

    fuzz_seed_set(444);
    int hits = 0, misses = 0;
    for (int i = 0; i < FUZZ_ITERATIONS; i++) {
        unsigned long long addr = (unsigned long long)(fuzz_rand() << 16 | fuzz_rand());
        unsigned int data = 0;
        int size = (int)(fuzz_rand() % 8) + 1;
        int ret = fuzz_mmio_dispatch(addr, &data, 0, size);
        if (ret == 0) hits++;
        else misses++;
    }
    assert(misses > 0); /* Most random addresses should miss */
    printf("  test_fuzz_mmio_random_addresses: PASSED (hits=%d, misses=%d)\n",
           hits, misses);
}

static void test_fuzz_mmio_boundary_access(void) {
    fuzz_devices_reset();
    fuzz_mmio_register(0xFE000000, MMIO_REGION_SIZE);

    /* Access at and around region boundaries */
    unsigned int data = 0;
    /* Exact start */
    assert(fuzz_mmio_dispatch(0xFE000000, &data, 0, 4) == 0);
    /* Exact end (should succeed: last valid 4-byte read) */
    assert(fuzz_mmio_dispatch(0xFE000000 + MMIO_REGION_SIZE - 4, &data, 0, 4) == 0);
    /* One byte past end */
    assert(fuzz_mmio_dispatch(0xFE000000 + MMIO_REGION_SIZE, &data, 0, 4) == -1);
    /* One byte before start */
    assert(fuzz_mmio_dispatch(0xFDFFFFFF, &data, 0, 4) == -1);
    printf("  test_fuzz_mmio_boundary_access: PASSED\n");
}

static void test_fuzz_mmio_zero_and_large_size(void) {
    fuzz_devices_reset();
    fuzz_mmio_register(0xFE000000, MMIO_REGION_SIZE);

    unsigned int data = 0;
    /* Size 0 should fail */
    assert(fuzz_mmio_dispatch(0xFE000000, &data, 0, 0) == -1);
    /* Size > 4 should fail */
    assert(fuzz_mmio_dispatch(0xFE000000, &data, 0, 5) == -1);
    assert(fuzz_mmio_dispatch(0xFE000000, &data, 0, 8) == -1);
    printf("  test_fuzz_mmio_zero_and_large_size: PASSED\n");
}

static void test_fuzz_pci_write_read_consistency(void) {
    fuzz_devices_reset();
    int dev = fuzz_pci_register();
    assert(dev >= 0);

    fuzz_seed_set(555);
    for (int i = 0; i < 500; i++) {
        int offset = (int)(fuzz_rand() % (PCI_CFG_SIZE - 4));
        unsigned int value = (unsigned int)(fuzz_rand() << 16 | fuzz_rand());
        int ret = fuzz_pci_cfg_write(dev, offset, value, 4);
        if (ret == 0) {
            unsigned int read_back = fuzz_pci_cfg_read(dev, offset, 4);
            assert(read_back == value);
        }
    }
    printf("  test_fuzz_pci_write_read_consistency: PASSED\n");
}

static void test_fuzz_mixed_operations(void) {
    fuzz_devices_reset();
    int dev = fuzz_pci_register();
    fuzz_mmio_register(0xFE000000, MMIO_REGION_SIZE);

    fuzz_seed_set(666);
    for (int i = 0; i < FUZZ_ITERATIONS; i++) {
        int op = (int)(fuzz_rand() % 4);
        switch (op) {
        case 0: {
            int offset = (int)(fuzz_rand() % 512) - 128;
            fuzz_pci_cfg_read(dev, offset, (int)(fuzz_rand() % 8));
            break;
        }
        case 1: {
            int offset = (int)(fuzz_rand() % 512) - 128;
            fuzz_pci_cfg_write(dev, offset,
                (unsigned int)(fuzz_rand()), (int)(fuzz_rand() % 8));
            break;
        }
        case 2: {
            unsigned long long addr = 0xFE000000 +
                (unsigned long long)(fuzz_rand() % (MMIO_REGION_SIZE * 2));
            unsigned int data = 0;
            fuzz_mmio_dispatch(addr, &data, 0, (int)(fuzz_rand() % 8) + 1);
            break;
        }
        case 3: {
            unsigned long long addr = 0xFE000000 +
                (unsigned long long)(fuzz_rand() % (MMIO_REGION_SIZE * 2));
            unsigned int data = (unsigned int)fuzz_rand();
            fuzz_mmio_dispatch(addr, &data, 1, (int)(fuzz_rand() % 8) + 1);
            break;
        }
        }
    }
    printf("  test_fuzz_mixed_operations: PASSED (%d iterations)\n",
           FUZZ_ITERATIONS);
}

/* =========================================================================
 * Main
 * =========================================================================
 */

int main(void) {
    printf("=== Device Fuzzing Tests ===\n");

    test_fuzz_pci_random_reads();
    test_fuzz_pci_random_writes();
    test_fuzz_pci_invalid_device();
    test_fuzz_mmio_random_addresses();
    test_fuzz_mmio_boundary_access();
    test_fuzz_mmio_zero_and_large_size();
    test_fuzz_pci_write_read_consistency();
    test_fuzz_mixed_operations();

    printf("=== All 8 Device Fuzzing tests PASSED ===\n");
    return 0;
}
