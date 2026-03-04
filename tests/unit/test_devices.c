/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - Device Emulation Unit Tests
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Tests for PCI config space read/write, BAR allocation, device
 * registration, MMIO dispatch, and interrupt routing.
 */

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* =========================================================================
 * Constants
 * =========================================================================
 */

#define PCI_CFG_SPACE_SIZE      256
#define PCI_VENDOR_ID           0x00
#define PCI_DEVICE_ID           0x02
#define PCI_COMMAND             0x04
#define PCI_STATUS              0x06
#define PCI_CLASS_REVISION      0x08
#define PCI_BAR0                0x10
#define PCI_BAR1                0x14
#define PCI_BAR2                0x18
#define PCI_BAR3                0x1C
#define PCI_BAR4                0x20
#define PCI_BAR5                0x24
#define PCI_INTERRUPT_LINE      0x3C
#define PCI_INTERRUPT_PIN       0x3D

#define PCI_MAX_DEVICES         32
#define PCI_MAX_BARS            6
#define MAX_MMIO_REGIONS        16
#define MAX_IRQ_ROUTES          24

/* =========================================================================
 * Mock Structures
 * =========================================================================
 */

typedef struct {
    unsigned char config[PCI_CFG_SPACE_SIZE];
    int registered;
    char name[32];
    unsigned long long bar_addrs[PCI_MAX_BARS];
    unsigned int bar_sizes[PCI_MAX_BARS];
    int bar_count;
} mock_pci_device_t;

typedef int (*mmio_handler_fn)(unsigned long long addr, unsigned int *data,
                               int is_write, int size, void *opaque);

typedef struct {
    unsigned long long base;
    unsigned long long size;
    mmio_handler_fn handler;
    void *opaque;
    int active;
} mock_mmio_region_t;

typedef struct {
    int device_index;
    int pin;       /* INTA=1, INTB=2, etc. */
    int gsi;       /* Global System Interrupt */
    int active;
} mock_irq_route_t;

static mock_pci_device_t g_pci_devices[PCI_MAX_DEVICES];
static int g_pci_device_count = 0;
static mock_mmio_region_t g_mmio_regions[MAX_MMIO_REGIONS];
static mock_irq_route_t g_irq_routes[MAX_IRQ_ROUTES];

/* =========================================================================
 * Mock Functions
 * =========================================================================
 */

static int pci_register_device(const char *name, unsigned short vendor_id,
                               unsigned short device_id, unsigned char int_pin) {
    if (g_pci_device_count >= PCI_MAX_DEVICES) return -1;
    int idx = g_pci_device_count++;
    mock_pci_device_t *dev = &g_pci_devices[idx];
    memset(dev, 0, sizeof(mock_pci_device_t));
    dev->registered = 1;
    strncpy(dev->name, name, 31);
    /* Write vendor/device IDs */
    dev->config[PCI_VENDOR_ID] = vendor_id & 0xFF;
    dev->config[PCI_VENDOR_ID + 1] = (vendor_id >> 8) & 0xFF;
    dev->config[PCI_DEVICE_ID] = device_id & 0xFF;
    dev->config[PCI_DEVICE_ID + 1] = (device_id >> 8) & 0xFF;
    dev->config[PCI_INTERRUPT_PIN] = int_pin;
    return idx;
}

static unsigned int pci_cfg_read(int dev_idx, int offset, int size) {
    if (dev_idx < 0 || dev_idx >= g_pci_device_count) return 0xFFFFFFFF;
    if (offset < 0 || offset + size > PCI_CFG_SPACE_SIZE) return 0xFFFFFFFF;
    mock_pci_device_t *dev = &g_pci_devices[dev_idx];
    unsigned int val = 0;
    for (int i = 0; i < size; i++)
        val |= ((unsigned int)dev->config[offset + i]) << (i * 8);
    return val;
}

static void pci_cfg_write(int dev_idx, int offset, unsigned int value, int size) {
    if (dev_idx < 0 || dev_idx >= g_pci_device_count) return;
    if (offset < 0 || offset + size > PCI_CFG_SPACE_SIZE) return;
    mock_pci_device_t *dev = &g_pci_devices[dev_idx];
    for (int i = 0; i < size; i++)
        dev->config[offset + i] = (unsigned char)((value >> (i * 8)) & 0xFF);
}

static int pci_alloc_bar(int dev_idx, int bar_num, unsigned int size,
                         unsigned long long addr) {
    if (dev_idx < 0 || dev_idx >= g_pci_device_count) return -1;
    if (bar_num < 0 || bar_num >= PCI_MAX_BARS) return -1;
    mock_pci_device_t *dev = &g_pci_devices[dev_idx];
    dev->bar_addrs[bar_num] = addr;
    dev->bar_sizes[bar_num] = size;
    /* Write BAR to config space */
    int offset = PCI_BAR0 + bar_num * 4;
    pci_cfg_write(dev_idx, offset, (unsigned int)(addr & 0xFFFFFFFF), 4);
    dev->bar_count++;
    return 0;
}

static int test_mmio_handler(unsigned long long addr, unsigned int *data,
                             int is_write, int size, void *opaque) {
    (void)addr; (void)size; (void)opaque;
    if (is_write) {
        /* Just accept the write */
        return 0;
    } else {
        *data = 0xDEADBEEF;
        return 0;
    }
}

static int mmio_register(unsigned long long base, unsigned long long size,
                         mmio_handler_fn handler, void *opaque) {
    for (int i = 0; i < MAX_MMIO_REGIONS; i++) {
        if (!g_mmio_regions[i].active) {
            g_mmio_regions[i].base = base;
            g_mmio_regions[i].size = size;
            g_mmio_regions[i].handler = handler;
            g_mmio_regions[i].opaque = opaque;
            g_mmio_regions[i].active = 1;
            return i;
        }
    }
    return -1;
}

static int mmio_dispatch(unsigned long long addr, unsigned int *data,
                         int is_write, int size) {
    for (int i = 0; i < MAX_MMIO_REGIONS; i++) {
        if (g_mmio_regions[i].active &&
            addr >= g_mmio_regions[i].base &&
            addr < g_mmio_regions[i].base + g_mmio_regions[i].size) {
            return g_mmio_regions[i].handler(addr, data, is_write, size,
                                             g_mmio_regions[i].opaque);
        }
    }
    return -1;  /* No handler found */
}

static int irq_add_route(int dev_idx, int pin, int gsi) {
    for (int i = 0; i < MAX_IRQ_ROUTES; i++) {
        if (!g_irq_routes[i].active) {
            g_irq_routes[i].device_index = dev_idx;
            g_irq_routes[i].pin = pin;
            g_irq_routes[i].gsi = gsi;
            g_irq_routes[i].active = 1;
            return 0;
        }
    }
    return -1;
}

static int irq_get_gsi(int dev_idx, int pin) {
    for (int i = 0; i < MAX_IRQ_ROUTES; i++) {
        if (g_irq_routes[i].active &&
            g_irq_routes[i].device_index == dev_idx &&
            g_irq_routes[i].pin == pin) {
            return g_irq_routes[i].gsi;
        }
    }
    return -1;
}

/* =========================================================================
 * Test Functions
 * =========================================================================
 */

static void test_pci_cfg_read_write(void) {
    memset(g_pci_devices, 0, sizeof(g_pci_devices));
    g_pci_device_count = 0;
    int dev = pci_register_device("test-dev", 0x1234, 0x5678, 1);
    assert(dev >= 0);

    assert(pci_cfg_read(dev, PCI_VENDOR_ID, 2) == 0x1234);
    assert(pci_cfg_read(dev, PCI_DEVICE_ID, 2) == 0x5678);

    pci_cfg_write(dev, PCI_COMMAND, 0x0007, 2);
    assert(pci_cfg_read(dev, PCI_COMMAND, 2) == 0x0007);
    printf("  test_pci_cfg_read_write: PASSED\n");
}

static void test_pci_cfg_byte_access(void) {
    memset(g_pci_devices, 0, sizeof(g_pci_devices));
    g_pci_device_count = 0;
    int dev = pci_register_device("byte-dev", 0xAAAA, 0xBBBB, 1);
    assert(dev >= 0);

    assert(pci_cfg_read(dev, PCI_VENDOR_ID, 1) == 0xAA);
    assert(pci_cfg_read(dev, PCI_VENDOR_ID + 1, 1) == 0xAA);

    pci_cfg_write(dev, PCI_CLASS_REVISION, 0x01, 1);
    assert(pci_cfg_read(dev, PCI_CLASS_REVISION, 1) == 0x01);
    printf("  test_pci_cfg_byte_access: PASSED\n");
}

static void test_pci_bar_allocation(void) {
    memset(g_pci_devices, 0, sizeof(g_pci_devices));
    g_pci_device_count = 0;
    int dev = pci_register_device("bar-dev", 0x1111, 0x2222, 1);
    assert(dev >= 0);

    assert(pci_alloc_bar(dev, 0, 0x1000, 0xFE000000) == 0);
    assert(pci_alloc_bar(dev, 1, 0x10000, 0xFD000000) == 0);

    assert(g_pci_devices[dev].bar_addrs[0] == 0xFE000000);
    assert(g_pci_devices[dev].bar_sizes[0] == 0x1000);
    assert(g_pci_devices[dev].bar_addrs[1] == 0xFD000000);
    assert(g_pci_devices[dev].bar_count == 2);

    unsigned int bar0 = pci_cfg_read(dev, PCI_BAR0, 4);
    assert(bar0 == 0xFE000000);
    printf("  test_pci_bar_allocation: PASSED\n");
}

static void test_device_registration(void) {
    memset(g_pci_devices, 0, sizeof(g_pci_devices));
    g_pci_device_count = 0;

    int d1 = pci_register_device("virtio-net", 0x1AF4, 0x1000, 1);
    int d2 = pci_register_device("virtio-blk", 0x1AF4, 0x1001, 1);
    int d3 = pci_register_device("vga", 0x1234, 0x1111, 1);

    assert(d1 >= 0 && d2 >= 0 && d3 >= 0);
    assert(d1 != d2 && d2 != d3);
    assert(g_pci_device_count == 3);
    assert(strcmp(g_pci_devices[d1].name, "virtio-net") == 0);
    printf("  test_device_registration: PASSED\n");
}

static void test_mmio_dispatch_read(void) {
    memset(g_mmio_regions, 0, sizeof(g_mmio_regions));
    int reg = mmio_register(0xFE000000, 0x1000, test_mmio_handler, NULL);
    assert(reg >= 0);

    unsigned int data = 0;
    assert(mmio_dispatch(0xFE000000, &data, 0, 4) == 0);
    assert(data == 0xDEADBEEF);
    printf("  test_mmio_dispatch_read: PASSED\n");
}

static void test_mmio_dispatch_write(void) {
    memset(g_mmio_regions, 0, sizeof(g_mmio_regions));
    mmio_register(0xFE000000, 0x1000, test_mmio_handler, NULL);

    unsigned int data = 0x12345678;
    assert(mmio_dispatch(0xFE000000, &data, 1, 4) == 0);
    printf("  test_mmio_dispatch_write: PASSED\n");
}

static void test_mmio_dispatch_miss(void) {
    memset(g_mmio_regions, 0, sizeof(g_mmio_regions));
    mmio_register(0xFE000000, 0x1000, test_mmio_handler, NULL);

    unsigned int data = 0;
    /* Address outside registered region */
    assert(mmio_dispatch(0xFF000000, &data, 0, 4) == -1);
    printf("  test_mmio_dispatch_miss: PASSED\n");
}

static void test_interrupt_routing(void) {
    memset(g_irq_routes, 0, sizeof(g_irq_routes));
    memset(g_pci_devices, 0, sizeof(g_pci_devices));
    g_pci_device_count = 0;

    int dev = pci_register_device("irq-dev", 0x1234, 0x5678, 1);
    assert(dev >= 0);

    assert(irq_add_route(dev, 1, 10) == 0);   /* INTA -> GSI 10 */
    assert(irq_get_gsi(dev, 1) == 10);
    assert(irq_get_gsi(dev, 2) == -1);         /* INTB not routed */
    printf("  test_interrupt_routing: PASSED\n");
}

static void test_multiple_irq_routes(void) {
    memset(g_irq_routes, 0, sizeof(g_irq_routes));
    assert(irq_add_route(0, 1, 10) == 0);
    assert(irq_add_route(1, 1, 11) == 0);
    assert(irq_add_route(2, 1, 12) == 0);
    assert(irq_get_gsi(0, 1) == 10);
    assert(irq_get_gsi(1, 1) == 11);
    assert(irq_get_gsi(2, 1) == 12);
    printf("  test_multiple_irq_routes: PASSED\n");
}

static void test_pci_invalid_access(void) {
    memset(g_pci_devices, 0, sizeof(g_pci_devices));
    g_pci_device_count = 0;
    /* Read from non-existent device */
    assert(pci_cfg_read(99, 0, 4) == 0xFFFFFFFF);
    /* Write to non-existent device should be silently ignored */
    pci_cfg_write(99, 0, 0x1234, 4);
    printf("  test_pci_invalid_access: PASSED\n");
}

/* =========================================================================
 * Main
 * =========================================================================
 */

int main(void) {
    printf("=== Device Emulation Unit Tests ===\n");

    test_pci_cfg_read_write();
    test_pci_cfg_byte_access();
    test_pci_bar_allocation();
    test_device_registration();
    test_mmio_dispatch_read();
    test_mmio_dispatch_write();
    test_mmio_dispatch_miss();
    test_interrupt_routing();
    test_multiple_irq_routes();
    test_pci_invalid_access();

    printf("=== All 10 Device tests PASSED ===\n");
    return 0;
}
