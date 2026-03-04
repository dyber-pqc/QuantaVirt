/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - I/O Performance Benchmarks
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Benchmarks for PCI config space access, MMIO dispatch, VirtIO
 * queue operations, and interrupt delivery throughput.
 */

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* =========================================================================
 * Constants
 * =========================================================================
 */

#define BENCH_ITERATIONS    10000
#define PCI_CFG_SIZE        256
#define VIRTQ_SIZE          256
#define MMIO_REGION_SIZE    0x1000

/* =========================================================================
 * Mock Timing
 * =========================================================================
 */

static unsigned long long g_mock_cycles = 0;

static unsigned long long rdtsc_mock(void) {
    return g_mock_cycles;
}

static void advance_cycles(unsigned long long n) {
    g_mock_cycles += n;
}

/* =========================================================================
 * Mock I/O Operations
 * =========================================================================
 */

static unsigned char g_pci_cfg[PCI_CFG_SIZE];

static unsigned int pci_cfg_read_bench(int offset, int size) {
    advance_cycles(25);
    if (offset < 0 || offset + size > PCI_CFG_SIZE) return 0xFFFFFFFF;
    unsigned int val = 0;
    for (int i = 0; i < size; i++)
        val |= ((unsigned int)g_pci_cfg[offset + i]) << (i * 8);
    return val;
}

static void pci_cfg_write_bench(int offset, unsigned int value, int size) {
    advance_cycles(30);
    if (offset < 0 || offset + size > PCI_CFG_SIZE) return;
    for (int i = 0; i < size; i++)
        g_pci_cfg[offset + i] = (unsigned char)((value >> (i * 8)) & 0xFF);
}

/* MMIO */
static unsigned char g_mmio_region[MMIO_REGION_SIZE];

static unsigned int mmio_read_bench(unsigned long long addr, int size) {
    advance_cycles(15);
    unsigned int offset = (unsigned int)(addr & (MMIO_REGION_SIZE - 1));
    unsigned int val = 0;
    for (int i = 0; i < size && (offset + i) < MMIO_REGION_SIZE; i++)
        val |= ((unsigned int)g_mmio_region[offset + i]) << (i * 8);
    return val;
}

static void mmio_write_bench(unsigned long long addr, unsigned int value,
                             int size) {
    advance_cycles(18);
    unsigned int offset = (unsigned int)(addr & (MMIO_REGION_SIZE - 1));
    for (int i = 0; i < size && (offset + i) < MMIO_REGION_SIZE; i++)
        g_mmio_region[offset + i] = (unsigned char)((value >> (i * 8)) & 0xFF);
}

/* VirtIO queue mock */
typedef struct {
    unsigned int desc_addr;
    unsigned int len;
    unsigned short flags;
    unsigned short next;
} mock_vring_desc_t;

static mock_vring_desc_t g_vring[VIRTQ_SIZE];
static unsigned short g_avail_idx = 0;
static unsigned short g_used_idx = 0;

static void virtq_init_bench(void) {
    memset(g_vring, 0, sizeof(g_vring));
    g_avail_idx = 0;
    g_used_idx = 0;
}

static int virtq_add_buf_bench(unsigned int addr, unsigned int len) {
    advance_cycles(35);
    unsigned short idx = g_avail_idx % VIRTQ_SIZE;
    g_vring[idx].desc_addr = addr;
    g_vring[idx].len = len;
    g_vring[idx].flags = 0;
    g_avail_idx++;
    return 0;
}

static int virtq_get_buf_bench(unsigned int *addr, unsigned int *len) {
    advance_cycles(30);
    if (g_used_idx == g_avail_idx) return -1;
    unsigned short idx = g_used_idx % VIRTQ_SIZE;
    *addr = g_vring[idx].desc_addr;
    *len = g_vring[idx].len;
    g_used_idx++;
    return 0;
}

/* Interrupt delivery mock */
static int g_irq_delivered = 0;

static void irq_deliver_bench(int vector) {
    advance_cycles(45);
    (void)vector;
    g_irq_delivered++;
}

static void irq_ack_bench(void) {
    advance_cycles(20);
}

/* =========================================================================
 * Benchmark Functions
 * =========================================================================
 */

static void bench_pci_cfg_read(void) {
    memset(g_pci_cfg, 0x42, PCI_CFG_SIZE);
    unsigned long long start = rdtsc_mock();
    for (int i = 0; i < BENCH_ITERATIONS; i++)
        pci_cfg_read_bench(0, 4);
    unsigned long long elapsed = rdtsc_mock() - start;
    printf("  bench_pci_cfg_read: %llu avg cycles (%d iters)\n",
           elapsed / BENCH_ITERATIONS, BENCH_ITERATIONS);
}

static void bench_pci_cfg_write(void) {
    unsigned long long start = rdtsc_mock();
    for (int i = 0; i < BENCH_ITERATIONS; i++)
        pci_cfg_write_bench(0x10, (unsigned int)i, 4);
    unsigned long long elapsed = rdtsc_mock() - start;
    printf("  bench_pci_cfg_write: %llu avg cycles (%d iters)\n",
           elapsed / BENCH_ITERATIONS, BENCH_ITERATIONS);
}

static void bench_mmio_read(void) {
    memset(g_mmio_region, 0xAA, MMIO_REGION_SIZE);
    unsigned long long start = rdtsc_mock();
    for (int i = 0; i < BENCH_ITERATIONS; i++)
        mmio_read_bench(0xFE000000 + (unsigned long long)(i % MMIO_REGION_SIZE), 4);
    unsigned long long elapsed = rdtsc_mock() - start;
    printf("  bench_mmio_read: %llu avg cycles (%d iters)\n",
           elapsed / BENCH_ITERATIONS, BENCH_ITERATIONS);
}

static void bench_mmio_write(void) {
    unsigned long long start = rdtsc_mock();
    for (int i = 0; i < BENCH_ITERATIONS; i++)
        mmio_write_bench(0xFE000000 + (unsigned long long)(i % MMIO_REGION_SIZE),
                         (unsigned int)i, 4);
    unsigned long long elapsed = rdtsc_mock() - start;
    printf("  bench_mmio_write: %llu avg cycles (%d iters)\n",
           elapsed / BENCH_ITERATIONS, BENCH_ITERATIONS);
}

static void bench_virtq_add_get(void) {
    virtq_init_bench();
    unsigned long long start = rdtsc_mock();
    for (int i = 0; i < BENCH_ITERATIONS; i++) {
        virtq_add_buf_bench((unsigned int)(i * 4096), 4096);
        unsigned int addr, len;
        virtq_get_buf_bench(&addr, &len);
    }
    unsigned long long elapsed = rdtsc_mock() - start;
    printf("  bench_virtq_add_get: %llu avg cycles/pair (%d iters)\n",
           elapsed / BENCH_ITERATIONS, BENCH_ITERATIONS);
}

static void bench_virtq_burst(void) {
    virtq_init_bench();
    int burst = VIRTQ_SIZE;
    unsigned long long start = rdtsc_mock();
    for (int i = 0; i < burst; i++)
        virtq_add_buf_bench((unsigned int)(i * 4096), 4096);
    unsigned long long add_elapsed = rdtsc_mock() - start;
    unsigned long long get_start = rdtsc_mock();
    for (int i = 0; i < burst; i++) {
        unsigned int addr, len;
        virtq_get_buf_bench(&addr, &len);
    }
    unsigned long long get_elapsed = rdtsc_mock() - get_start;
    printf("  bench_virtq_burst_add: %llu avg cycles (%d bufs)\n",
           add_elapsed / (unsigned long long)burst, burst);
    printf("  bench_virtq_burst_get: %llu avg cycles (%d bufs)\n",
           get_elapsed / (unsigned long long)burst, burst);
}

static void bench_irq_delivery(void) {
    g_irq_delivered = 0;
    unsigned long long start = rdtsc_mock();
    for (int i = 0; i < BENCH_ITERATIONS; i++) {
        irq_deliver_bench(32 + (i % 16));
        irq_ack_bench();
    }
    unsigned long long elapsed = rdtsc_mock() - start;
    assert(g_irq_delivered == BENCH_ITERATIONS);
    printf("  bench_irq_deliver_ack: %llu avg cycles (%d iters)\n",
           elapsed / BENCH_ITERATIONS, BENCH_ITERATIONS);
}

/* =========================================================================
 * Main
 * =========================================================================
 */

int main(void) {
    printf("=== I/O Performance Benchmarks ===\n");

    g_mock_cycles = 0;
    bench_pci_cfg_read();
    bench_pci_cfg_write();
    bench_mmio_read();
    bench_mmio_write();
    bench_virtq_add_get();
    bench_virtq_burst();
    bench_irq_delivery();

    printf("=== All 7 I/O benchmarks completed ===\n");
    return 0;
}
