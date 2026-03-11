/* ===========================================================================
 * QuantaVirt Userspace Test — AHCI/SATA Controller
 * File: tests/userspace/ahci_test.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Tests AHCI 1.3 controller: registers, port state, command processing,
 * FIS handling, and DMA read/write.
 * ===========================================================================
 */

#include "compat.h"

/* Include backend header for types, then mock implementation */
#include "../../devices/storage/backends/backend.h"
#include "mock_blk_backend.h"

/* Pull in ahci.c directly to access static functions */
#include "../../devices/storage/ahci.c"

#include <assert.h>

/* ===========================================================================
 * Guest Memory Mock (2 MB)
 * ===========================================================================
 */

#define GUEST_MEM_SIZE (2 * 1024 * 1024)
static uint8_t guest_mem[GUEST_MEM_SIZE];

static int mock_mem_read(void *opaque, uint64_t addr, void *buf, size_t len) {
    (void)opaque;
    if (addr + len > GUEST_MEM_SIZE) return -1;
    memcpy(buf, guest_mem + addr, len);
    return 0;
}

static int mock_mem_write(void *opaque, uint64_t addr, const void *buf, size_t len) {
    (void)opaque;
    if (addr + len > GUEST_MEM_SIZE) return -1;
    memcpy(guest_mem + addr, buf, len);
    return 0;
}

/* ===========================================================================
 * IRQ Mock
 * ===========================================================================
 */

static int irq_level = 0;
static int irq_count = 0;

static void mock_irq(void *opaque, int level) {
    (void)opaque;
    irq_level = level;
    irq_count++;
}

/* ===========================================================================
 * Test Helpers
 * ===========================================================================
 */

static ahci_state_t *setup_ahci(int ports) {
    mock_backend_init();
    memset(guest_mem, 0, GUEST_MEM_SIZE);
    irq_level = 0;
    irq_count = 0;

    ahci_state_t *s = ahci_create(ports);
    assert(s != NULL);

    ahci_set_memory_callbacks(s, mock_mem_read, mock_mem_write, NULL);
    ahci_set_irq_callback(s, mock_irq, NULL);
    ahci_set_mmio_base(s, 0);

    return s;
}

static int passed = 0;

/* ===========================================================================
 * Tests — Lifecycle
 * ===========================================================================
 */

static void test_ahci_create_destroy(void) {
    ahci_state_t *s = ahci_create(4);
    assert(s != NULL);
    assert(s->num_ports == 4);
    ahci_destroy(s);
    ahci_destroy(NULL); /* null-safe */
    passed++;
    printf("test_ahci_create_destroy: PASSED\n");
}

/* ===========================================================================
 * Tests — Register Reads
 * ===========================================================================
 */

static void test_ahci_cap_register(void) {
    ahci_state_t *s = setup_ahci(4);

    uint32_t cap = ahci_mmio_read(s, AHCI_REG_CAP, 4);
    assert(cap & AHCI_CAP_S64A);  /* 64-bit addressing */
    assert(cap & AHCI_CAP_SNCQ);  /* NCQ */
    assert((cap & AHCI_CAP_ISS_MASK) == AHCI_CAP_ISS_GEN3); /* 6 Gbps */
    assert((cap & AHCI_CAP_NP_MASK) == 3); /* 4 ports = NP=3 */

    ahci_destroy(s);
    mock_backend_cleanup();
    passed++;
    printf("test_ahci_cap_register: PASSED\n");
}

static void test_ahci_ghc_enable(void) {
    ahci_state_t *s = setup_ahci(2);

    /* GHC should have AE set by default */
    uint32_t ghc = ahci_mmio_read(s, AHCI_REG_GHC, 4);
    assert(ghc & AHCI_GHC_AE);

    /* Enable interrupts */
    ahci_mmio_write(s, AHCI_REG_GHC, AHCI_GHC_AE | AHCI_GHC_IE, 4);
    ghc = ahci_mmio_read(s, AHCI_REG_GHC, 4);
    assert(ghc & AHCI_GHC_IE);
    assert(ghc & AHCI_GHC_AE);

    ahci_destroy(s);
    mock_backend_cleanup();
    passed++;
    printf("test_ahci_ghc_enable: PASSED\n");
}

static void test_ahci_port_implemented(void) {
    ahci_state_t *s = setup_ahci(6);

    uint32_t pi = ahci_mmio_read(s, AHCI_REG_PI, 4);
    /* 6 ports: bits 0-5 set = 0x3F */
    assert(pi == 0x3F);

    ahci_destroy(s);
    mock_backend_cleanup();
    passed++;
    printf("test_ahci_port_implemented: PASSED\n");
}

/* ===========================================================================
 * Tests — Port State After Disk Attach
 * ===========================================================================
 */

static void test_ahci_port_sata_status(void) {
    ahci_state_t *s = setup_ahci(2);
    blk_backend_t *be = mock_backend_get();
    ahci_attach_disk(s, 0, be);

    /* Read PxSSTS for port 0 */
    uint32_t ssts = ahci_mmio_read(s,
        AHCI_PORT_BASE + 0 * AHCI_PORT_SIZE + AHCI_PX_SSTS, 4);
    /* DET=3 (device present, comm established) */
    assert((ssts & AHCI_PX_SSTS_DET_MASK) == AHCI_PX_SSTS_DET_COMM);

    ahci_destroy(s);
    mock_backend_cleanup();
    passed++;
    printf("test_ahci_port_sata_status: PASSED\n");
}

static void test_ahci_port_signature(void) {
    ahci_state_t *s = setup_ahci(2);
    blk_backend_t *be = mock_backend_get();
    ahci_attach_disk(s, 0, be);

    uint32_t sig = ahci_mmio_read(s,
        AHCI_PORT_BASE + 0 * AHCI_PORT_SIZE + AHCI_PX_SIG, 4);
    assert(sig == AHCI_SIG_ATA);

    ahci_destroy(s);
    mock_backend_cleanup();
    passed++;
    printf("test_ahci_port_signature: PASSED\n");
}

/* ===========================================================================
 * Tests — Port Command Start
 * ===========================================================================
 */

static void test_ahci_port_cmd_start(void) {
    ahci_state_t *s = setup_ahci(2);

    /* Write PxCMD.ST=1 */
    ahci_mmio_write(s,
        AHCI_PORT_BASE + 0 * AHCI_PORT_SIZE + AHCI_PX_CMD,
        AHCI_PX_CMD_ST, 4);

    uint32_t cmd = ahci_mmio_read(s,
        AHCI_PORT_BASE + 0 * AHCI_PORT_SIZE + AHCI_PX_CMD, 4);
    /* CR should be set when ST is set */
    assert(cmd & AHCI_PX_CMD_CR);
    assert(cmd & AHCI_PX_CMD_ST);

    ahci_destroy(s);
    mock_backend_cleanup();
    passed++;
    printf("test_ahci_port_cmd_start: PASSED\n");
}

/* ===========================================================================
 * Tests — FIS Command Processing (Read/Write)
 * ===========================================================================
 */

/* Setup: CLB at 0x10000, FB at 0x20000, command table at 0x30000,
 * PRD data at 0x40000 */
#define CLB_ADDR     0x10000
#define FB_ADDR      0x20000
#define CMD_TBL_ADDR 0x30000
#define PRD_DATA_ADDR 0x40000

static void setup_port_for_cmd(ahci_state_t *s, int port) {
    uint64_t port_base = AHCI_PORT_BASE + port * AHCI_PORT_SIZE;

    /* Set CLB and FB */
    ahci_mmio_write(s, port_base + AHCI_PX_CLB, CLB_ADDR, 4);
    ahci_mmio_write(s, port_base + AHCI_PX_CLBU, 0, 4);
    ahci_mmio_write(s, port_base + AHCI_PX_FB, FB_ADDR, 4);
    ahci_mmio_write(s, port_base + AHCI_PX_FBU, 0, 4);

    /* Enable FRE and ST */
    ahci_mmio_write(s, port_base + AHCI_PX_CMD,
                    AHCI_PX_CMD_ST | AHCI_PX_CMD_FRE, 4);
}

static void build_cmd_header(int slot, uint16_t flags, uint16_t prdtl) {
    ahci_cmd_header_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.flags = flags;
    hdr.prdtl = prdtl;
    hdr.ctba = CMD_TBL_ADDR;
    hdr.ctbau = 0;
    memcpy(guest_mem + CLB_ADDR + slot * sizeof(ahci_cmd_header_t),
           &hdr, sizeof(hdr));
}

static void build_h2d_fis(uint8_t command, uint64_t lba, uint16_t count) {
    /* Clear command table area */
    memset(guest_mem + CMD_TBL_ADDR, 0, 256);

    fis_reg_h2d_t fis;
    memset(&fis, 0, sizeof(fis));
    fis.fis_type = FIS_TYPE_REG_H2D;
    fis.flags = FIS_H2D_FLAG_CMD;
    fis.command = command;
    fis.device = 0x40; /* LBA mode */
    fis.lba0 = lba & 0xFF;
    fis.lba1 = (lba >> 8) & 0xFF;
    fis.lba2 = (lba >> 16) & 0xFF;
    fis.lba3 = (lba >> 24) & 0xFF;
    fis.lba4 = (lba >> 32) & 0xFF;
    fis.lba5 = (lba >> 40) & 0xFF;
    fis.count_lo = count & 0xFF;
    fis.count_hi = (count >> 8) & 0xFF;
    memcpy(guest_mem + CMD_TBL_ADDR, &fis, sizeof(fis));
}

static void build_prd(int prd_index, uint64_t addr, uint32_t byte_count) {
    ahci_prd_t prd;
    memset(&prd, 0, sizeof(prd));
    prd.dba = addr & 0xFFFFFFFF;
    prd.dbau = addr >> 32;
    prd.dbc = (byte_count - 1); /* dbc is 0-based */
    size_t offset = CMD_TBL_ADDR + sizeof(ahci_cmd_table_t) +
                    prd_index * sizeof(ahci_prd_t);
    memcpy(guest_mem + offset, &prd, sizeof(prd));
}

static void test_ahci_fis_h2d_read(void) {
    ahci_state_t *s = setup_ahci(2);
    blk_backend_t *be = mock_backend_get();
    ahci_attach_disk(s, 0, be);
    setup_port_for_cmd(s, 0);

    /* Pre-fill mock disk at LBA 0 */
    memset(mock_disk_data, 0xEE, 512);

    /* Build command: READ DMA EXT (0x25), LBA=0, count=1 */
    /* CFL = 5 dwords (20 bytes / 4) */
    build_cmd_header(0, 5, 1); /* slot 0, CFL=5, 1 PRD */
    build_h2d_fis(0x25, 0, 1);
    build_prd(0, PRD_DATA_ADDR, 512);

    /* Issue command on slot 0 */
    ahci_mmio_write(s,
        AHCI_PORT_BASE + 0 * AHCI_PORT_SIZE + AHCI_PX_CI, 1, 4);

    /* Verify data in guest memory */
    uint8_t expected[512];
    memset(expected, 0xEE, 512);
    assert(memcmp(guest_mem + PRD_DATA_ADDR, expected, 512) == 0);

    /* CI bit should be cleared */
    uint32_t ci = ahci_mmio_read(s,
        AHCI_PORT_BASE + 0 * AHCI_PORT_SIZE + AHCI_PX_CI, 4);
    assert(ci == 0);

    ahci_destroy(s);
    mock_backend_cleanup();
    passed++;
    printf("test_ahci_fis_h2d_read: PASSED\n");
}

static void test_ahci_fis_h2d_write(void) {
    ahci_state_t *s = setup_ahci(2);
    blk_backend_t *be = mock_backend_get();
    ahci_attach_disk(s, 0, be);
    setup_port_for_cmd(s, 0);

    /* Put write data in guest memory */
    memset(guest_mem + PRD_DATA_ADDR, 0x77, 512);

    /* Build command: WRITE DMA EXT (0x35), LBA=0, count=1 */
    build_cmd_header(0, 5 | AHCI_CMD_HDR_WRITE, 1);
    build_h2d_fis(0x35, 0, 1);
    build_prd(0, PRD_DATA_ADDR, 512);

    ahci_mmio_write(s,
        AHCI_PORT_BASE + 0 * AHCI_PORT_SIZE + AHCI_PX_CI, 1, 4);

    /* Verify data in mock disk */
    uint8_t expected[512];
    memset(expected, 0x77, 512);
    assert(memcmp(mock_disk_data, expected, 512) == 0);

    ahci_destroy(s);
    mock_backend_cleanup();
    passed++;
    printf("test_ahci_fis_h2d_write: PASSED\n");
}

/* ===========================================================================
 * Tests — NCQ
 * ===========================================================================
 */

static void test_ahci_ncq_command(void) {
    ahci_state_t *s = setup_ahci(2);
    blk_backend_t *be = mock_backend_get();
    ahci_attach_disk(s, 0, be);
    setup_port_for_cmd(s, 0);

    /* Write PxSACT for tag 0 */
    ahci_mmio_write(s,
        AHCI_PORT_BASE + 0 * AHCI_PORT_SIZE + AHCI_PX_SACT, 1, 4);

    uint32_t sact = ahci_mmio_read(s,
        AHCI_PORT_BASE + 0 * AHCI_PORT_SIZE + AHCI_PX_SACT, 4);
    assert(sact & 1); /* Tag 0 active */

    ahci_destroy(s);
    mock_backend_cleanup();
    passed++;
    printf("test_ahci_ncq_command: PASSED\n");
}

/* ===========================================================================
 * Main
 * ===========================================================================
 */

int main(void) {
    printf("=== AHCI Controller Tests ===\n");

    test_ahci_create_destroy();
    test_ahci_cap_register();
    test_ahci_ghc_enable();
    test_ahci_port_implemented();
    test_ahci_port_sata_status();
    test_ahci_port_signature();
    test_ahci_port_cmd_start();
    test_ahci_fis_h2d_read();
    test_ahci_fis_h2d_write();
    test_ahci_ncq_command();

    printf("\nAHCI: %d/%d PASSED\n", passed, passed);
    return 0;
}
