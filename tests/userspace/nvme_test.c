/* ===========================================================================
 * QuantaVirt Userspace Test — NVMe Controller
 * File: tests/userspace/nvme_test.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Tests NVMe 1.4 controller: registers, admin commands, I/O commands,
 * doorbell processing, and namespace management.
 * ===========================================================================
 */

#include "compat.h"

/* Include backend header for types, then mock implementation */
#include "../../devices/storage/backends/backend.h"
#include "mock_blk_backend.h"

/* Pull in nvme.c directly to access static functions */
#include "../../devices/storage/nvme.c"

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

static int irq_count = 0;
static int last_irq_vector = -1;
static int last_irq_level = -1;

static void mock_irq(void *opaque, int vector, int level) {
    (void)opaque;
    irq_count++;
    last_irq_vector = vector;
    last_irq_level = level;
}

/* ===========================================================================
 * Test Helpers
 * ===========================================================================
 */

static nvme_state_t *setup_nvme(void) {
    mock_backend_init();
    memset(guest_mem, 0, GUEST_MEM_SIZE);
    irq_count = 0;
    last_irq_vector = -1;

    nvme_state_t *s = nvme_create();
    assert(s != NULL);

    nvme_set_memory_callbacks(s, mock_mem_read, mock_mem_write, NULL);
    nvme_set_irq_callback(s, mock_irq, NULL);
    nvme_set_mmio_base(s, 0);

    return s;
}

/* Enable controller with admin queues at known addresses */
#define ASQ_ADDR  0x10000
#define ACQ_ADDR  0x20000
#define ASQ_SIZE  16
#define ACQ_SIZE  16

static void enable_controller(nvme_state_t *s) {
    /* Set admin queue attributes */
    nvme_mmio_write(s, NVME_REG_AQA, ((ACQ_SIZE - 1) << 16) | (ASQ_SIZE - 1), 4);
    nvme_mmio_write(s, NVME_REG_ASQ, ASQ_ADDR, 4);
    nvme_mmio_write(s, NVME_REG_ACQ, ACQ_ADDR, 4);

    /* Enable */
    nvme_mmio_write(s, NVME_REG_CC, NVME_CC_EN | (6 << 16) | (4 << 20), 4);
}

/* Submit an admin SQE and ring the doorbell */
static void submit_admin_cmd(nvme_state_t *s, nvme_sqe_t *sqe, int sq_tail) {
    /* Write SQE into guest memory at ASQ + tail * 64 */
    memcpy(guest_mem + ASQ_ADDR + sq_tail * sizeof(nvme_sqe_t),
           sqe, sizeof(nvme_sqe_t));
    /* Ring doorbell */
    nvme_mmio_write(s, NVME_REG_SQ_TDBL(0), sq_tail + 1, 4);
}

/* Read CQE from ACQ */
static nvme_cqe_t read_cqe(int cq_index) {
    nvme_cqe_t cqe;
    memcpy(&cqe, guest_mem + ACQ_ADDR + cq_index * sizeof(nvme_cqe_t),
           sizeof(nvme_cqe_t));
    return cqe;
}

static int passed = 0;

/* ===========================================================================
 * Tests — Lifecycle
 * ===========================================================================
 */

static void test_nvme_create_destroy(void) {
    nvme_state_t *s = nvme_create();
    assert(s != NULL);
    nvme_destroy(s);
    /* Double destroy NULL is safe */
    nvme_destroy(NULL);
    passed++;
    printf("test_nvme_create_destroy: PASSED\n");
}

/* ===========================================================================
 * Tests — Register Reads
 * ===========================================================================
 */

static void test_nvme_cap_register(void) {
    nvme_state_t *s = setup_nvme();
    uint64_t cap_lo = nvme_mmio_read(s, NVME_REG_CAP, 4);
    uint64_t cap_hi = nvme_mmio_read(s, NVME_REG_CAP + 4, 4);
    uint64_t cap = cap_lo | (cap_hi << 32);

    /* MQES = 4095 */
    assert(NVME_CAP_MQES(cap) == NVME_MAX_QUEUE_ENTRIES - 1);
    /* CQR set */
    assert(cap & NVME_CAP_CQR);
    /* CSS NVM set */
    assert(cap & NVME_CAP_CSS_NVM);

    nvme_destroy(s);
    mock_backend_cleanup();
    passed++;
    printf("test_nvme_cap_register: PASSED\n");
}

static void test_nvme_version_register(void) {
    nvme_state_t *s = setup_nvme();
    uint32_t vs = nvme_mmio_read(s, NVME_REG_VS, 4);
    assert(vs == 0x00010400);

    nvme_destroy(s);
    mock_backend_cleanup();
    passed++;
    printf("test_nvme_version_register: PASSED\n");
}

/* ===========================================================================
 * Tests — Controller Enable/Disable/Shutdown
 * ===========================================================================
 */

static void test_nvme_cc_enable(void) {
    nvme_state_t *s = setup_nvme();

    /* Initially not ready */
    assert((nvme_mmio_read(s, NVME_REG_CSTS, 4) & NVME_CSTS_RDY) == 0);

    enable_controller(s);

    /* Now ready */
    assert(nvme_mmio_read(s, NVME_REG_CSTS, 4) & NVME_CSTS_RDY);

    nvme_destroy(s);
    mock_backend_cleanup();
    passed++;
    printf("test_nvme_cc_enable: PASSED\n");
}

static void test_nvme_cc_disable(void) {
    nvme_state_t *s = setup_nvme();
    enable_controller(s);
    assert(nvme_mmio_read(s, NVME_REG_CSTS, 4) & NVME_CSTS_RDY);

    /* Disable: write CC without EN */
    nvme_mmio_write(s, NVME_REG_CC, 0, 4);
    assert((nvme_mmio_read(s, NVME_REG_CSTS, 4) & NVME_CSTS_RDY) == 0);

    nvme_destroy(s);
    mock_backend_cleanup();
    passed++;
    printf("test_nvme_cc_disable: PASSED\n");
}

static void test_nvme_cc_shutdown(void) {
    nvme_state_t *s = setup_nvme();
    enable_controller(s);

    /* Normal shutdown: SHN=1 */
    uint32_t cc = nvme_mmio_read(s, NVME_REG_CC, 4);
    nvme_mmio_write(s, NVME_REG_CC, cc | (NVME_CC_SHN_NORMAL << 14), 4);

    uint32_t csts = nvme_mmio_read(s, NVME_REG_CSTS, 4);
    assert((csts & NVME_CSTS_SHST_MASK) == NVME_CSTS_SHST_COMPLETE);

    nvme_destroy(s);
    mock_backend_cleanup();
    passed++;
    printf("test_nvme_cc_shutdown: PASSED\n");
}

/* ===========================================================================
 * Tests — Admin Queue Configuration
 * ===========================================================================
 */

static void test_nvme_aqa_asq_acq(void) {
    nvme_state_t *s = setup_nvme();

    nvme_mmio_write(s, NVME_REG_AQA, 0x001F001F, 4);
    assert(nvme_mmio_read(s, NVME_REG_AQA, 4) == 0x001F001F);

    nvme_mmio_write(s, NVME_REG_ASQ, 0x00100000, 4);
    assert(nvme_mmio_read(s, NVME_REG_ASQ, 4) == 0x00100000);

    nvme_mmio_write(s, NVME_REG_ACQ, 0x00200000, 4);
    assert(nvme_mmio_read(s, NVME_REG_ACQ, 4) == 0x00200000);

    nvme_destroy(s);
    mock_backend_cleanup();
    passed++;
    printf("test_nvme_aqa_asq_acq: PASSED\n");
}

static void test_nvme_asq_64bit(void) {
    nvme_state_t *s = setup_nvme();

    /* Write low and high halves */
    nvme_mmio_write(s, NVME_REG_ASQ, 0x00100000, 4);
    nvme_mmio_write(s, NVME_REG_ASQ + 4, 0x000000AB, 4);

    uint64_t lo = nvme_mmio_read(s, NVME_REG_ASQ, 4);
    uint64_t hi = nvme_mmio_read(s, NVME_REG_ASQ + 4, 4);
    uint64_t full = lo | (hi << 32);

    assert(full == 0x000000AB00100000ULL);

    nvme_destroy(s);
    mock_backend_cleanup();
    passed++;
    printf("test_nvme_asq_64bit: PASSED\n");
}

/* ===========================================================================
 * Tests — Interrupt Mask
 * ===========================================================================
 */

static void test_nvme_intms_intmc(void) {
    nvme_state_t *s = setup_nvme();

    /* Set mask bits */
    nvme_mmio_write(s, NVME_REG_INTMS, 0x0F, 4);
    assert(nvme_mmio_read(s, NVME_REG_INTMS, 4) == 0x0F);

    /* Clear some mask bits */
    nvme_mmio_write(s, NVME_REG_INTMC, 0x03, 4);
    assert(nvme_mmio_read(s, NVME_REG_INTMS, 4) == 0x0C);

    nvme_destroy(s);
    mock_backend_cleanup();
    passed++;
    printf("test_nvme_intms_intmc: PASSED\n");
}

/* ===========================================================================
 * Tests — Namespace Management
 * ===========================================================================
 */

static void test_nvme_attach_namespace(void) {
    nvme_state_t *s = setup_nvme();
    blk_backend_t *be = mock_backend_get();

    int ret = nvme_attach_namespace(s, 1, be);
    assert(ret == 0);
    assert(s->namespaces[0].active);
    assert(s->namespaces[0].nsid == 1);
    /* 1MB / 512 = 2048 blocks */
    assert(s->namespaces[0].size == mock_disk_size / 512);

    nvme_destroy(s);
    mock_backend_cleanup();
    passed++;
    printf("test_nvme_attach_namespace: PASSED\n");
}

static void test_nvme_attach_namespace_invalid(void) {
    nvme_state_t *s = setup_nvme();
    blk_backend_t *be = mock_backend_get();

    assert(nvme_attach_namespace(s, 0, be) == -EINVAL);
    assert(nvme_attach_namespace(s, NVME_MAX_NAMESPACES + 1, be) == -EINVAL);

    nvme_destroy(s);
    mock_backend_cleanup();
    passed++;
    printf("test_nvme_attach_namespace_invalid: PASSED\n");
}

/* ===========================================================================
 * Tests — Admin Commands via Doorbell
 * ===========================================================================
 */

static void test_nvme_identify_controller(void) {
    nvme_state_t *s = setup_nvme();
    enable_controller(s);

    /* Identify Controller: CNS=1, PRP1 points into guest memory */
    uint64_t data_addr = 0x40000;
    nvme_sqe_t sqe;
    memset(&sqe, 0, sizeof(sqe));
    sqe.opcode = NVME_ADM_CMD_IDENTIFY;
    sqe.cid = 42;
    sqe.cdw10 = NVME_ID_CNS_CTRL;
    sqe.prp1 = data_addr;

    submit_admin_cmd(s, &sqe, 0);

    /* Read CQE */
    nvme_cqe_t cqe = read_cqe(0);
    assert(cqe.cid == 42);
    assert(NVME_CQE_SC(cqe.status) == NVME_SC_SUCCESS);

    /* Verify identify data written to guest memory */
    nvme_id_ctrl_t *id = (nvme_id_ctrl_t *)(guest_mem + data_addr);
    assert(id->vid == NVME_PCI_VENDOR);
    assert(id->ver == 0x00010400);
    assert(id->nn == NVME_MAX_NAMESPACES);

    nvme_destroy(s);
    mock_backend_cleanup();
    passed++;
    printf("test_nvme_identify_controller: PASSED\n");
}

static void test_nvme_identify_namespace(void) {
    nvme_state_t *s = setup_nvme();
    enable_controller(s);

    blk_backend_t *be = mock_backend_get();
    nvme_attach_namespace(s, 1, be);

    uint64_t data_addr = 0x40000;
    nvme_sqe_t sqe;
    memset(&sqe, 0, sizeof(sqe));
    sqe.opcode = NVME_ADM_CMD_IDENTIFY;
    sqe.cid = 43;
    sqe.nsid = 1;
    sqe.cdw10 = NVME_ID_CNS_NS;
    sqe.prp1 = data_addr;

    submit_admin_cmd(s, &sqe, 0);

    nvme_cqe_t cqe = read_cqe(0);
    assert(cqe.cid == 43);
    assert(NVME_CQE_SC(cqe.status) == NVME_SC_SUCCESS);

    nvme_id_ns_t *id = (nvme_id_ns_t *)(guest_mem + data_addr);
    assert(id->nsze == mock_disk_size / 512);
    assert(id->nlbaf == 0);

    nvme_destroy(s);
    mock_backend_cleanup();
    passed++;
    printf("test_nvme_identify_namespace: PASSED\n");
}

/* ===========================================================================
 * Tests — I/O Queue Creation
 * ===========================================================================
 */

#define IO_CQ_ADDR 0x50000
#define IO_SQ_ADDR 0x60000
#define IO_QSIZE   16

static void create_io_queues(nvme_state_t *s) {
    nvme_sqe_t sqe;

    /* Create CQ 1 */
    memset(&sqe, 0, sizeof(sqe));
    sqe.opcode = NVME_ADM_CMD_CREATE_CQ;
    sqe.cid = 100;
    sqe.cdw10 = 1 | ((IO_QSIZE - 1) << 16); /* qid=1, size=15 */
    sqe.cdw11 = (0 << 16) | 0x03;            /* vector=0, IEN=1, PC=1 */
    sqe.prp1 = IO_CQ_ADDR;
    submit_admin_cmd(s, &sqe, 0);

    /* Create SQ 1 associated with CQ 1 */
    memset(&sqe, 0, sizeof(sqe));
    sqe.opcode = NVME_ADM_CMD_CREATE_SQ;
    sqe.cid = 101;
    sqe.cdw10 = 1 | ((IO_QSIZE - 1) << 16); /* qid=1, size=15 */
    sqe.cdw11 = (1 << 16) | 0x01;            /* cqid=1, PC=1 */
    sqe.prp1 = IO_SQ_ADDR;
    submit_admin_cmd(s, &sqe, 1);
}

static void test_nvme_create_io_queues(void) {
    nvme_state_t *s = setup_nvme();
    enable_controller(s);

    create_io_queues(s);

    /* Verify CQE for create CQ */
    nvme_cqe_t cqe = read_cqe(0);
    assert(cqe.cid == 100);
    assert(NVME_CQE_SC(cqe.status) == NVME_SC_SUCCESS);

    /* Verify queues are enabled */
    assert(s->cq[1].enabled);
    assert(s->sq[1].enabled);
    assert(s->sq[1].cq_id == 1);

    nvme_destroy(s);
    mock_backend_cleanup();
    passed++;
    printf("test_nvme_create_io_queues: PASSED\n");
}

/* ===========================================================================
 * Tests — I/O Read/Write
 * ===========================================================================
 */

static void test_nvme_io_write(void) {
    nvme_state_t *s = setup_nvme();
    enable_controller(s);
    create_io_queues(s);

    blk_backend_t *be = mock_backend_get();
    nvme_attach_namespace(s, 1, be);

    /* Write pattern to guest memory for the data buffer */
    uint64_t data_addr = 0x80000;
    uint8_t pattern[512];
    memset(pattern, 0xAB, 512);
    memcpy(guest_mem + data_addr, pattern, 512);

    /* Submit I/O Write: LBA=0, NLB=0 (1 block) */
    nvme_sqe_t sqe;
    memset(&sqe, 0, sizeof(sqe));
    sqe.opcode = NVME_IO_CMD_WRITE;
    sqe.cid = 200;
    sqe.nsid = 1;
    sqe.cdw10 = 0; /* SLBA low */
    sqe.cdw11 = 0; /* SLBA high */
    sqe.cdw12 = 0; /* NLB=0 means 1 block */
    sqe.prp1 = data_addr;

    /* Write SQE to I/O SQ */
    memcpy(guest_mem + IO_SQ_ADDR, &sqe, sizeof(sqe));
    nvme_mmio_write(s, NVME_REG_SQ_TDBL(1), 1, 4);

    /* Verify data in mock disk */
    assert(memcmp(mock_disk_data, pattern, 512) == 0);
    assert(s->write_ops == 1);

    nvme_destroy(s);
    mock_backend_cleanup();
    passed++;
    printf("test_nvme_io_write: PASSED\n");
}

static void test_nvme_io_read(void) {
    nvme_state_t *s = setup_nvme();
    enable_controller(s);
    create_io_queues(s);

    blk_backend_t *be = mock_backend_get();
    nvme_attach_namespace(s, 1, be);

    /* Pre-fill mock disk with known data at LBA 0 */
    memset(mock_disk_data, 0xCD, 512);

    /* Destination in guest memory */
    uint64_t data_addr = 0x80000;
    memset(guest_mem + data_addr, 0, 512);

    /* Submit I/O Read: LBA=0, NLB=0 (1 block) */
    nvme_sqe_t sqe;
    memset(&sqe, 0, sizeof(sqe));
    sqe.opcode = NVME_IO_CMD_READ;
    sqe.cid = 201;
    sqe.nsid = 1;
    sqe.cdw10 = 0;
    sqe.cdw11 = 0;
    sqe.cdw12 = 0;
    sqe.prp1 = data_addr;

    memcpy(guest_mem + IO_SQ_ADDR, &sqe, sizeof(sqe));
    nvme_mmio_write(s, NVME_REG_SQ_TDBL(1), 1, 4);

    /* Verify data written to guest memory */
    uint8_t expected[512];
    memset(expected, 0xCD, 512);
    assert(memcmp(guest_mem + data_addr, expected, 512) == 0);
    assert(s->read_ops == 1);

    nvme_destroy(s);
    mock_backend_cleanup();
    passed++;
    printf("test_nvme_io_read: PASSED\n");
}

static void test_nvme_io_flush(void) {
    nvme_state_t *s = setup_nvme();
    enable_controller(s);
    create_io_queues(s);

    blk_backend_t *be = mock_backend_get();
    nvme_attach_namespace(s, 1, be);

    nvme_sqe_t sqe;
    memset(&sqe, 0, sizeof(sqe));
    sqe.opcode = NVME_IO_CMD_FLUSH;
    sqe.cid = 202;
    sqe.nsid = 1;

    memcpy(guest_mem + IO_SQ_ADDR, &sqe, sizeof(sqe));
    nvme_mmio_write(s, NVME_REG_SQ_TDBL(1), 1, 4);

    assert(mock_flush_count == 1);

    /* Check CQE */
    nvme_cqe_t cqe;
    memcpy(&cqe, guest_mem + IO_CQ_ADDR, sizeof(cqe));
    assert(cqe.cid == 202);
    assert(NVME_CQE_SC(cqe.status) == NVME_SC_SUCCESS);

    nvme_destroy(s);
    mock_backend_cleanup();
    passed++;
    printf("test_nvme_io_flush: PASSED\n");
}

static void test_nvme_io_lba_out_of_range(void) {
    nvme_state_t *s = setup_nvme();
    enable_controller(s);
    create_io_queues(s);

    blk_backend_t *be = mock_backend_get();
    nvme_attach_namespace(s, 1, be);

    /* Try to read beyond namespace (2048 blocks, try LBA 3000) */
    nvme_sqe_t sqe;
    memset(&sqe, 0, sizeof(sqe));
    sqe.opcode = NVME_IO_CMD_READ;
    sqe.cid = 203;
    sqe.nsid = 1;
    sqe.cdw10 = 3000;
    sqe.cdw11 = 0;
    sqe.cdw12 = 0;
    sqe.prp1 = 0x80000;

    memcpy(guest_mem + IO_SQ_ADDR, &sqe, sizeof(sqe));
    nvme_mmio_write(s, NVME_REG_SQ_TDBL(1), 1, 4);

    /* Check error CQE */
    nvme_cqe_t cqe;
    memcpy(&cqe, guest_mem + IO_CQ_ADDR, sizeof(cqe));
    assert(cqe.cid == 203);
    assert(NVME_CQE_SC(cqe.status) == NVME_SC_LBA_OUT_OF_RANGE);

    nvme_destroy(s);
    mock_backend_cleanup();
    passed++;
    printf("test_nvme_io_lba_out_of_range: PASSED\n");
}

/* ===========================================================================
 * Tests — Doorbell SQ Tail
 * ===========================================================================
 */

static void test_nvme_doorbell_sq_tail(void) {
    nvme_state_t *s = setup_nvme();
    enable_controller(s);

    /* Verify admin SQ head advances after command processing */
    nvme_sqe_t sqe;
    memset(&sqe, 0, sizeof(sqe));
    sqe.opcode = NVME_ADM_CMD_GET_FEATURES;
    sqe.cid = 300;
    sqe.cdw10 = 0x07; /* Number of Queues feature */

    submit_admin_cmd(s, &sqe, 0);

    /* Admin SQ head should have advanced */
    assert(s->sq[0].head == 1);

    nvme_cqe_t cqe = read_cqe(0);
    assert(cqe.cid == 300);
    assert(NVME_CQE_SC(cqe.status) == NVME_SC_SUCCESS);
    /* Result should contain max queues */
    assert(cqe.result != 0);

    nvme_destroy(s);
    mock_backend_cleanup();
    passed++;
    printf("test_nvme_doorbell_sq_tail: PASSED\n");
}

/* ===========================================================================
 * Main
 * ===========================================================================
 */

int main(void) {
    printf("=== NVMe Controller Tests ===\n");

    /* Lifecycle */
    test_nvme_create_destroy();

    /* Registers */
    test_nvme_cap_register();
    test_nvme_version_register();

    /* Enable/Disable/Shutdown */
    test_nvme_cc_enable();
    test_nvme_cc_disable();
    test_nvme_cc_shutdown();

    /* Admin Queue Config */
    test_nvme_aqa_asq_acq();
    test_nvme_asq_64bit();

    /* Interrupt Mask */
    test_nvme_intms_intmc();

    /* Namespace */
    test_nvme_attach_namespace();
    test_nvme_attach_namespace_invalid();

    /* Admin Commands */
    test_nvme_identify_controller();
    test_nvme_identify_namespace();

    /* I/O Queues */
    test_nvme_create_io_queues();

    /* I/O Commands */
    test_nvme_io_write();
    test_nvme_io_read();
    test_nvme_io_flush();
    test_nvme_io_lba_out_of_range();

    /* Doorbell */
    test_nvme_doorbell_sq_tail();

    printf("\nNVMe: %d/%d PASSED\n", passed, passed);
    return 0;
}
