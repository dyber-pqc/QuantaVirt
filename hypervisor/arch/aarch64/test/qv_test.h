/* ===========================================================================
 * QuantaVirt Hypervisor - AArch64 boot test: shared constants
 * File: hypervisor/arch/aarch64/test/qv_test.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Included by guest.S and qv_test_main.c: the guest's IPA layout, the
 * values the two sides exchange, and the step numbers the guest reports
 * with "hvc #1".
 * ===========================================================================
 */

#ifndef QV_AARCH64_TEST_H
#define QV_AARCH64_TEST_H

/* Guest IPA layout */
#define GUEST_CODE_IPA 0x40000000    /* guest.S, page-mapped */
#define GUEST_RO_IPA 0x40100000      /* one page, stage-2 read-only */
#define GUEST_BLOCK_IPA 0x40200000   /* 2 MiB, one block descriptor */
#define GUEST_GICD_IPA 0x08000000    /* virtual GICv3 distributor (trap) */
#define GUEST_UART_IPA 0x09000000    /* virtual PL011 (trap) */
#define GUEST_TESTDEV_IPA 0x0A000000 /* emulated test device (trap) */

/* Test device registers */
#define TESTDEV_MAGIC 0x0        /* 32-bit read: TESTDEV_MAGIC_VALUE */
#define TESTDEV_NEG16 0x4        /* 16-bit read: 0x8001 */
#define TESTDEV_ECHO 0x8         /* 32-bit write: recorded */
#define TESTDEV_MAGIC_VALUE 0x51564D4D /* "QVMM" */
#define TESTDEV_NEG16_VALUE 0x8001
#define TESTDEV_ECHO_VALUE 0x600DF00D

#define RO_OFFSET 0x10
#define RO_VALUE 0x0000BEEF
#define BLOCK_OFFSET 0x123450 /* inside the block, past the first 1 MiB */
#define BLOCK_MAGIC 0x5156424C4F434B21ULL /* "QVBLOCK!" */

#define TEST_SPI 40
#define TEST_SPI_PRIO 0x80

/* Steps the guest reports (hvc #1, x0) */
#define STEP_PSCI_HVC 1
#define STEP_PSCI_SMC 2
#define STEP_UART 3
#define STEP_MMIO 4
#define STEP_RO 5
#define STEP_BLOCK 6
#define STEP_IRQ_READY 7
#define STEP_IRQ_DONE 8
#define STEP_DONE 9
#define STEP_GUEST_EXCEPTION 15

/* The serial console lines scripts/testing/aarch64-boot-test.sh looks for */
#define QV_TEST_PASS_MARKER "QV-AARCH64-BOOT-TEST: PASS"
#define QV_TEST_FAIL_MARKER "QV-AARCH64-BOOT-TEST: FAIL"

/* SMMU run: scripts/testing/aarch64-boot-test.sh with QV_IOMMU=smmuv3
 * has QEMU's loader device put QV_SMMU_FLAG_VALUE here, past the image. */
#define QV_SMMU_FLAG_ADDR 0x4FFFF000
#define QV_SMMU_FLAG_VALUE 0x554D4D53 /* "SMMU" */

#ifndef __ASSEMBLER__
#include <stdint.h>
/* qv_test_main.c */
void check(int ok, const char *what);
void check_val(int ok, const char *what, uint64_t got);
void puts_(const char *s);
void puthex(uint64_t v);
/* qv_test_smmu.c: the SMMUv3 + edu DMA test */
void qv_test_smmu(void);
void qv_test_fp(void);
#endif

#endif /* QV_AARCH64_TEST_H */
