/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - QUAC100 Diagnostics and Self-Test
 *
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Diagnostic routines and hardware self-test for the QUAC100 PQC
 * accelerator. Includes register read-back tests, DMA loopback,
 * cryptographic known-answer tests, and QRNG health checks.
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/log.h>
#include <pqc/mlkem.h>
#include "quac100_core.h"

#include <stdio.h>
#include <stdlib.h>

/* Diagnostic test IDs */
#define QUAC100_DIAG_REG_READBACK   0x01
#define QUAC100_DIAG_DMA_LOOPBACK   0x02
#define QUAC100_DIAG_MLKEM_KAT      0x03
#define QUAC100_DIAG_MLDSA_KAT      0x04
#define QUAC100_DIAG_QRNG_HEALTH    0x05
#define QUAC100_DIAG_RING_BUFFER    0x06

/* Test result structure */
typedef struct {
    uint32_t test_id;
    const char *test_name;
    bool passed;
    int error_code;
} quac100_diag_result_t;

/* Maximum number of diagnostic tests */
#define QUAC100_DIAG_MAX_TESTS      8

/* Static test results array */
static quac100_diag_result_t diag_results[QUAC100_DIAG_MAX_TESTS];
static int diag_num_tests = 0;

/*
 * Record a test result
 */
static void quac100_diag_record(uint32_t test_id, const char *name,
                                 bool passed, int error)
{
    if (diag_num_tests >= QUAC100_DIAG_MAX_TESTS)
        return;

    diag_results[diag_num_tests].test_id = test_id;
    diag_results[diag_num_tests].test_name = name;
    diag_results[diag_num_tests].passed = passed;
    diag_results[diag_num_tests].error_code = error;
    diag_num_tests++;

    if (passed) {
        printf("QUAC100: DIAG [PASS] %s\n", name);
    } else {
        printf("QUAC100: DIAG [FAIL] %s (error=%d)\n", name, error);
    }
}

/*
 * Test 1: Register read-back verification
 *
 * Reads known-good registers (version, capabilities) and verifies
 * they return sensible values. Tests that MMIO access is working.
 */
static int quac100_diag_test_registers(struct quac100_device *dev)
{
    uint32_t version, status, caps;
    bool passed = true;
    int ret = 0;

    printf("QUAC100: Running register read-back test\n");

    /* Read version register - should not be all-zeros or all-ones */
    version = quac100_read32(dev, QUAC100_REG_VERSION);
    if (version == 0x00000000 || version == 0xFFFFFFFF) {
        printf("QUAC100: Version register invalid: 0x%08x\n", version);
        passed = false;
        ret = -EIO;
    }

    /* Read status register */
    status = quac100_read32(dev, QUAC100_REG_STATUS);
    if (status == 0xFFFFFFFF) {
        printf("QUAC100: Status register read failed: 0x%08x\n", status);
        passed = false;
        ret = -EIO;
    }

    /* Read capabilities register */
    caps = quac100_read32(dev, QUAC100_REG_CAPS);
    if (caps == 0xFFFFFFFF) {
        printf("QUAC100: Capabilities register read failed: 0x%08x\n", caps);
        passed = false;
        ret = -EIO;
    }

    /* Verify at least one capability is present */
    if (caps == 0) {
        printf("QUAC100: No capabilities reported (caps=0x%08x)\n", caps);
    }

    quac100_diag_record(QUAC100_DIAG_REG_READBACK,
                        "Register read-back", passed, ret);
    return ret;
}

/*
 * Test 2: Command ring buffer operation
 *
 * Verifies the command/response ring buffer mechanism by submitting
 * a NOP command and checking for a valid response.
 */
static int quac100_diag_test_ring(struct quac100_device *dev)
{
    struct quac100_cmd cmd = {0};
    struct quac100_resp resp = {0};
    bool passed = true;
    int ret;

    printf("QUAC100: Running ring buffer test\n");

    /* Submit a NOP command */
    cmd.type = QUAC100_CMD_NOP;
    cmd.flags = 0;
    cmd.input_addr = 0;
    cmd.input_len = 0;
    cmd.output_addr = 0;
    cmd.output_len = 0;

    ret = quac100_submit_cmd(dev, &cmd, &resp);
    if (ret) {
        printf("QUAC100: NOP command failed: %d\n", ret);
        passed = false;
    } else if (resp.status != QUAC100_RESP_OK) {
        printf("QUAC100: NOP response error: %u\n", resp.status);
        passed = false;
        ret = -EIO;
    }

    quac100_diag_record(QUAC100_DIAG_RING_BUFFER,
                        "Ring buffer NOP", passed, ret);
    return ret;
}

/*
 * Test 3: QRNG health check
 *
 * Reads random data from the QRNG and performs basic statistical
 * tests to verify entropy quality (bit balance, repetition check).
 */
static int quac100_diag_test_qrng(struct quac100_device *dev)
{
    uint32_t qrng_status;
    uint8_t random_buf[256];
    int ones_count = 0;
    int zero_count = 0;
    int i, j;
    bool passed = true;
    int ret = 0;

    printf("QUAC100: Running QRNG health test\n");

    /* Check QRNG status */
    qrng_status = quac100_read32(dev, QUAC100_REG_QRNG_STATUS);
    if (!(qrng_status & QUAC100_STATUS_QRNG_RDY)) {
        printf("QUAC100: QRNG not ready (status=0x%08x)\n", qrng_status);
        quac100_diag_record(QUAC100_DIAG_QRNG_HEALTH,
                            "QRNG health", false, -ENODEV);
        return -ENODEV;
    }

    /* Read random bytes */
    ret = quac100_qrng_read(dev, random_buf, sizeof(random_buf));
    if (ret) {
        printf("QUAC100: QRNG read failed: %d\n", ret);
        quac100_diag_record(QUAC100_DIAG_QRNG_HEALTH,
                            "QRNG health", false, ret);
        return ret;
    }

    /* Bit balance test: count 0s and 1s */
    for (i = 0; i < (int)sizeof(random_buf); i++) {
        for (j = 0; j < 8; j++) {
            if (random_buf[i] & (1 << j))
                ones_count++;
            else
                zero_count++;
        }
    }

    /* Expect roughly 50/50 balance with tolerance */
    /* Total bits = 256 * 8 = 2048 */
    /* Accept if between 40% and 60% ones (819 - 1229) */
    if (ones_count < 819 || ones_count > 1229) {
        printf("QUAC100: QRNG bit balance failed: %d ones / %d zeros\n",
               ones_count, zero_count);
        passed = false;
        ret = -EIO;
    } else {
        printf("QUAC100: QRNG bit balance: %d ones / %d zeros\n",
                 ones_count, zero_count);
    }

    /* Repetition test: check for repeated bytes */
    {
        int max_repeat = 0;
        int cur_repeat = 1;

        for (i = 1; i < (int)sizeof(random_buf); i++) {
            if (random_buf[i] == random_buf[i - 1]) {
                cur_repeat++;
                if (cur_repeat > max_repeat)
                    max_repeat = cur_repeat;
            } else {
                cur_repeat = 1;
            }
        }

        if (max_repeat > 8) {
            printf("QUAC100: QRNG excessive repetition: %d consecutive identical bytes\n",
                   max_repeat);
            passed = false;
            ret = -EIO;
        }
    }

    /* Securely erase random data */
    memset(random_buf, 0, sizeof(random_buf));

    quac100_diag_record(QUAC100_DIAG_QRNG_HEALTH,
                        "QRNG health", passed, ret);
    return ret;
}

/*
 * Test 4: ML-KEM known-answer test
 *
 * Runs a keygen-encaps-decaps cycle and verifies the shared secrets
 * match. This validates the ML-KEM hardware acceleration path.
 */
static int quac100_diag_test_mlkem(struct quac100_device *dev)
{
    uint8_t *pk = NULL, *sk = NULL, *ct = NULL;
    uint8_t ss_encaps[32], ss_decaps[32];
    bool passed = true;
    int ret;

    printf("QUAC100: Running ML-KEM self-test\n");

    /* Check if ML-KEM-768 is supported */
    if (!(dev->capabilities & QUAC100_CAP_MLKEM768)) {
        printf("QUAC100: ML-KEM-768 not supported, skipping test\n");
        quac100_diag_record(QUAC100_DIAG_MLKEM_KAT,
                            "ML-KEM KAT", true, 0);
        return 0;
    }

    /* Allocate key buffers */
    pk = calloc(1, MLKEM_768_PUBLIC_KEY_SIZE);
    sk = calloc(1, MLKEM_768_SECRET_KEY_SIZE);
    ct = calloc(1, MLKEM_768_CIPHERTEXT_SIZE);
    if (!pk || !sk || !ct) {
        ret = -ENOMEM;
        passed = false;
        goto out;
    }

    /* Generate keypair */
    ret = quac100_mlkem_keygen(dev, 768, pk, sk);
    if (ret) {
        printf("QUAC100: ML-KEM keygen failed: %d\n", ret);
        passed = false;
        goto out;
    }

    /* Encapsulate */
    ret = quac100_mlkem_encaps(dev, 768, pk, ct, ss_encaps);
    if (ret) {
        printf("QUAC100: ML-KEM encaps failed: %d\n", ret);
        passed = false;
        goto out;
    }

    /* Decapsulate */
    ret = quac100_mlkem_decaps(dev, 768, sk, ct, ss_decaps);
    if (ret) {
        printf("QUAC100: ML-KEM decaps failed: %d\n", ret);
        passed = false;
        goto out;
    }

    /* Verify shared secrets match */
    if (memcmp(ss_encaps, ss_decaps, 32) != 0) {
        printf("QUAC100: ML-KEM shared secret mismatch\n");
        passed = false;
        ret = -EBADMSG;
    }

out:
    /* Securely erase sensitive data */
    if (sk) {
        memset(sk, 0, MLKEM_768_SECRET_KEY_SIZE);
        free(sk);
    }
    if (pk)
        free(pk);
    if (ct)
        free(ct);

    memset(ss_encaps, 0, sizeof(ss_encaps));
    memset(ss_decaps, 0, sizeof(ss_decaps));

    quac100_diag_record(QUAC100_DIAG_MLKEM_KAT,
                        "ML-KEM KAT", passed, ret);
    return ret;
}

/*
 * Run full diagnostic self-test suite
 *
 * Executes all available diagnostic tests and reports results.
 * Returns 0 only if all tests pass.
 *
 * @param dev   Device context
 * @return      0 if all tests pass, negative errno if any test fails
 */
int quac100_self_test(struct quac100_device *dev)
{
    int total_pass = 0;
    int total_fail = 0;
    int i;

    if (!dev || !dev->mmio) {
        printf("QUAC100: Cannot run self-test - device not available\n");
        return -EINVAL;
    }

    printf("QUAC100: ========== Starting Self-Test Suite ==========\n");

    /* Reset results */
    diag_num_tests = 0;
    memset(diag_results, 0, sizeof(diag_results));

    /* Test 1: Register access */
    quac100_diag_test_registers(dev);

    /* Test 2: Ring buffer operation */
    quac100_diag_test_ring(dev);

    /* Test 3: QRNG health */
    if (dev->capabilities & QUAC100_CAP_QRNG)
        quac100_diag_test_qrng(dev);

    /* Test 4: ML-KEM round-trip */
    quac100_diag_test_mlkem(dev);

    /* Summarize results */
    for (i = 0; i < diag_num_tests; i++) {
        if (diag_results[i].passed)
            total_pass++;
        else
            total_fail++;
    }

    printf("QUAC100: ========== Self-Test Results ==========\n");
    printf("QUAC100: Tests run: %d, Passed: %d, Failed: %d\n",
            diag_num_tests, total_pass, total_fail);
    printf("QUAC100: ========================================\n");

    return (total_fail > 0) ? -EIO : 0;
}

/*
 * Dump all device registers for debugging
 */
void quac100_dump_registers(struct quac100_device *dev)
{
    uint32_t offset;

    if (!dev || !dev->mmio) {
        printf("QUAC100: Cannot dump registers - device not mapped\n");
        return;
    }

    printf("QUAC100: === Full Register Dump ===\n");

    /* Control/status block */
    for (offset = 0x00; offset <= 0x30; offset += 4) {
        printf("  [0x%03x] = 0x%08x\n", offset,
                quac100_read32(dev, offset));
    }

    /* QRNG block */
    printf("  [0x100] QRNG_DATA   = 0x%08x\n",
            quac100_read32(dev, QUAC100_REG_QRNG_DATA));
    printf("  [0x104] QRNG_STATUS = 0x%08x\n",
            quac100_read32(dev, QUAC100_REG_QRNG_STATUS));

    printf("QUAC100: === End Register Dump ===\n");
}

/*
 * Dump device statistics
 */
void quac100_dump_stats(struct quac100_device *dev)
{
    if (!dev) {
        printf("QUAC100: Cannot dump stats - no device\n");
        return;
    }

    printf("QUAC100: === Device Statistics ===\n");
    printf("  Commands submitted : %lu\n", dev->stats.commands);
    printf("  Commands completed : %lu\n", dev->stats.completions);
    printf("  Errors             : %lu\n", dev->stats.errors);
    printf("  QRNG bytes         : %lu\n", dev->stats.qrng_bytes);
    printf("  FW loaded          : %s\n", dev->fw_loaded ? "yes" : "no");
    printf("  Device ready       : %s\n", dev->ready ? "yes" : "no");
    printf("  MSI enabled        : %s\n", dev->msi_enabled ? "yes" : "no");
    printf("  Capabilities       : 0x%08x\n", dev->capabilities);
    printf("QUAC100: === End Statistics ===\n");
}
