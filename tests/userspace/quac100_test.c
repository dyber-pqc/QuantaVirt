/* ===========================================================================
 * QuantaVirt Userspace Test — QUAC100 PQC Accelerator
 * File: tests/userspace/quac100_test.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Tests DMA pool, MMIO register access, command submission, ML-KEM,
 * ML-DSA, and QRNG through a software QUAC100 emulator.
 * ===========================================================================
 */

#include "compat.h"

/* Emulator: mock submit_cmd, device factory, QRNG stubs */
#include "quac100_emulator.h"

/* Pull in QUAC100 driver modules directly */
#include "../../pqc/quac100/quac100_dma.c"
#include "../../pqc/quac100/quac100_mmio.c"
#include "../../pqc/quac100/quac100_mlkem.c"
#include "../../pqc/quac100/quac100_mldsa.c"

#include <assert.h>

static int passed = 0;

/* ===========================================================================
 * Tests — DMA Pool
 * ===========================================================================
 */

static void test_dma_init(void)
{
    struct quac100_device *dev = emu_create_device();
    int ret = quac100_dma_init(dev);
    assert(ret == 0);
    quac100_dma_cleanup(dev);
    emu_destroy_device(dev);
    passed++;
    printf("test_dma_init: PASSED\n");
}

static void test_dma_alloc_free(void)
{
    struct quac100_device *dev = emu_create_device();
    quac100_dma_init(dev);

    struct quac100_dma_buf *buf = quac100_dma_alloc(4096);
    assert(buf != NULL);
    assert(buf->in_use == true);
    assert(buf->cpu_addr != NULL);
    assert(buf->size == QUAC100_DMA_BUF_SIZE);

    quac100_dma_free(buf);
    assert(buf->in_use == false);

    quac100_dma_cleanup(dev);
    emu_destroy_device(dev);
    passed++;
    printf("test_dma_alloc_free: PASSED\n");
}

static void test_dma_exhaust_pool(void)
{
    struct quac100_device *dev = emu_create_device();
    quac100_dma_init(dev);

    struct quac100_dma_buf *bufs[QUAC100_DMA_POOL_SIZE];
    for (int i = 0; i < QUAC100_DMA_POOL_SIZE; i++) {
        bufs[i] = quac100_dma_alloc(1024);
        assert(bufs[i] != NULL);
    }

    /* Pool exhausted — next alloc must fail */
    struct quac100_dma_buf *overflow = quac100_dma_alloc(1024);
    assert(overflow == NULL);

    for (int i = 0; i < QUAC100_DMA_POOL_SIZE; i++)
        quac100_dma_free(bufs[i]);

    quac100_dma_cleanup(dev);
    emu_destroy_device(dev);
    passed++;
    printf("test_dma_exhaust_pool: PASSED\n");
}

static void test_dma_too_large(void)
{
    struct quac100_device *dev = emu_create_device();
    quac100_dma_init(dev);

    struct quac100_dma_buf *buf = quac100_dma_alloc(QUAC100_DMA_BUF_SIZE + 1);
    assert(buf == NULL);

    quac100_dma_cleanup(dev);
    emu_destroy_device(dev);
    passed++;
    printf("test_dma_too_large: PASSED\n");
}

static void test_dma_copy_to_from(void)
{
    struct quac100_device *dev = emu_create_device();
    quac100_dma_init(dev);

    struct quac100_dma_buf *buf = quac100_dma_alloc(4096);
    assert(buf != NULL);

    uint8_t src[256], dst[256];
    for (int i = 0; i < 256; i++) src[i] = (uint8_t)i;

    int ret = quac100_dma_copy_to(buf, src, 256);
    assert(ret == 0);

    ret = quac100_dma_copy_from(dst, buf, 256);
    assert(ret == 0);
    assert(memcmp(src, dst, 256) == 0);

    quac100_dma_free(buf);
    quac100_dma_cleanup(dev);
    emu_destroy_device(dev);
    passed++;
    printf("test_dma_copy_to_from: PASSED\n");
}

static void test_dma_cleanup(void)
{
    struct quac100_device *dev = emu_create_device();
    quac100_dma_init(dev);

    /* Allocate a buffer, then cleanup without freeing — should not crash */
    struct quac100_dma_buf *buf = quac100_dma_alloc(1024);
    assert(buf != NULL);
    (void)buf;

    quac100_dma_cleanup(dev);

    /* Re-init should work after cleanup */
    int ret = quac100_dma_init(dev);
    assert(ret == 0);

    quac100_dma_cleanup(dev);
    emu_destroy_device(dev);
    passed++;
    printf("test_dma_cleanup: PASSED\n");
}

/* ===========================================================================
 * Tests — MMIO Registers
 * ===========================================================================
 */

static void test_mmio_read_version(void)
{
    struct quac100_device *dev = emu_create_device();
    uint32_t ver = quac100_mmio_read32(dev, QUAC100_REG_VERSION);
    assert(ver == 0x00010000);
    emu_destroy_device(dev);
    passed++;
    printf("test_mmio_read_version: PASSED\n");
}

static void test_mmio_status_ready(void)
{
    struct quac100_device *dev = emu_create_device();
    uint32_t status = quac100_mmio_read32(dev, QUAC100_REG_STATUS);
    assert(status & QUAC100_STATUS_READY);
    assert(status & QUAC100_STATUS_FW_OK);
    assert(status & QUAC100_STATUS_QRNG_RDY);
    emu_destroy_device(dev);
    passed++;
    printf("test_mmio_status_ready: PASSED\n");
}

static void test_mmio_caps(void)
{
    struct quac100_device *dev = emu_create_device();
    uint32_t caps = quac100_mmio_read32(dev, QUAC100_REG_CAPS);
    assert(caps & QUAC100_CAP_MLKEM512);
    assert(caps & QUAC100_CAP_MLKEM768);
    assert(caps & QUAC100_CAP_MLKEM1024);
    assert(caps & QUAC100_CAP_MLDSA44);
    assert(caps & QUAC100_CAP_MLDSA65);
    assert(caps & QUAC100_CAP_MLDSA87);
    assert(caps & QUAC100_CAP_QRNG);
    assert(caps & QUAC100_CAP_KEYSTORE);
    emu_destroy_device(dev);
    passed++;
    printf("test_mmio_caps: PASSED\n");
}

static void test_mmio_write_ctrl(void)
{
    struct quac100_device *dev = emu_create_device();
    int ret = quac100_mmio_write32(dev, QUAC100_REG_CONTROL,
                                    QUAC100_CTRL_ENABLE | QUAC100_CTRL_DMA_ENABLE);
    assert(ret == 0);

    uint32_t ctrl = quac100_mmio_read32(dev, QUAC100_REG_CONTROL);
    assert(ctrl == (QUAC100_CTRL_ENABLE | QUAC100_CTRL_DMA_ENABLE));
    emu_destroy_device(dev);
    passed++;
    printf("test_mmio_write_ctrl: PASSED\n");
}

static void test_mmio_invalid_offset(void)
{
    struct quac100_device *dev = emu_create_device();

    /* Misaligned offset */
    uint32_t val = quac100_mmio_read32(dev, 0x03);
    assert(val == 0xFFFFFFFF);

    /* Beyond valid register range */
    val = quac100_mmio_read32(dev, 0x1000);
    assert(val == 0xFFFFFFFF);

    emu_destroy_device(dev);
    passed++;
    printf("test_mmio_invalid_offset: PASSED\n");
}

static void test_mmio_set_clear_bits(void)
{
    struct quac100_device *dev = emu_create_device();

    /* Start with known value */
    quac100_mmio_write32(dev, QUAC100_REG_CONTROL, 0);

    /* Set ENABLE bit */
    int ret = quac100_mmio_set_bits(dev, QUAC100_REG_CONTROL, QUAC100_CTRL_ENABLE);
    assert(ret == 0);
    uint32_t ctrl = quac100_mmio_read32(dev, QUAC100_REG_CONTROL);
    assert(ctrl == QUAC100_CTRL_ENABLE);

    /* Set DMA bit (ENABLE should remain) */
    ret = quac100_mmio_set_bits(dev, QUAC100_REG_CONTROL, QUAC100_CTRL_DMA_ENABLE);
    assert(ret == 0);
    ctrl = quac100_mmio_read32(dev, QUAC100_REG_CONTROL);
    assert(ctrl == (QUAC100_CTRL_ENABLE | QUAC100_CTRL_DMA_ENABLE));

    /* Clear ENABLE bit (DMA should remain) */
    ret = quac100_mmio_clear_bits(dev, QUAC100_REG_CONTROL, QUAC100_CTRL_ENABLE);
    assert(ret == 0);
    ctrl = quac100_mmio_read32(dev, QUAC100_REG_CONTROL);
    assert(ctrl == QUAC100_CTRL_DMA_ENABLE);

    emu_destroy_device(dev);
    passed++;
    printf("test_mmio_set_clear_bits: PASSED\n");
}

/* ===========================================================================
 * Tests — Command Submission
 * ===========================================================================
 */

static void test_cmd_submit_success(void)
{
    struct quac100_device *dev = emu_create_device();
    quac100_dma_init(dev);
    emu_reset_mocks();

    struct quac100_cmd cmd = {0};
    struct quac100_resp resp;
    cmd.type = QUAC100_CMD_NOP;

    int ret = quac100_submit_cmd(dev, &cmd, &resp);
    assert(ret == 0);
    assert(resp.status == QUAC100_RESP_OK);
    assert(mock_submit_count == 1);
    assert(dev->stats.commands == 1);
    assert(dev->stats.completions == 1);

    quac100_dma_cleanup(dev);
    emu_destroy_device(dev);
    passed++;
    printf("test_cmd_submit_success: PASSED\n");
}

static void test_cmd_submit_error(void)
{
    struct quac100_device *dev = emu_create_device();
    emu_reset_mocks();
    mock_submit_force_error = 1;

    struct quac100_cmd cmd = {0};
    struct quac100_resp resp;
    cmd.type = QUAC100_CMD_NOP;

    int ret = quac100_submit_cmd(dev, &cmd, &resp);
    assert(ret == -EIO);
    assert(resp.status == QUAC100_RESP_ERROR);
    assert(dev->stats.errors == 1);

    mock_submit_force_error = 0;
    emu_destroy_device(dev);
    passed++;
    printf("test_cmd_submit_error: PASSED\n");
}

static void test_cmd_type_keygen(void)
{
    struct quac100_device *dev = emu_create_device();
    quac100_dma_init(dev);
    emu_reset_mocks();

    struct quac100_cmd cmd = {0};
    struct quac100_resp resp;
    cmd.type = QUAC100_CMD_MLKEM_KEYGEN;
    cmd.flags = 768;
    cmd.output_len = 1184 + 2400;  /* pk + sk for ML-KEM-768 */

    int ret = quac100_submit_cmd(dev, &cmd, &resp);
    assert(ret == 0);
    assert(mock_last_cmd.type == QUAC100_CMD_MLKEM_KEYGEN);
    assert(mock_last_cmd.flags == 768);
    assert(mock_last_cmd.output_len == 1184 + 2400);

    quac100_dma_cleanup(dev);
    emu_destroy_device(dev);
    passed++;
    printf("test_cmd_type_keygen: PASSED\n");
}

static void test_cmd_type_sign(void)
{
    struct quac100_device *dev = emu_create_device();
    emu_reset_mocks();

    struct quac100_cmd cmd = {0};
    struct quac100_resp resp;
    cmd.type = QUAC100_CMD_MLDSA_SIGN;
    cmd.flags = MLDSA_65;

    int ret = quac100_submit_cmd(dev, &cmd, &resp);
    assert(ret == 0);
    assert(mock_last_cmd.type == QUAC100_CMD_MLDSA_SIGN);
    assert(mock_last_cmd.flags == (uint32_t)MLDSA_65);

    emu_destroy_device(dev);
    passed++;
    printf("test_cmd_type_sign: PASSED\n");
}

static void test_cmd_invalid_params(void)
{
    struct quac100_cmd cmd = {0};
    struct quac100_resp resp;

    assert(quac100_submit_cmd(NULL, &cmd, &resp) == -EINVAL);
    assert(quac100_submit_cmd((struct quac100_device *)1, NULL, &resp) == -EINVAL);
    assert(quac100_submit_cmd((struct quac100_device *)1, &cmd, NULL) == -EINVAL);

    passed++;
    printf("test_cmd_invalid_params: PASSED\n");
}

static void test_cmd_stats(void)
{
    struct quac100_device *dev = emu_create_device();
    emu_reset_mocks();

    struct quac100_cmd cmd = {0};
    struct quac100_resp resp;

    for (int i = 0; i < 5; i++)
        quac100_submit_cmd(dev, &cmd, &resp);

    assert(dev->stats.commands == 5);
    assert(dev->stats.completions == 5);
    assert(mock_submit_count == 5);

    emu_destroy_device(dev);
    passed++;
    printf("test_cmd_stats: PASSED\n");
}

/* ===========================================================================
 * Tests — ML-KEM
 * ===========================================================================
 */

static void test_mlkem_keygen_512(void)
{
    struct quac100_device *dev = emu_create_device();
    quac100_dma_init(dev);
    emu_reset_mocks();

    uint8_t pk[MLKEM_512_PUBLICKEYBYTES];
    uint8_t sk[MLKEM_512_SECRETKEYBYTES];

    int ret = quac100_mlkem_keygen(dev, 512, pk, sk);
    assert(ret == 0);
    assert(mock_last_cmd.type == QUAC100_CMD_MLKEM_KEYGEN);
    assert(mock_last_cmd.flags == 512);

    quac100_dma_cleanup(dev);
    emu_destroy_device(dev);
    passed++;
    printf("test_mlkem_keygen_512: PASSED\n");
}

static void test_mlkem_keygen_768(void)
{
    struct quac100_device *dev = emu_create_device();
    quac100_dma_init(dev);
    emu_reset_mocks();

    uint8_t pk[MLKEM_768_PUBLICKEYBYTES];
    uint8_t sk[MLKEM_768_SECRETKEYBYTES];

    int ret = quac100_mlkem_keygen(dev, 768, pk, sk);
    assert(ret == 0);
    assert(mock_last_cmd.type == QUAC100_CMD_MLKEM_KEYGEN);
    assert(mock_last_cmd.flags == 768);

    quac100_dma_cleanup(dev);
    emu_destroy_device(dev);
    passed++;
    printf("test_mlkem_keygen_768: PASSED\n");
}

static void test_mlkem_keygen_1024(void)
{
    struct quac100_device *dev = emu_create_device();
    quac100_dma_init(dev);
    emu_reset_mocks();

    uint8_t pk[MLKEM_1024_PUBLICKEYBYTES];
    uint8_t sk[MLKEM_1024_SECRETKEYBYTES];

    int ret = quac100_mlkem_keygen(dev, 1024, pk, sk);
    assert(ret == 0);
    assert(mock_last_cmd.type == QUAC100_CMD_MLKEM_KEYGEN);
    assert(mock_last_cmd.flags == 1024);

    quac100_dma_cleanup(dev);
    emu_destroy_device(dev);
    passed++;
    printf("test_mlkem_keygen_1024: PASSED\n");
}

static void test_mlkem_encaps(void)
{
    struct quac100_device *dev = emu_create_device();
    quac100_dma_init(dev);
    emu_reset_mocks();

    uint8_t pk[MLKEM_768_PUBLICKEYBYTES];
    uint8_t ct[MLKEM_768_CIPHERTEXTBYTES];
    uint8_t ss[MLKEM_SHARED_SECRET_SIZE];
    memset(pk, 0xAA, sizeof(pk));

    int ret = quac100_mlkem_encaps(dev, 768, pk, ct, ss);
    assert(ret == 0);
    assert(mock_last_cmd.type == QUAC100_CMD_MLKEM_ENCAPS);
    assert(mock_last_cmd.flags == 768);

    quac100_dma_cleanup(dev);
    emu_destroy_device(dev);
    passed++;
    printf("test_mlkem_encaps: PASSED\n");
}

static void test_mlkem_decaps(void)
{
    struct quac100_device *dev = emu_create_device();
    quac100_dma_init(dev);
    emu_reset_mocks();

    uint8_t sk[MLKEM_768_SECRETKEYBYTES];
    uint8_t ct[MLKEM_768_CIPHERTEXTBYTES];
    uint8_t ss[MLKEM_SHARED_SECRET_SIZE];
    memset(sk, 0xBB, sizeof(sk));
    memset(ct, 0xCC, sizeof(ct));

    int ret = quac100_mlkem_decaps(dev, 768, sk, ct, ss);
    assert(ret == 0);
    assert(mock_last_cmd.type == QUAC100_CMD_MLKEM_DECAPS);
    assert(mock_last_cmd.flags == 768);

    quac100_dma_cleanup(dev);
    emu_destroy_device(dev);
    passed++;
    printf("test_mlkem_decaps: PASSED\n");
}

static void test_mlkem_invalid_variant(void)
{
    struct quac100_device *dev = emu_create_device();
    quac100_dma_init(dev);

    uint8_t pk[16], sk[16];
    int ret = quac100_mlkem_keygen(dev, 999, pk, sk);
    assert(ret == -EINVAL);

    /* NULL pointers */
    ret = quac100_mlkem_keygen(dev, 768, NULL, sk);
    assert(ret == -EINVAL);
    ret = quac100_mlkem_keygen(dev, 768, pk, NULL);
    assert(ret == -EINVAL);
    ret = quac100_mlkem_keygen(NULL, 768, pk, sk);
    assert(ret == -EINVAL);

    quac100_dma_cleanup(dev);
    emu_destroy_device(dev);
    passed++;
    printf("test_mlkem_invalid_variant: PASSED\n");
}

/* ===========================================================================
 * Tests — ML-DSA
 * ===========================================================================
 */

static void test_mldsa_keygen_65(void)
{
    struct quac100_device *dev = emu_create_device();
    quac100_dma_init(dev);
    emu_reset_mocks();

    uint8_t pk[MLDSA_65_PUBLICKEYBYTES];
    uint8_t sk[MLDSA_65_SECRETKEYBYTES];

    int ret = quac100_mldsa_keygen(dev, MLDSA_65, pk, sk);
    assert(ret == 0);
    assert(mock_last_cmd.type == QUAC100_CMD_MLDSA_KEYGEN);
    assert(mock_last_cmd.flags == (uint32_t)MLDSA_65);

    quac100_dma_cleanup(dev);
    emu_destroy_device(dev);
    passed++;
    printf("test_mldsa_keygen_65: PASSED\n");
}

static void test_mldsa_sign(void)
{
    struct quac100_device *dev = emu_create_device();
    quac100_dma_init(dev);
    emu_reset_mocks();

    uint8_t sk[MLDSA_65_SECRETKEYBYTES];
    uint8_t sig[MLDSA_65_SIGNATUREBYTES];
    size_t sig_len = sizeof(sig);
    const char *msg = "test message for signing";

    memset(sk, 0xDD, sizeof(sk));

    int ret = quac100_mldsa_sign(dev, MLDSA_65, sk, msg, strlen(msg),
                                  sig, &sig_len);
    assert(ret == 0);
    assert(mock_last_cmd.type == QUAC100_CMD_MLDSA_SIGN);
    assert(sig_len == MLDSA_65_SIGNATUREBYTES);

    quac100_dma_cleanup(dev);
    emu_destroy_device(dev);
    passed++;
    printf("test_mldsa_sign: PASSED\n");
}

static void test_mldsa_verify(void)
{
    struct quac100_device *dev = emu_create_device();
    quac100_dma_init(dev);
    emu_reset_mocks();

    uint8_t pk[MLDSA_65_PUBLICKEYBYTES];
    uint8_t sig[MLDSA_65_SIGNATUREBYTES];
    const char *msg = "test message for verification";

    memset(pk, 0xEE, sizeof(pk));
    memset(sig, 0xFF, sizeof(sig));

    int ret = quac100_mldsa_verify(dev, MLDSA_65, pk, msg, strlen(msg),
                                    sig, MLDSA_65_SIGNATUREBYTES);
    assert(ret == 0);
    assert(mock_last_cmd.type == QUAC100_CMD_MLDSA_VERIFY);

    quac100_dma_cleanup(dev);
    emu_destroy_device(dev);
    passed++;
    printf("test_mldsa_verify: PASSED\n");
}

static void test_mldsa_invalid_variant(void)
{
    struct quac100_device *dev = emu_create_device();
    quac100_dma_init(dev);

    uint8_t pk[16], sk[16];
    int ret = quac100_mldsa_keygen(dev, 99, pk, sk);
    assert(ret == -EINVAL);

    ret = quac100_mldsa_keygen(dev, MLDSA_65, NULL, sk);
    assert(ret == -EINVAL);
    ret = quac100_mldsa_keygen(NULL, MLDSA_65, pk, sk);
    assert(ret == -EINVAL);

    quac100_dma_cleanup(dev);
    emu_destroy_device(dev);
    passed++;
    printf("test_mldsa_invalid_variant: PASSED\n");
}

/* ===========================================================================
 * Tests — Integration
 * ===========================================================================
 */

static void test_full_init_sequence(void)
{
    struct quac100_device *dev = emu_create_device();
    assert(dev != NULL);
    assert(dev->ready == true);
    assert(dev->fw_loaded == true);
    assert(dev->version == 0x00010000);
    assert(dev->capabilities != 0);

    /* Init DMA */
    int ret = quac100_dma_init(dev);
    assert(ret == 0);

    /* Verify MMIO access works */
    uint32_t status = quac100_mmio_read32(dev, QUAC100_REG_STATUS);
    assert(status & QUAC100_STATUS_READY);

    /* Verify QRNG is available */
    assert(quac100_qrng_available(dev) == true);

    quac100_dma_cleanup(dev);
    emu_destroy_device(dev);
    passed++;
    printf("test_full_init_sequence: PASSED\n");
}

static void test_qrng_read(void)
{
    struct quac100_device *dev = emu_create_device();

    uint8_t buf[64];
    memset(buf, 0, sizeof(buf));

    int ret = quac100_qrng_read(dev, buf, sizeof(buf));
    assert(ret == 0);
    assert(dev->stats.qrng_bytes == 64);

    /* Verify buffer was filled (not all zeros) */
    int nonzero = 0;
    for (int i = 0; i < 64; i++)
        if (buf[i] != 0) nonzero++;
    assert(nonzero > 0);

    /* NULL checks */
    assert(quac100_qrng_read(NULL, buf, 64) == -EINVAL);
    assert(quac100_qrng_read(dev, NULL, 64) == -EINVAL);
    assert(quac100_qrng_read(dev, buf, 0) == -EINVAL);

    emu_destroy_device(dev);
    passed++;
    printf("test_qrng_read: PASSED\n");
}

/* ===========================================================================
 * Main
 * ===========================================================================
 */

int main(void)
{
    printf("=== QUAC100 PQC Accelerator Tests ===\n");

    /* DMA Pool */
    test_dma_init();
    test_dma_alloc_free();
    test_dma_exhaust_pool();
    test_dma_too_large();
    test_dma_copy_to_from();
    test_dma_cleanup();

    /* MMIO Registers */
    test_mmio_read_version();
    test_mmio_status_ready();
    test_mmio_caps();
    test_mmio_write_ctrl();
    test_mmio_invalid_offset();
    test_mmio_set_clear_bits();

    /* Command Submission */
    test_cmd_submit_success();
    test_cmd_submit_error();
    test_cmd_type_keygen();
    test_cmd_type_sign();
    test_cmd_invalid_params();
    test_cmd_stats();

    /* ML-KEM */
    test_mlkem_keygen_512();
    test_mlkem_keygen_768();
    test_mlkem_keygen_1024();
    test_mlkem_encaps();
    test_mlkem_decaps();
    test_mlkem_invalid_variant();

    /* ML-DSA */
    test_mldsa_keygen_65();
    test_mldsa_sign();
    test_mldsa_verify();
    test_mldsa_invalid_variant();

    /* Integration */
    test_full_init_sequence();
    test_qrng_read();

    printf("\nQUAC100: %d/%d PASSED\n", passed, passed);
    return 0;
}
