/* ===========================================================================
 * QuantaVirt Hypervisor - PQC Tunnel Boot Tests
 * File: boot/common/pqc_tunnel_test.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Boot-time validation of the PQC-encrypted migration tunnel.
 *
 * Strategy:
 *   1. Test ML-KEM-1024 roundtrip using deterministic variant-specific
 *      functions (mlkem_1024_keypair / encaps / decaps) — no QRNG needed.
 *   2. Manually construct a tunnel context with pre-derived keys and
 *      small buffers (skip pqc_tunnel_create which uses the unimplemented
 *      generic mlkem_keypair_generate dispatch function).
 *   3. Validate tunnel send (frame construction + AES-256-GCM encryption),
 *      rekey, statistics, and secure destruction.
 *
 * The mock transport captures encrypted frames in a buffer for inspection.
 * ===========================================================================
 */

#include <boot/pqc_tunnel_test.h>
#include <boot/types.h>
#include <boot/print.h>
#include <boot/heap.h>

#include <string.h>

/* Include tunnel types and API */
#include <transport/pqc_tunnel.h>

/* ML-KEM-1024 deterministic variant-specific functions */
extern int mlkem_1024_keypair(uint8_t pk[MLKEM_1024_PUBLICKEYBYTES],
                               uint8_t sk[MLKEM_1024_SECRETKEYBYTES],
                               const uint8_t entropy[64]);
extern int mlkem_1024_encaps(uint8_t ct[MLKEM_1024_CIPHERTEXTBYTES],
                              uint8_t ss[MLKEM_SSBYTES],
                              const uint8_t pk[MLKEM_1024_PUBLICKEYBYTES],
                              const uint8_t entropy[32]);
extern int mlkem_1024_decaps(uint8_t ss[MLKEM_SSBYTES],
                              const uint8_t ct[MLKEM_1024_CIPHERTEXTBYTES],
                              const uint8_t sk[MLKEM_1024_SECRETKEYBYTES]);

/* ===========================================================================
 * Test Helpers
 * ===========================================================================
 */

static int g_tests_passed;
static int g_tests_failed;

#define TEST_ASSERT(cond, msg) do { \
    if (!(cond)) { \
        kprintf("  FAIL: %s\n", msg); \
        g_tests_failed++; \
        return; \
    } \
} while (0)

#define TEST_ASSERT_EQ(actual, expected, msg) do { \
    if ((actual) != (expected)) { \
        kprintf("  FAIL: %s (got %lld, expected %lld)\n", \
                msg, (long long)(actual), (long long)(expected)); \
        g_tests_failed++; \
        return; \
    } \
} while (0)

#define TEST_PASS(name) do { \
    kprintf("  PASS: %s\n", name); \
    g_tests_passed++; \
} while (0)

/* ===========================================================================
 * Mock Transport
 *
 * Simple buffer transport for data-phase testing.
 * No handshake phase needed since we construct the tunnel manually.
 * ===========================================================================
 */

#define MOCK_DATA_BUF_SIZE  8192

typedef struct {
    uint8_t     data_buf[MOCK_DATA_BUF_SIZE];
    uint32_t    data_write_pos;
    uint32_t    data_read_pos;
    uint32_t    send_calls;
    uint32_t    recv_calls;
} mock_transport_t;

static mock_transport_t g_mock;

static int mock_send(void *ctx, const void *buf, size_t len)
{
    mock_transport_t *mt = (mock_transport_t *)ctx;
    if (!mt)
        return -1;

    mt->send_calls++;

    if (mt->data_write_pos + len > MOCK_DATA_BUF_SIZE)
        return -1;
    memcpy(mt->data_buf + mt->data_write_pos, buf, len);
    mt->data_write_pos += (uint32_t)len;
    return 0;
}

static int mock_recv(void *ctx, void *buf, size_t len)
{
    mock_transport_t *mt = (mock_transport_t *)ctx;
    if (!mt)
        return -1;

    mt->recv_calls++;

    if (mt->data_read_pos + len > mt->data_write_pos)
        return -1;
    memcpy(buf, mt->data_buf + mt->data_read_pos, len);
    mt->data_read_pos += (uint32_t)len;
    return 0;
}

static void mock_close(void *ctx)
{
    (void)ctx;
}

static void mock_reset(void)
{
    memset(&g_mock, 0, sizeof(g_mock));
}

/* ===========================================================================
 * Test 1: ML-KEM-1024 Handshake (Deterministic)
 *
 * Validates keygen + encaps + decaps roundtrip using explicit entropy
 * (no QRNG needed). This proves the crypto layer works for ML-KEM-1024.
 * ===========================================================================
 */
static void test_mlkem_1024_handshake(void)
{
    uint8_t pk[MLKEM_1024_PUBLICKEYBYTES];
    uint8_t sk[MLKEM_1024_SECRETKEYBYTES];
    uint8_t ct[MLKEM_1024_CIPHERTEXTBYTES];
    uint8_t ss_enc[MLKEM_SSBYTES];
    uint8_t ss_dec[MLKEM_SSBYTES];
    uint8_t keygen_seed[64];
    uint8_t encaps_entropy[32];
    int ret;

    /* Fixed entropy for deterministic testing */
    for (int i = 0; i < 64; i++)
        keygen_seed[i] = (uint8_t)(0x42 ^ i);
    for (int i = 0; i < 32; i++)
        encaps_entropy[i] = (uint8_t)(0x43 ^ i);

    /* Keygen */
    ret = mlkem_1024_keypair(pk, sk, keygen_seed);
    TEST_ASSERT_EQ(ret, 0, "ML-KEM-1024 keygen failed");

    /* Encapsulate */
    ret = mlkem_1024_encaps(ct, ss_enc, pk, encaps_entropy);
    TEST_ASSERT_EQ(ret, 0, "ML-KEM-1024 encaps failed");

    /* Decapsulate */
    ret = mlkem_1024_decaps(ss_dec, ct, sk);
    TEST_ASSERT_EQ(ret, 0, "ML-KEM-1024 decaps failed");

    /* Shared secrets must match */
    TEST_ASSERT(memcmp(ss_enc, ss_dec, MLKEM_SSBYTES) == 0,
                "shared secrets don't match");

    TEST_PASS("ML-KEM-1024 handshake (deterministic)");
}

/* ===========================================================================
 * Test 2: Manual Tunnel Construction
 *
 * Constructs a tunnel context directly, bypassing pqc_tunnel_create()
 * (which uses the unimplemented generic mlkem_keypair_generate).
 * Uses fixed test keys — the purpose is to exercise tunnel framing,
 * encryption, rekey, and stats, not to re-test ML-KEM.
 * ===========================================================================
 */

static pqc_tunnel_ctx_t *g_tunnel;  /* Shared across subsequent tests */

/* Small buffer size for boot environment (not the 4MB production size) */
#define TEST_BUF_SIZE   4096

static void test_tunnel_setup(void)
{
    mock_reset();

    g_tunnel = kzalloc(sizeof(pqc_tunnel_ctx_t));
    TEST_ASSERT(g_tunnel != NULL, "tunnel context alloc failed");

    /* Transport vtable */
    g_tunnel->transport.send = mock_send;
    g_tunnel->transport.recv = mock_recv;
    g_tunnel->transport.close = mock_close;
    g_tunnel->transport.ctx = &g_mock;
    g_tunnel->is_initiator = true;
    g_tunnel->mlkem_variant = MLKEM_1024;

    /* Allocate small send/recv buffers */
    g_tunnel->buf_size = TEST_BUF_SIZE;
    g_tunnel->send_buf = kzalloc(TEST_BUF_SIZE);
    g_tunnel->recv_buf = kzalloc(TEST_BUF_SIZE);
    TEST_ASSERT(g_tunnel->send_buf != NULL, "send_buf alloc failed");
    TEST_ASSERT(g_tunnel->recv_buf != NULL, "recv_buf alloc failed");

    /* Fixed test keys (deterministic, for testing framing/encryption) */
    for (int i = 0; i < PQC_TUNNEL_KEY_SIZE; i++) {
        g_tunnel->keys.send_key[i] = (uint8_t)(0xAA ^ i);
        g_tunnel->keys.recv_key[i] = (uint8_t)(0xBB ^ i);
    }
    g_tunnel->keys.send_seq = 0;
    g_tunnel->keys.recv_seq = 0;
    g_tunnel->keys.epoch = 0;
    g_tunnel->keys.bytes_encrypted = 0;
    g_tunnel->keys.frames_encrypted = 0;

    g_tunnel->initialized = true;
    g_tunnel->established = true;

    TEST_PASS("tunnel setup (manual construction)");
}

/* ===========================================================================
 * Test 3: Tunnel State
 * ===========================================================================
 */
static void test_tunnel_state(void)
{
    if (!g_tunnel) { g_tests_failed++; return; }

    TEST_ASSERT_EQ(pqc_tunnel_is_ready(g_tunnel), true,
                   "tunnel should be ready");
    TEST_ASSERT_EQ(pqc_tunnel_get_epoch(g_tunnel), 0,
                   "initial epoch should be 0");

    TEST_PASS("tunnel state (ready, epoch=0)");
}

/* ===========================================================================
 * Test 4: Send Encryption
 * ===========================================================================
 */
static void test_send_encryption(void)
{
    int ret;
    if (!g_tunnel) { g_tests_failed++; return; }

    /* Reset data buffer */
    g_mock.data_write_pos = 0;
    g_mock.data_read_pos = 0;

    /* Send a test message */
    const char *msg = "HELLO PQC TUNNEL";
    ret = pqc_tunnel_send(g_tunnel, msg, strlen(msg));
    TEST_ASSERT_EQ(ret, 0, "send failed");

    /* Verify data was written to mock buffer */
    TEST_ASSERT(g_mock.data_write_pos > 0,
                "no data written to transport");

    /* Frame = header + ciphertext (same length as plaintext for CTR mode) */
    uint32_t expected_size = (uint32_t)(sizeof(pqc_tunnel_frame_hdr_t) +
                                        strlen(msg));
    TEST_ASSERT_EQ(g_mock.data_write_pos, expected_size,
                   "frame size mismatch");

    TEST_PASS("send encryption");
}

/* ===========================================================================
 * Test 5: Frame Header Validation
 * ===========================================================================
 */
static void test_frame_header(void)
{
    if (!g_tunnel || g_mock.data_write_pos == 0) {
        g_tests_failed++;
        return;
    }

    /* Parse the frame header from mock buffer */
    pqc_tunnel_frame_hdr_t *hdr =
        (pqc_tunnel_frame_hdr_t *)g_mock.data_buf;

    TEST_ASSERT_EQ(hdr->magic, PQC_TUNNEL_MAGIC,
                   "frame magic mismatch");
    TEST_ASSERT_EQ(hdr->version, PQC_TUNNEL_VERSION,
                   "frame version mismatch");
    TEST_ASSERT_EQ(hdr->key_epoch, 0,
                   "frame epoch should be 0");
    TEST_ASSERT_EQ(hdr->sequence, 0,
                   "first frame sequence should be 0");
    TEST_ASSERT_EQ(hdr->payload_len, 16,
                   "payload len should match 'HELLO PQC TUNNEL'");
    TEST_ASSERT(hdr->flags & PQC_TUNNEL_FLAG_ENCRYPTED,
                "encrypted flag should be set");

    TEST_PASS("frame header validation");
}

/* ===========================================================================
 * Test 6: Key Rotation (Rekey)
 * ===========================================================================
 */
static void test_rekey(void)
{
    int ret;
    if (!g_tunnel) { g_tests_failed++; return; }

    TEST_ASSERT_EQ(pqc_tunnel_get_epoch(g_tunnel), 0,
                   "pre-rekey epoch should be 0");

    ret = pqc_tunnel_rekey(g_tunnel);
    TEST_ASSERT_EQ(ret, 0, "rekey failed");

    TEST_ASSERT_EQ(pqc_tunnel_get_epoch(g_tunnel), 1,
                   "post-rekey epoch should be 1");

    TEST_PASS("key rotation (rekey)");
}

/* ===========================================================================
 * Test 7: Send After Rekey
 * ===========================================================================
 */
static void test_send_after_rekey(void)
{
    int ret;
    if (!g_tunnel) { g_tests_failed++; return; }

    /* Reset data buffer */
    g_mock.data_write_pos = 0;
    g_mock.data_read_pos = 0;

    const char *msg = "AFTER REKEY";
    ret = pqc_tunnel_send(g_tunnel, msg, strlen(msg));
    TEST_ASSERT_EQ(ret, 0, "send after rekey failed");

    /* Verify new epoch in frame header */
    pqc_tunnel_frame_hdr_t *hdr =
        (pqc_tunnel_frame_hdr_t *)g_mock.data_buf;
    TEST_ASSERT_EQ(hdr->key_epoch, 1,
                   "frame should use epoch 1");
    TEST_ASSERT_EQ(hdr->sequence, 0,
                   "sequence should reset to 0 after rekey");
    TEST_ASSERT_EQ(hdr->payload_len, (uint32_t)strlen(msg),
                   "payload len mismatch");

    TEST_PASS("send after rekey");
}

/* ===========================================================================
 * Test 8: Statistics Tracking
 * ===========================================================================
 */
static void test_statistics(void)
{
    pqc_tunnel_stats_t stats;
    int ret;
    if (!g_tunnel) { g_tests_failed++; return; }

    ret = pqc_tunnel_get_stats(g_tunnel, &stats);
    TEST_ASSERT_EQ(ret, 0, "get_stats failed");

    /* We sent 2 frames total (one before rekey, one after) */
    TEST_ASSERT_EQ(stats.frames_sent, 2, "should have 2 frames sent");
    TEST_ASSERT(stats.bytes_plaintext_sent > 0,
                "plaintext bytes should be > 0");
    TEST_ASSERT(stats.bytes_ciphertext_sent > 0,
                "ciphertext bytes should be > 0");
    TEST_ASSERT_EQ(stats.rekeys_performed, 1,
                   "should have 1 rekey");
    TEST_ASSERT_EQ(stats.integrity_failures, 0,
                   "should have 0 integrity failures");
    TEST_ASSERT_EQ(stats.errors, 0, "should have 0 errors");

    /* Ciphertext includes frame headers, so must exceed plaintext */
    TEST_ASSERT(stats.bytes_ciphertext_sent > stats.bytes_plaintext_sent,
                "ciphertext should exceed plaintext (headers)");

    TEST_PASS("statistics tracking");
}

/* ===========================================================================
 * Test 9: Tunnel Destruction
 * ===========================================================================
 */
static void test_tunnel_destroy(void)
{
    if (!g_tunnel) { g_tests_failed++; return; }

    pqc_tunnel_destroy(g_tunnel);
    g_tunnel = NULL;

    /* Verify null handling */
    TEST_ASSERT_EQ(pqc_tunnel_is_ready(NULL), false,
                   "is_ready(NULL) should be false");
    TEST_ASSERT_EQ(pqc_tunnel_get_epoch(NULL), 0,
                   "get_epoch(NULL) should be 0");

    TEST_PASS("tunnel destruction");
}

/* ===========================================================================
 * Public Entry Point
 * ===========================================================================
 */

int pqc_tunnel_test(void)
{
    g_tests_passed = 0;
    g_tests_failed = 0;
    g_tunnel = NULL;

    kprintf("\n=== PQC Tunnel Tests ===\n");

    test_mlkem_1024_handshake();
    test_tunnel_setup();
    test_tunnel_state();
    test_send_encryption();
    test_frame_header();
    test_rekey();
    test_send_after_rekey();
    test_statistics();
    test_tunnel_destroy();

    kprintf("\n[PQC_TUNNEL] Results: %d/%d PASSED",
            g_tests_passed, g_tests_passed + g_tests_failed);
    if (g_tests_failed > 0)
        kprintf(" (%d FAILED)", g_tests_failed);
    kprintf("\n");

    return g_tests_failed;
}
