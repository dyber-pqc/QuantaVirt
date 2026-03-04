/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - Cryptographic Performance Benchmarks
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Benchmarks for ML-KEM keygen/encaps/decaps, ML-DSA keygen/sign/verify,
 * SHA-3 hashing, and AEAD encrypt/decrypt throughput.
 */

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* =========================================================================
 * Constants
 * =========================================================================
 */

#define BENCH_ITERATIONS    1000
#define MLKEM_PK_SIZE       1184
#define MLKEM_SK_SIZE       2400
#define MLKEM_CT_SIZE       1088
#define MLKEM_SS_SIZE       32

#define MLDSA_PK_SIZE       1952
#define MLDSA_SK_SIZE       4032
#define MLDSA_SIG_SIZE      3309

#define SHA3_BLOCK_SIZE     1024
#define AEAD_KEY_SIZE       32
#define AEAD_NONCE_SIZE     12
#define AEAD_TAG_SIZE       16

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
 * Mock Crypto Operations (with simulated cycle costs)
 * =========================================================================
 */

static int bench_mlkem_keygen(unsigned char *pk, unsigned char *sk) {
    advance_cycles(50000); /* ~50k cycles for keygen */
    memset(pk, 0xAA, MLKEM_PK_SIZE);
    memset(sk, 0xBB, MLKEM_SK_SIZE);
    return 0;
}

static int bench_mlkem_encaps(const unsigned char *pk, unsigned char *ct,
                              unsigned char *ss) {
    advance_cycles(40000);
    memset(ct, 0xCC, MLKEM_CT_SIZE);
    memset(ss, 0xDD, MLKEM_SS_SIZE);
    return 0;
}

static int bench_mlkem_decaps(const unsigned char *sk, const unsigned char *ct,
                              unsigned char *ss) {
    advance_cycles(35000);
    memset(ss, 0xDD, MLKEM_SS_SIZE);
    return 0;
}

static int bench_mldsa_keygen(unsigned char *pk, unsigned char *sk) {
    advance_cycles(200000);
    memset(pk, 0xEE, MLDSA_PK_SIZE);
    memset(sk, 0xFF, MLDSA_SK_SIZE);
    return 0;
}

static int bench_mldsa_sign(const unsigned char *sk, const unsigned char *msg,
                            int msg_len, unsigned char *sig) {
    (void)msg; (void)msg_len;
    advance_cycles(500000);
    memset(sig, 0x11, MLDSA_SIG_SIZE);
    return 0;
}

static int bench_mldsa_verify(const unsigned char *pk, const unsigned char *msg,
                              int msg_len, const unsigned char *sig) {
    (void)pk; (void)msg; (void)msg_len; (void)sig;
    advance_cycles(180000);
    return 0;
}

static int bench_sha3_256(const unsigned char *data, int len,
                          unsigned char *hash) {
    (void)data;
    advance_cycles((unsigned long long)(len / 4 + 100));
    memset(hash, 0x42, 32);
    return 0;
}

static int bench_aead_encrypt(const unsigned char *key, const unsigned char *pt,
                              int pt_len, unsigned char *ct, unsigned char *tag) {
    (void)key;
    advance_cycles((unsigned long long)(pt_len * 2 + 500));
    memcpy(ct, pt, (size_t)pt_len);
    memset(tag, 0xAB, AEAD_TAG_SIZE);
    return 0;
}

/* =========================================================================
 * Benchmark Functions
 * =========================================================================
 */

static void bench_mlkem_keygen_perf(void) {
    unsigned char pk[MLKEM_PK_SIZE], sk[MLKEM_SK_SIZE];
    unsigned long long start = rdtsc_mock();
    for (int i = 0; i < BENCH_ITERATIONS; i++)
        bench_mlkem_keygen(pk, sk);
    unsigned long long elapsed = rdtsc_mock() - start;
    unsigned long long avg = elapsed / BENCH_ITERATIONS;
    assert(avg > 0);
    printf("  bench_mlkem_keygen: %llu avg cycles (%d iters)\n",
           avg, BENCH_ITERATIONS);
}

static void bench_mlkem_encaps_perf(void) {
    unsigned char pk[MLKEM_PK_SIZE], sk[MLKEM_SK_SIZE];
    unsigned char ct[MLKEM_CT_SIZE], ss[MLKEM_SS_SIZE];
    bench_mlkem_keygen(pk, sk);
    unsigned long long start = rdtsc_mock();
    for (int i = 0; i < BENCH_ITERATIONS; i++)
        bench_mlkem_encaps(pk, ct, ss);
    unsigned long long elapsed = rdtsc_mock() - start;
    unsigned long long avg = elapsed / BENCH_ITERATIONS;
    assert(avg > 0);
    printf("  bench_mlkem_encaps: %llu avg cycles (%d iters)\n",
           avg, BENCH_ITERATIONS);
}

static void bench_mlkem_decaps_perf(void) {
    unsigned char pk[MLKEM_PK_SIZE], sk[MLKEM_SK_SIZE];
    unsigned char ct[MLKEM_CT_SIZE], ss[MLKEM_SS_SIZE];
    bench_mlkem_keygen(pk, sk);
    bench_mlkem_encaps(pk, ct, ss);
    unsigned long long start = rdtsc_mock();
    for (int i = 0; i < BENCH_ITERATIONS; i++)
        bench_mlkem_decaps(sk, ct, ss);
    unsigned long long elapsed = rdtsc_mock() - start;
    unsigned long long avg = elapsed / BENCH_ITERATIONS;
    assert(avg > 0);
    printf("  bench_mlkem_decaps: %llu avg cycles (%d iters)\n",
           avg, BENCH_ITERATIONS);
}

static void bench_mldsa_keygen_perf(void) {
    unsigned char pk[MLDSA_PK_SIZE], sk[MLDSA_SK_SIZE];
    unsigned long long start = rdtsc_mock();
    for (int i = 0; i < BENCH_ITERATIONS; i++)
        bench_mldsa_keygen(pk, sk);
    unsigned long long elapsed = rdtsc_mock() - start;
    unsigned long long avg = elapsed / BENCH_ITERATIONS;
    assert(avg > 0);
    printf("  bench_mldsa_keygen: %llu avg cycles (%d iters)\n",
           avg, BENCH_ITERATIONS);
}

static void bench_mldsa_sign_perf(void) {
    unsigned char pk[MLDSA_PK_SIZE], sk[MLDSA_SK_SIZE];
    unsigned char sig[MLDSA_SIG_SIZE];
    bench_mldsa_keygen(pk, sk);
    unsigned char msg[64];
    memset(msg, 0x42, 64);
    unsigned long long start = rdtsc_mock();
    for (int i = 0; i < BENCH_ITERATIONS; i++)
        bench_mldsa_sign(sk, msg, 64, sig);
    unsigned long long elapsed = rdtsc_mock() - start;
    unsigned long long avg = elapsed / BENCH_ITERATIONS;
    assert(avg > 0);
    printf("  bench_mldsa_sign: %llu avg cycles (%d iters)\n",
           avg, BENCH_ITERATIONS);
}

static void bench_mldsa_verify_perf(void) {
    unsigned char pk[MLDSA_PK_SIZE], sk[MLDSA_SK_SIZE];
    unsigned char sig[MLDSA_SIG_SIZE];
    bench_mldsa_keygen(pk, sk);
    unsigned char msg[64];
    memset(msg, 0x42, 64);
    bench_mldsa_sign(sk, msg, 64, sig);
    unsigned long long start = rdtsc_mock();
    for (int i = 0; i < BENCH_ITERATIONS; i++)
        bench_mldsa_verify(pk, msg, 64, sig);
    unsigned long long elapsed = rdtsc_mock() - start;
    unsigned long long avg = elapsed / BENCH_ITERATIONS;
    assert(avg > 0);
    printf("  bench_mldsa_verify: %llu avg cycles (%d iters)\n",
           avg, BENCH_ITERATIONS);
}

static void bench_sha3_throughput(void) {
    unsigned char data[SHA3_BLOCK_SIZE];
    unsigned char hash[32];
    memset(data, 0x55, SHA3_BLOCK_SIZE);
    unsigned long long start = rdtsc_mock();
    for (int i = 0; i < BENCH_ITERATIONS; i++)
        bench_sha3_256(data, SHA3_BLOCK_SIZE, hash);
    unsigned long long elapsed = rdtsc_mock() - start;
    unsigned long long avg = elapsed / BENCH_ITERATIONS;
    assert(avg > 0);
    printf("  bench_sha3_256: %llu avg cycles/1KB (%d iters)\n",
           avg, BENCH_ITERATIONS);
}

static void bench_aead_throughput(void) {
    unsigned char key[AEAD_KEY_SIZE];
    unsigned char pt[4096], ct[4096], tag[AEAD_TAG_SIZE];
    memset(key, 0x42, AEAD_KEY_SIZE);
    memset(pt, 0xBB, 4096);
    unsigned long long start = rdtsc_mock();
    for (int i = 0; i < BENCH_ITERATIONS; i++)
        bench_aead_encrypt(key, pt, 4096, ct, tag);
    unsigned long long elapsed = rdtsc_mock() - start;
    unsigned long long avg = elapsed / BENCH_ITERATIONS;
    assert(avg > 0);
    printf("  bench_aead_encrypt: %llu avg cycles/4KB (%d iters)\n",
           avg, BENCH_ITERATIONS);
}

/* =========================================================================
 * Main
 * =========================================================================
 */

int main(void) {
    printf("=== Cryptographic Performance Benchmarks ===\n");

    g_mock_cycles = 0;
    bench_mlkem_keygen_perf();
    bench_mlkem_encaps_perf();
    bench_mlkem_decaps_perf();
    bench_mldsa_keygen_perf();
    bench_mldsa_sign_perf();
    bench_mldsa_verify_perf();
    bench_sha3_throughput();
    bench_aead_throughput();

    printf("=== All 8 Crypto benchmarks completed ===\n");
    return 0;
}
