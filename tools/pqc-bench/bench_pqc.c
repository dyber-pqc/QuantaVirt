/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
 *
 * QuantaVirt - PQC benchmark (host)
 *
 * Times the in-tree ML-KEM-768, ML-DSA-65 and SHA3-512 code (the same
 * sources the hypervisor links) on the host CPU. Reports the median and
 * 99th percentile per operation in nanoseconds and, on x86, TSC cycles.
 *
 *   bench-pqc [--iterations N] [--json]
 *
 * This replaces tests/performance/bench_crypto.c, which reported fixed,
 * made-up cycle counts. Numbers are for the in-tree implementation only;
 * they will change when it is replaced by a vetted one.
 */
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define MLKEM_768_PK 1184
#define MLKEM_768_SK 2400
#define MLKEM_768_CT 1088
#define MLDSA_65_PK  1952
#define MLDSA_65_SK  4032
#define MLDSA_65_SIG 3309

int mlkem_768_keypair(uint8_t *pk, uint8_t *sk, const uint8_t entropy[64]);
int mlkem_768_encaps(uint8_t *ct, uint8_t ss[32], const uint8_t *pk, const uint8_t entropy[32]);
int mlkem_768_decaps(uint8_t ss[32], const uint8_t *ct, const uint8_t *sk);
int mldsa_65_keypair(uint8_t *pk, uint8_t *sk, const uint8_t seed[32]);
int mldsa_65_sign(uint8_t *sig, size_t *siglen, const uint8_t *m, size_t mlen, const uint8_t *sk);
int mldsa_65_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk);
void sha3_512(const uint8_t *input, size_t len, uint8_t *output);

static uint64_t now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static uint64_t cycles(void)
{
#if defined(__x86_64__) || defined(__i386__)
    uint32_t lo, hi;
    __asm__ volatile("lfence; rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
#else
    return 0;
#endif
}

static int cmp_u64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return x < y ? -1 : x > y;
}

typedef struct {
    const char *name;
    uint64_t ns_median, ns_p99, cyc_median;
    double ops_per_sec;
} result_t;

static void fill(uint8_t *p, size_t n, uint32_t seed)
{
    for (size_t i = 0; i < n; i++) {
        seed = seed * 1103515245u + 12345u;
        p[i] = (uint8_t)(seed >> 16);
    }
}

/* Each benchmark body runs one operation for iteration i. */
typedef int (*op_fn)(int i);

static uint8_t kem_pk[MLKEM_768_PK], kem_sk[MLKEM_768_SK], kem_ct[MLKEM_768_CT];
static uint8_t kem_ss[32], kem_ss2[32], ent[64];
static uint8_t dsa_pk[MLDSA_65_PK], dsa_sk[MLDSA_65_SK], dsa_sig[MLDSA_65_SIG];
static size_t dsa_siglen;
static uint8_t msg[64], big[1 << 20], digest[64];

static int op_kem_keygen(int i) { fill(ent, 64, (uint32_t)i); return mlkem_768_keypair(kem_pk, kem_sk, ent); }
static int op_kem_encaps(int i) { fill(ent, 32, (uint32_t)i); return mlkem_768_encaps(kem_ct, kem_ss, kem_pk, ent); }
static int op_kem_decaps(int i) { (void)i; return mlkem_768_decaps(kem_ss2, kem_ct, kem_sk); }
static int op_dsa_keygen(int i) { fill(ent, 32, (uint32_t)i); return mldsa_65_keypair(dsa_pk, dsa_sk, ent); }
static int op_dsa_sign(int i) { fill(msg, sizeof(msg), (uint32_t)i); return mldsa_65_sign(dsa_sig, &dsa_siglen, msg, sizeof(msg), dsa_sk); }
static int op_dsa_verify(int i) { (void)i; return mldsa_65_verify(dsa_sig, dsa_siglen, msg, sizeof(msg), dsa_pk); }
static int op_sha3_1m(int i) { (void)i; sha3_512(big, sizeof(big), digest); return 0; }

static int run(result_t *r, const char *name, op_fn fn, int iters)
{
    uint64_t *ns = malloc(sizeof(uint64_t) * (size_t)iters);
    uint64_t *cy = malloc(sizeof(uint64_t) * (size_t)iters);
    if (!ns || !cy) return -1;
    for (int i = 0; i < 3; i++) fn(i);           /* warm up */
    uint64_t total0 = now_ns();
    for (int i = 0; i < iters; i++) {
        uint64_t c0 = cycles(), t0 = now_ns();
        if (fn(i) != 0) {
            fprintf(stderr, "%s: operation failed at iteration %d\n", name, i);
            return -1;
        }
        ns[i] = now_ns() - t0;
        cy[i] = cycles() - c0;
    }
    uint64_t total = now_ns() - total0;
    qsort(ns, (size_t)iters, sizeof(uint64_t), cmp_u64);
    qsort(cy, (size_t)iters, sizeof(uint64_t), cmp_u64);
    r->name = name;
    r->ns_median = ns[iters / 2];
    r->ns_p99 = ns[(iters * 99) / 100];
    r->cyc_median = cy[iters / 2];
    r->ops_per_sec = total ? (double)iters * 1e9 / (double)total : 0;
    free(ns);
    free(cy);
    return 0;
}

int main(int argc, char **argv)
{
    int iters = 200, json = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--iterations") && i + 1 < argc) iters = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--json")) json = 1;
        else { fprintf(stderr, "usage: %s [--iterations N] [--json]\n", argv[0]); return 2; }
    }
    if (iters < 10) iters = 10;
    fill(big, sizeof(big), 7);

    struct { const char *name; op_fn fn; int iters; } ops[] = {
        { "mlkem768_keygen", op_kem_keygen, iters },
        { "mlkem768_encaps", op_kem_encaps, iters },
        { "mlkem768_decaps", op_kem_decaps, iters },
        { "mldsa65_keygen",  op_dsa_keygen, iters },
        { "mldsa65_sign",    op_dsa_sign,   iters },
        { "mldsa65_verify",  op_dsa_verify, iters },
        { "sha3_512_1MiB",   op_sha3_1m,    iters / 10 > 10 ? iters / 10 : 10 },
    };
    size_t n = sizeof(ops) / sizeof(ops[0]);
    result_t res[sizeof(ops) / sizeof(ops[0])];

    /* Correctness gates, so a broken build cannot report fast numbers. */
    fill(ent, 64, 1);
    if (mlkem_768_keypair(kem_pk, kem_sk, ent) || mlkem_768_encaps(kem_ct, kem_ss, kem_pk, ent) ||
        mlkem_768_decaps(kem_ss2, kem_ct, kem_sk) || memcmp(kem_ss, kem_ss2, 32) != 0) {
        fprintf(stderr, "ML-KEM-768 round trip failed\n");
        return 1;
    }
    if (mldsa_65_keypair(dsa_pk, dsa_sk, ent) ||
        mldsa_65_sign(dsa_sig, &dsa_siglen, msg, sizeof(msg), dsa_sk) ||
        mldsa_65_verify(dsa_sig, dsa_siglen, msg, sizeof(msg), dsa_pk)) {
        fprintf(stderr, "ML-DSA-65 sign/verify failed\n");
        return 1;
    }

    for (size_t i = 0; i < n; i++) {
        /* encaps/decaps and sign/verify need the matching keys/ciphertext. */
        if (!strcmp(ops[i].name, "mlkem768_encaps") || !strcmp(ops[i].name, "mlkem768_decaps")) {
            fill(ent, 64, 1);
            mlkem_768_keypair(kem_pk, kem_sk, ent);
            mlkem_768_encaps(kem_ct, kem_ss, kem_pk, ent);
        }
        if (!strcmp(ops[i].name, "mldsa65_sign") || !strcmp(ops[i].name, "mldsa65_verify")) {
            fill(ent, 32, 1);
            mldsa_65_keypair(dsa_pk, dsa_sk, ent);
            mldsa_65_sign(dsa_sig, &dsa_siglen, msg, sizeof(msg), dsa_sk);
        }
        if (run(&res[i], ops[i].name, ops[i].fn, ops[i].iters) != 0)
            return 1;
    }

    if (json) {
        printf("{\n  \"implementation\": \"in-tree (Kyber/Dilithium round 3 style)\",\n  \"results\": [\n");
        for (size_t i = 0; i < n; i++)
            printf("    {\"name\": \"%s\", \"ns_median\": %llu, \"ns_p99\": %llu, "
                   "\"cycles_median\": %llu, \"ops_per_sec\": %.1f}%s\n",
                   res[i].name, (unsigned long long)res[i].ns_median,
                   (unsigned long long)res[i].ns_p99, (unsigned long long)res[i].cyc_median,
                   res[i].ops_per_sec, i + 1 < n ? "," : "");
        printf("  ]\n}\n");
    } else {
        printf("%-18s %12s %12s %14s %12s\n", "operation", "median ns", "p99 ns", "median cycles", "ops/s");
        for (size_t i = 0; i < n; i++)
            printf("%-18s %12llu %12llu %14llu %12.1f\n", res[i].name,
                   (unsigned long long)res[i].ns_median, (unsigned long long)res[i].ns_p99,
                   (unsigned long long)res[i].cyc_median, res[i].ops_per_sec);
    }
    return 0;
}
