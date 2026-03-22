/* ===========================================================================
 * QuantaVirt Hypervisor - Performance Benchmark Harness
 * File: tests/performance/bench_harness.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 *
 * Lightweight benchmark harness using rdtsc/rdtscp for precise cycle
 * counting. Provides iteration control, warmup, and statistical summary.
 */

#ifndef QUANTAVIRT_TESTS_BENCH_HARNESS_H
#define QUANTAVIRT_TESTS_BENCH_HARNESS_H

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* ===========================================================================
 * Cycle Counter
 * ===========================================================================
 */

static inline uint64_t bench_rdtsc(void)
{
    uint32_t lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}

static inline uint64_t bench_rdtscp(void)
{
    uint32_t lo, hi, aux;
    __asm__ volatile("rdtscp" : "=a"(lo), "=d"(hi), "=c"(aux));
    return ((uint64_t)hi << 32) | lo;
}

/* Serialize instruction stream for consistent measurement */
static inline void bench_serialize(void)
{
    __asm__ volatile("cpuid" : : : "eax", "ebx", "ecx", "edx");
}

/* ===========================================================================
 * Statistics
 * ===========================================================================
 */

typedef struct {
    const char *name;
    uint64_t   *samples;
    int         count;
    int         capacity;
    uint64_t    min;
    uint64_t    max;
    uint64_t    sum;
} bench_stats_t;

static inline int bench_stats_init(bench_stats_t *s, const char *name,
                                    int capacity)
{
    memset(s, 0, sizeof(bench_stats_t));
    s->name = name;
    s->capacity = capacity;
    s->samples = calloc(capacity, sizeof(uint64_t));
    if (!s->samples) return -1;
    s->min = UINT64_MAX;
    return 0;
}

static inline void bench_stats_free(bench_stats_t *s)
{
    free(s->samples);
}

static inline void bench_stats_record(bench_stats_t *s, uint64_t cycles)
{
    if (s->count < s->capacity) {
        s->samples[s->count] = cycles;
    }
    s->count++;
    s->sum += cycles;
    if (cycles < s->min) s->min = cycles;
    if (cycles > s->max) s->max = cycles;
}

/* Compare for qsort */
static int uint64_cmp(const void *a, const void *b)
{
    uint64_t va = *(const uint64_t *)a;
    uint64_t vb = *(const uint64_t *)b;
    return (va > vb) - (va < vb);
}

static inline void bench_stats_print(bench_stats_t *s)
{
    uint64_t mean = s->count > 0 ? s->sum / s->count : 0;
    uint64_t p50 = 0, p99 = 0;
    int actual = s->count < s->capacity ? s->count : s->capacity;

    if (actual > 0) {
        qsort(s->samples, actual, sizeof(uint64_t), uint64_cmp);
        p50 = s->samples[actual / 2];
        p99 = s->samples[(int)(actual * 0.99)];
    }

    printf("%-30s  mean=%8lu  p50=%8lu  p99=%8lu  min=%8lu  max=%8lu  n=%d\n",
           s->name,
           (unsigned long)mean,
           (unsigned long)p50,
           (unsigned long)p99,
           (unsigned long)s->min,
           (unsigned long)s->max,
           s->count);
}

/* Print CSV header */
static inline void bench_csv_header(void)
{
    printf("benchmark,mean_cycles,p50_cycles,p99_cycles,min_cycles,max_cycles,iterations\n");
}

/* Print as CSV row */
static inline void bench_stats_csv(bench_stats_t *s)
{
    uint64_t mean = s->count > 0 ? s->sum / s->count : 0;
    int actual = s->count < s->capacity ? s->count : s->capacity;
    uint64_t p50 = 0, p99 = 0;

    if (actual > 0) {
        qsort(s->samples, actual, sizeof(uint64_t), uint64_cmp);
        p50 = s->samples[actual / 2];
        p99 = s->samples[(int)(actual * 0.99)];
    }

    printf("%s,%lu,%lu,%lu,%lu,%lu,%d\n",
           s->name,
           (unsigned long)mean,
           (unsigned long)p50,
           (unsigned long)p99,
           (unsigned long)s->min,
           (unsigned long)s->max,
           s->count);
}

/* ===========================================================================
 * Benchmark Macros
 * ===========================================================================
 */

#define BENCH_WARMUP    100
#define BENCH_DEFAULT_N 10000

/* Run a benchmark with warmup */
#define BENCH_RUN(name_str, iterations, code) do {              \
    bench_stats_t _stats;                                       \
    bench_stats_init(&_stats, name_str, iterations);            \
    /* Warmup */                                                \
    for (int _w = 0; _w < BENCH_WARMUP; _w++) { code; }        \
    /* Measured iterations */                                   \
    for (int _i = 0; _i < iterations; _i++) {                   \
        bench_serialize();                                      \
        uint64_t _start = bench_rdtsc();                        \
        code;                                                   \
        uint64_t _end = bench_rdtscp();                         \
        bench_stats_record(&_stats, _end - _start);             \
    }                                                           \
    bench_stats_print(&_stats);                                 \
    bench_stats_free(&_stats);                                  \
} while (0)

#endif /* QUANTAVIRT_TESTS_BENCH_HARNESS_H */
