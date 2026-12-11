/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * Retbleed measurement support (boot/common/retbleed.asm).
 *
 * In a QV_RETBLEED=count build every C return goes through a thunk that
 * counts it; qv_returns() reads that counter so the exit-path benchmarks
 * can report returns per VM exit. In other builds it returns 0.
 */
#ifndef BOOT_RETBLEED_H
#define BOOT_RETBLEED_H

#include <boot/types.h>

#ifdef QV_RETBLEED_COUNT
extern volatile uint64_t qv_return_count;
static inline uint64_t qv_returns(void) { return qv_return_count; }
#define QV_COUNTING_RETURNS 1
#else
static inline uint64_t qv_returns(void) { return 0; }
#define QV_COUNTING_RETURNS 0
#endif

/* "[BENCH] <arch>_<what>_returns_per_exit=N.N" for `exits` exits. */
#define QV_REPORT_RETURNS(arch, what, returns, exits)                          \
    do {                                                                       \
        if (QV_COUNTING_RETURNS) {                                             \
            uint64_t r10_ = (uint64_t)(returns) * 10 / (uint64_t)(exits);      \
            kprintf("[BENCH] %s_%s_returns_per_exit=%llu.%llu\n", (arch),      \
                    (what), (unsigned long long)(r10_ / 10),                   \
                    (unsigned long long)(r10_ % 10));                          \
        }                                                                      \
    } while (0)

#endif /* BOOT_RETBLEED_H */
