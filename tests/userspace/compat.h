/* ===========================================================================
 * QuantaVirt Userspace Test Compatibility Header
 * File: tests/userspace/compat.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Maps kernel-space APIs (kmalloc, pr_info, etc.) to standard libc
 * equivalents so that QuantaVirt C modules can be compiled and tested
 * as normal Linux userspace programs.
 *
 * Include this header BEFORE any QuantaVirt headers.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_USERSPACE_COMPAT_H
#define QUANTAVIRT_USERSPACE_COMPAT_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/types.h>

/* ===========================================================================
 * Allocation Flags (from quantavirt/mm.h)
 * ===========================================================================
 */

#ifndef GFP_KERNEL
#define GFP_KERNEL  0x00
#define GFP_ATOMIC  0x01
#define GFP_ZERO    0x02
#define GFP_DMA     0x04
#endif

/* ===========================================================================
 * Kernel Memory Allocators -> libc
 * ===========================================================================
 */

static inline void *kmalloc(size_t size, int flags)
{
    (void)flags;
    return malloc(size);
}

static inline void *kzalloc(size_t size, int flags)
{
    (void)flags;
    return calloc(1, size);
}

static inline void kfree(void *ptr)
{
    free(ptr);
}

static inline char *kstrdup(const char *s, int flags)
{
    (void)flags;
    return strdup(s);
}

/* ===========================================================================
 * Logging Macros -> printf
 * ===========================================================================
 */

#define pr_info(fmt, ...)   printf("[INFO] " fmt, ##__VA_ARGS__)
#define pr_err(fmt, ...)    fprintf(stderr, "[ERR]  " fmt, ##__VA_ARGS__)
#define pr_warn(fmt, ...)   fprintf(stderr, "[WARN] " fmt, ##__VA_ARGS__)
#define pr_debug(fmt, ...)  /* suppress debug */

/* Provide qv_printk in case debug.h is included */
typedef enum {
    LOG_LEVEL_EMERG = 0,
    LOG_LEVEL_ERR   = 1,
    LOG_LEVEL_WARN  = 2,
    LOG_LEVEL_INFO  = 3,
    LOG_LEVEL_DEBUG = 4,
    LOG_LEVEL_TRACE = 5,
    LOG_LEVEL_MAX
} log_level_t;

static inline void qv_printk(log_level_t level, const char *fmt, ...)
{
    (void)level;
    va_list ap;
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
}

/* ===========================================================================
 * Prevent inclusion of kernel-only headers
 * ===========================================================================
 */

/* Satisfy #include <quantavirt/types.h> */
#define QUANTAVIRT_TYPES_H

/* Satisfy #include <quantavirt/mm.h> */
#define QUANTAVIRT_MM_H

/* Satisfy #include <quantavirt/debug.h> */
#define QUANTAVIRT_DEBUG_H

/* Satisfy #include <quantavirt/compiler.h> */
#define QUANTAVIRT_COMPILER_H
#ifndef __printf
#define __printf(a, b)  __attribute__((format(printf, a, b)))
#endif

/* Satisfy #include <quantavirt/errno.h> */
#define QUANTAVIRT_ERRNO_H
/* Use system <errno.h> which we already included */

/* Satisfy #include <quantavirt/log.h> */
#define QUANTAVIRT_LOG_H
/* pr_info/pr_err/pr_warn/pr_debug already provided above */

#endif /* QUANTAVIRT_USERSPACE_COMPAT_H */
