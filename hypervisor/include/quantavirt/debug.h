/* ===========================================================================
 * QuantaVirt Hypervisor - Debug and Logging
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Logging macros and assertion primitives for the hypervisor kernel.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_DEBUG_H
#define QUANTAVIRT_DEBUG_H

#include <quantavirt/types.h>
#include <quantavirt/compiler.h>

/* ===========================================================================
 * Log Levels
 * ===========================================================================
 */

typedef enum {
    LOG_LEVEL_EMERG  = 0,   /* System is unusable */
    LOG_LEVEL_ERR    = 1,   /* Error conditions */
    LOG_LEVEL_WARN   = 2,   /* Warning conditions */
    LOG_LEVEL_INFO   = 3,   /* Informational */
    LOG_LEVEL_DEBUG  = 4,   /* Debug messages */
    LOG_LEVEL_TRACE  = 5,   /* Fine-grained trace */
    LOG_LEVEL_MAX
} log_level_t;

/* ===========================================================================
 * External Log Function
 * ===========================================================================
 */

/* Implemented by the platform-specific console driver */
void qv_printk(log_level_t level, const char *fmt, ...)
    __printf(2, 3);

/* ===========================================================================
 * Logging Macros
 * ===========================================================================
 */

#define pr_emerg(fmt, ...)  qv_printk(LOG_LEVEL_EMERG, fmt, ##__VA_ARGS__)
#define pr_err(fmt, ...)    qv_printk(LOG_LEVEL_ERR,   fmt, ##__VA_ARGS__)
#define pr_warn(fmt, ...)   qv_printk(LOG_LEVEL_WARN,  fmt, ##__VA_ARGS__)
#define pr_info(fmt, ...)   qv_printk(LOG_LEVEL_INFO,  fmt, ##__VA_ARGS__)

#ifdef CONFIG_DEBUG
#define pr_debug(fmt, ...)  qv_printk(LOG_LEVEL_DEBUG, fmt, ##__VA_ARGS__)
#else
#define pr_debug(fmt, ...)  do {} while (0)
#endif

#ifdef CONFIG_TRACE
#define pr_trace(fmt, ...)  qv_printk(LOG_LEVEL_TRACE, fmt, ##__VA_ARGS__)
#else
#define pr_trace(fmt, ...)  do {} while (0)
#endif

/* ===========================================================================
 * Assertion and Bug Macros
 * ===========================================================================
 */

/* Unconditional BUG - halts the system */
void __noreturn __bug(const char *file, int line, const char *func);

#define BUG() \
    __bug(__FILE__, __LINE__, __func__)

#define BUG_ON(cond) do { \
    if (unlikely(cond)) \
        BUG(); \
} while (0)

/* Warning that does not halt */
void __warn(const char *file, int line, const char *func);

#define WARN_ON(cond) ({ \
    int __ret = !!(cond); \
    if (unlikely(__ret)) \
        __warn(__FILE__, __LINE__, __func__); \
    __ret; \
})

#define WARN_ON_ONCE(cond) ({ \
    static bool __warned = false; \
    int __ret = !!(cond); \
    if (unlikely(__ret) && !__warned) { \
        __warned = true; \
        __warn(__FILE__, __LINE__, __func__); \
    } \
    __ret; \
})

/* ===========================================================================
 * Assert
 * ===========================================================================
 */

#ifdef CONFIG_DEBUG
#define assert(cond) do { \
    if (unlikely(!(cond))) { \
        pr_emerg("Assertion failed: %s at %s:%d\n", \
                 #cond, __FILE__, __LINE__); \
        BUG(); \
    } \
} while (0)
#else
#define assert(cond) do {} while (0)
#endif

/* ===========================================================================
 * Hex Dump Utility
 * ===========================================================================
 */

void hex_dump(const char *prefix, const void *data, size_t len);

/* ===========================================================================
 * Debug Log Level Control
 * ===========================================================================
 */

void debug_set_log_level(log_level_t level);
log_level_t debug_get_log_level(void);

#endif /* QUANTAVIRT_DEBUG_H */
