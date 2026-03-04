/* ===========================================================================
 * QuantaVirt Hypervisor - Logging API
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Kernel-style logging macros for the QuantaVirt hypervisor.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_LOG_H
#define QUANTAVIRT_LOG_H

#include <quantavirt/types.h>

/* Log levels */
#define LOG_LEVEL_EMERG     0
#define LOG_LEVEL_ALERT     1
#define LOG_LEVEL_CRIT      2
#define LOG_LEVEL_ERR       3
#define LOG_LEVEL_WARN      4
#define LOG_LEVEL_NOTICE    5
#define LOG_LEVEL_INFO      6
#define LOG_LEVEL_DEBUG     7

/* Forward declaration of kprintf */
int kprintf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

/* Logging macros - only define if not already provided by debug.h */
#ifndef pr_emerg
#define pr_emerg(fmt, ...)   kprintf("[EMERG] " fmt, ##__VA_ARGS__)
#endif
#ifndef pr_alert
#define pr_alert(fmt, ...)   kprintf("[ALERT] " fmt, ##__VA_ARGS__)
#endif
#ifndef pr_crit
#define pr_crit(fmt, ...)    kprintf("[CRIT]  " fmt, ##__VA_ARGS__)
#endif
#ifndef pr_err
#define pr_err(fmt, ...)     kprintf("[ERROR] " fmt, ##__VA_ARGS__)
#endif
#ifndef pr_warn
#define pr_warn(fmt, ...)    kprintf("[WARN]  " fmt, ##__VA_ARGS__)
#endif
#ifndef pr_notice
#define pr_notice(fmt, ...)  kprintf("[NOTE]  " fmt, ##__VA_ARGS__)
#endif
#ifndef pr_info
#define pr_info(fmt, ...)    kprintf("[INFO]  " fmt, ##__VA_ARGS__)
#endif

#ifndef pr_debug
#ifdef DEBUG
#define pr_debug(fmt, ...)   kprintf("[DEBUG] " fmt, ##__VA_ARGS__)
#else
#define pr_debug(fmt, ...)   do {} while (0)
#endif
#endif

/* Module-prefixed logging */
#define pr_err_once(fmt, ...) do {          \
    static int __warned = 0;               \
    if (!__warned) {                       \
        __warned = 1;                      \
        pr_err(fmt, ##__VA_ARGS__);        \
    }                                      \
} while (0)

#endif /* QUANTAVIRT_LOG_H */
