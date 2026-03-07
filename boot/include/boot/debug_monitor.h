/* ===========================================================================
 * QuantaVirt Hypervisor - Debug Monitor Interface
 * File: boot/include/boot/debug_monitor.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Simple command-line debug console on COM2 for vCPU inspection.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_BOOT_DEBUG_MONITOR_H
#define QUANTAVIRT_BOOT_DEBUG_MONITOR_H

#include <boot/svm.h>

/**
 * Initialize debug monitor on COM2.
 * Sets up COM2 at 115200 baud and prints welcome banner.
 */
void debug_monitor_init(void);

/**
 * Poll COM2 for debug commands (non-blocking).
 * Called from HLT exit handler when guest is idle.
 *
 * @param vcpu   Current vCPU being debugged
 */
void debug_monitor_poll(svm_vcpu_t *vcpu);

#endif /* QUANTAVIRT_BOOT_DEBUG_MONITOR_H */
