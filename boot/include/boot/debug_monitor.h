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
 * Initialize the debug monitor on COM2 if it is enabled.
 *
 * The monitor dumps vCPU registers and guest memory to whoever is on COM2
 * (or BMC serial-over-LAN) without authentication, so it is off by default:
 * it is compiled in only when QV_DEBUG_MONITOR_BUILD is defined (Debug
 * builds, or -DQV_DEBUG_MONITOR=ON) and runs only if @cmdline (the
 * hypervisor's Multiboot2 command line, covered by the signed boot
 * manifest; may be NULL) contains the token "debug_monitor=1". Logs
 * "[DEBUG] COM2 debug monitor disabled ..." or "... enabled ...".
 */
void debug_monitor_init(const char *cmdline);

/**
 * Poll COM2 for debug commands (non-blocking).
 * Called from HLT exit handler when guest is idle.
 *
 * @param vcpu   Current vCPU being debugged
 */
void debug_monitor_poll(svm_vcpu_t *vcpu);

#endif /* QUANTAVIRT_BOOT_DEBUG_MONITOR_H */
