/* ===========================================================================
 * QuantaVirt Hypervisor - Guest Test Header
 * File: boot/include/boot/guest_test.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 */

#ifndef QUANTAVIRT_BOOT_GUEST_TEST_H
#define QUANTAVIRT_BOOT_GUEST_TEST_H

/**
 * Run all SVM guest execution tests
 * 
 * Tests:
 *   1. HLT guest - Simple halt instruction
 *   2. CPUID guest - CPUID emulation
 *   3. VMMCALL guest - Hypercall handling
 *   4. I/O guest - Port I/O emulation
 *   5. Loop guest - Multiple VM entries/exits
 * 
 * @return  Number of failed tests (0 = all passed)
 */
int svm_run_guest_tests(void);

/**
 * Individual test functions
 */
int svm_test_hlt_guest(void);
int svm_test_cpuid_guest(void);
int svm_test_vmmcall_guest(void);
int svm_test_io_guest(void);
int svm_test_loop_guest(void);

#endif /* QUANTAVIRT_BOOT_GUEST_TEST_H */
