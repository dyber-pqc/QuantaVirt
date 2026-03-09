/* ===========================================================================
 * QuantaVirt Hypervisor - Dirty Page Tracking Boot Tests
 * File: boot/include/boot/dirty_tracking_test.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Boot-time validation of dirty page tracking bitmap operations,
 * slot management, and statistics.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_BOOT_DIRTY_TRACKING_TEST_H
#define QUANTAVIRT_BOOT_DIRTY_TRACKING_TEST_H

/**
 * Run all dirty page tracking tests.
 *
 * Tests:
 *   1. Init/cleanup lifecycle
 *   2. Slot registration
 *   3. Enable/disable tracking
 *   4. Single page marking
 *   5. Dirty count accuracy
 *   6. Bitmap collect-and-clear
 *   7. Range marking
 *   8. Multiple slots
 *   9. Statistics tracking
 *  10. Total pages accounting
 *
 * @return Number of failed tests (0 = all passed)
 */
int dirty_tracking_test(void);

#endif /* QUANTAVIRT_BOOT_DIRTY_TRACKING_TEST_H */
