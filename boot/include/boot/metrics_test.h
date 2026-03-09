/* ===========================================================================
 * QuantaVirt Hypervisor - Metrics/Health Boot Test Header
 * File: boot/include/boot/metrics_test.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 */

#ifndef QUANTAVIRT_BOOT_METRICS_TEST_H
#define QUANTAVIRT_BOOT_METRICS_TEST_H

/**
 * Run metrics collector, health check, and Prometheus exporter tests.
 * Tests init, metric recording, health status, JSON/Prometheus rendering.
 * Skips thread-dependent functions (start/stop).
 *
 * @return  Number of failed tests (0 = all passed)
 */
int metrics_health_test(void);

#endif /* QUANTAVIRT_BOOT_METRICS_TEST_H */
