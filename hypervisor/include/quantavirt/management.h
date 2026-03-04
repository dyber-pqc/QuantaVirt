/* ===========================================================================
 * QuantaVirt Hypervisor - Management Interface
 * File: hypervisor/include/quantavirt/management.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Initialization and lifecycle interface for the management subsystem
 * providing VM control, monitoring, and API services.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_MANAGEMENT_H
#define QUANTAVIRT_MANAGEMENT_H

#include <quantavirt/types.h>

/* ===========================================================================
 * Function Declarations
 * ===========================================================================
 */

/**
 * management_init - Initialize the management subsystem
 *
 * Sets up internal data structures, IPC channels, and API endpoints.
 * Returns 0 on success, negative errno on failure.
 */
int management_init(void);

/**
 * management_start - Start the management service event loop
 *
 * Begins accepting management commands (VM create/destroy, migration, etc.).
 * Returns 0 on success, negative errno on failure.
 */
int management_start(void);

/**
 * management_shutdown - Gracefully shut down the management subsystem
 *
 * Drains pending operations and releases management resources.
 */
void management_shutdown(void);

#endif /* QUANTAVIRT_MANAGEMENT_H */
