/* ===========================================================================
 * QuantaVirt Hypervisor - Security Subsystem Interface
 * File: hypervisor/include/quantavirt/security.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Initialization interface for the security subsystem including remote
 * attestation, secure boot verification, and VM isolation enforcement.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_SECURITY_H
#define QUANTAVIRT_SECURITY_H

#include <quantavirt/types.h>

/* ===========================================================================
 * Function Declarations
 * ===========================================================================
 */

/**
 * security_init - Initialize the security subsystem
 *
 * Brings up attestation, secure boot, and VM isolation components.
 * Returns 0 on success, negative errno on failure.
 */
int security_init(void);

/**
 * attestation_init - Initialize the remote attestation engine
 *
 * Returns 0 on success, negative errno on failure.
 */
int attestation_init(void);

/**
 * secure_boot_init - Initialize secure boot verification
 *
 * Validates firmware and hypervisor image signatures.
 * Returns 0 on success, negative errno on failure.
 */
int secure_boot_init(void);

/**
 * vm_isolation_init - Initialize VM memory and execution isolation
 *
 * Configures hardware-backed isolation (EPT/NPT fencing, ASID allocation).
 * Returns 0 on success, negative errno on failure.
 */
int vm_isolation_init(void);

#endif /* QUANTAVIRT_SECURITY_H */
