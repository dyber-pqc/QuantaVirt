/* ===========================================================================
 * QuantaVirt Hypervisor - VM Introspection Hooks
 * File: security/introspection/introspection_hooks.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * EPT/NPT violation-based memory introspection hooks. Allows security
 * modules to register watches on guest physical address ranges and
 * receive callbacks when the guest accesses those regions.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_SECURITY_INTROSPECTION_INTROSPECTION_HOOKS_H
#define QUANTAVIRT_SECURITY_INTROSPECTION_INTROSPECTION_HOOKS_H

#include <quantavirt/types.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define INTROSPECT_MAX_WATCHES      256
#define INTROSPECT_MAX_VMS          64

/* Access type flags for EPT/NPT violations */
#define INTROSPECT_ACCESS_READ      0x01
#define INTROSPECT_ACCESS_WRITE     0x02
#define INTROSPECT_ACCESS_EXEC      0x04

/* ===========================================================================
 * Types
 * ===========================================================================
 */

/**
 * Callback invoked when a watched region is accessed by the guest.
 *
 * @param vm_id         Virtual machine identifier
 * @param gpa           Guest physical address that triggered the violation
 * @param access_type   Bitmask of INTROSPECT_ACCESS_* flags
 * @param user_data     Opaque pointer passed during registration
 * @return              0 to allow access, -EACCES to deny
 */
typedef int (*introspect_callback_t)(uint32_t vm_id, uint64_t gpa,
                                      uint32_t access_type, void *user_data);

/**
 * Introspection statistics
 */
typedef struct {
    uint64_t    violations_caught;
    uint64_t    violations_allowed;
    uint64_t    violations_denied;
    uint32_t    watches_active;
} introspect_stats_t;

/* ===========================================================================
 * Function Declarations
 * ===========================================================================
 */

/** Initialize the introspection hooks subsystem */
int introspect_init(void);

/** Shutdown the introspection hooks subsystem */
void introspect_shutdown(void);

/** Register a watch on a guest physical address range */
int introspect_watch_region(uint32_t vm_id, uint64_t gpa, uint64_t size,
                             uint32_t access_mask,
                             introspect_callback_t callback,
                             void *user_data);

/** Remove a watch on a guest physical address */
int introspect_unwatch_region(uint32_t vm_id, uint64_t gpa);

/** Called from VMexit handler on EPT/NPT violation; dispatches to watches */
int introspect_on_ept_violation(uint32_t vm_id, uint64_t gpa,
                                 uint32_t access_type);

/** Retrieve introspection statistics */
void introspect_get_stats(introspect_stats_t *stats);

#endif /* QUANTAVIRT_SECURITY_INTROSPECTION_INTROSPECTION_HOOKS_H */
