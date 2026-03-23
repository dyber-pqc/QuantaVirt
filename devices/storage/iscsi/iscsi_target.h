/* ===========================================================================
 * QuantaVirt Hypervisor - iSCSI Target Interface
 * File: devices/storage/iscsi/iscsi_target.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * iSCSI target that exposes block backends as LUNs to remote initiators.
 * Supports multiple simultaneous sessions, up to 256 LUNs per target,
 * and CHAP authentication.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_ISCSI_TARGET_H
#define QUANTAVIRT_ISCSI_TARGET_H

#include "iscsi_proto.h"
#include "../backends/backend.h"

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define ISCSI_MAX_LUNS       256
#define ISCSI_MAX_SESSIONS   32

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* Forward declaration */
typedef struct iscsi_target iscsi_target_t;

/* iSCSI target statistics */
typedef struct iscsi_target_stats {
    uint64_t cmds_executed;       /* Total SCSI commands processed */
    uint64_t bytes_read;          /* Total bytes read */
    uint64_t bytes_written;       /* Total bytes written */
    uint32_t connections_active;  /* Current active connections */
    uint32_t sessions_active;     /* Current active sessions */
    uint64_t login_failures;      /* Failed login attempts */
    uint64_t task_mgmt_ops;       /* Task management operations */
} iscsi_target_stats_t;

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

/**
 * Create a new iSCSI target.
 * @param listen_addr  IP address to listen on (NULL for 0.0.0.0)
 * @param port         TCP port (0 for default 3260)
 * @param iqn          iSCSI Qualified Name for this target
 * @return Target handle, or NULL on failure
 */
iscsi_target_t *iscsi_target_create(const char *listen_addr, uint16_t port,
                                    const char *iqn);

/**
 * Add a LUN backed by a block backend.
 * @param target   Target handle
 * @param lun_id   LUN number (0-255)
 * @param backend  Block backend providing storage
 * @return 0 on success, -errno on failure
 */
int iscsi_target_add_lun(iscsi_target_t *target, uint32_t lun_id,
                         blk_backend_t *backend);

/**
 * Remove a LUN from the target.
 * @param target   Target handle
 * @param lun_id   LUN number
 * @return 0 on success, -errno on failure
 */
int iscsi_target_remove_lun(iscsi_target_t *target, uint32_t lun_id);

/**
 * Start the iSCSI target (begin accepting connections).
 * @param target  Target handle
 * @return 0 on success, -errno on failure
 */
int iscsi_target_start(iscsi_target_t *target);

/**
 * Stop the iSCSI target (close all connections).
 * @param target  Target handle
 * @return 0 on success, -errno on failure
 */
int iscsi_target_stop(iscsi_target_t *target);

/**
 * Destroy the iSCSI target and free all resources.
 * @param target  Target handle
 */
void iscsi_target_destroy(iscsi_target_t *target);

/**
 * Retrieve target statistics.
 * @param target  Target handle
 * @param stats   Output statistics structure
 * @return 0 on success, -errno on failure
 */
int iscsi_target_stats(iscsi_target_t *target, iscsi_target_stats_t *stats);

#endif /* QUANTAVIRT_ISCSI_TARGET_H */
