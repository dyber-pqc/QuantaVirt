/* ===========================================================================
 * QuantaVirt Hypervisor - NVMe over Fabrics Target Interface
 * File: devices/storage/nvmeof/nvmeof_target.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * NVMe-oF target that exposes block backends as NVMe namespaces to remote
 * hosts over TCP (port 4420). Supports multiple subsystems, each with
 * up to 128 namespaces.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_NVMEOF_TARGET_H
#define QUANTAVIRT_NVMEOF_TARGET_H

#include "nvmeof_proto.h"
#include "../backends/backend.h"

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define NVMEOF_MAX_CONNECTIONS  64

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* Forward declarations */
typedef struct nvmeof_target nvmeof_target_t;
typedef struct nvmeof_subsystem nvmeof_subsystem_t;

/* NVMe-oF target statistics */
typedef struct nvmeof_target_stats {
    uint64_t cmds_executed;        /* Total NVMe commands processed */
    uint64_t bytes_read;           /* Total bytes read */
    uint64_t bytes_written;        /* Total bytes written */
    uint32_t connections_active;   /* Current active connections */
    uint64_t connect_requests;     /* Total connect requests */
    uint64_t connect_failures;     /* Failed connect attempts */
    uint64_t admin_cmds;           /* Admin commands processed */
    uint64_t io_cmds;              /* I/O commands processed */
} nvmeof_target_stats_t;

/* ===========================================================================
 * Public API — Target
 * ===========================================================================
 */

/**
 * Create a new NVMe-oF target.
 * @param transport    Transport type (NVMEOF_TRTYPE_TCP)
 * @param listen_addr  IP address to listen on (NULL for 0.0.0.0)
 * @param port         TCP port (0 for default 4420)
 * @param nqn          NVMe Qualified Name for discovery
 * @return Target handle, or NULL on failure
 */
nvmeof_target_t *nvmeof_target_create(nvmeof_transport_type_t transport,
                                      const char *listen_addr,
                                      uint16_t port, const char *nqn);

/**
 * Add a namespace backed by a block backend.
 * @param target   Target handle
 * @param nsid     Namespace ID (1-128)
 * @param backend  Block backend providing storage
 * @return 0 on success, -errno on failure
 */
int nvmeof_target_add_namespace(nvmeof_target_t *target, uint32_t nsid,
                                blk_backend_t *backend);

/**
 * Remove a namespace from the target.
 * @param target  Target handle
 * @param nsid    Namespace ID
 * @return 0 on success, -errno on failure
 */
int nvmeof_target_remove_namespace(nvmeof_target_t *target, uint32_t nsid);

/**
 * Start the NVMe-oF target (begin accepting connections).
 * @param target  Target handle
 * @return 0 on success, -errno on failure
 */
int nvmeof_target_start(nvmeof_target_t *target);

/**
 * Stop the NVMe-oF target (close all connections).
 * @param target  Target handle
 * @return 0 on success, -errno on failure
 */
int nvmeof_target_stop(nvmeof_target_t *target);

/**
 * Destroy the NVMe-oF target and free all resources.
 * @param target  Target handle
 */
void nvmeof_target_destroy(nvmeof_target_t *target);

/**
 * Retrieve target statistics.
 * @param target  Target handle
 * @param stats   Output statistics structure
 * @return 0 on success, -errno on failure
 */
int nvmeof_target_stats(nvmeof_target_t *target, nvmeof_target_stats_t *stats);

/* ===========================================================================
 * Public API — Subsystem
 * ===========================================================================
 */

/**
 * Create an NVMe subsystem.
 * @param nqn  NVMe Qualified Name for this subsystem
 * @return Subsystem handle, or NULL on failure
 */
nvmeof_subsystem_t *nvmeof_subsystem_create(const char *nqn);

/**
 * Destroy an NVMe subsystem.
 * @param subsys  Subsystem handle
 */
void nvmeof_subsystem_destroy(nvmeof_subsystem_t *subsys);

#endif /* QUANTAVIRT_NVMEOF_TARGET_H */
