/* ===========================================================================
 * QuantaVirt Hypervisor - SAN Storage Backend
 * File: devices/storage/backends/san_backend.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Block backend that routes I/O through the QuantaSAN agent on the host.
 * Volumes are presented as standard block devices to VMs via VirtIO-blk,
 * while actual storage is managed by the SAN cluster (distributed chunks,
 * replication, PQC encryption).
 *
 * I/O path: Guest → VirtIO-blk → SAN backend → SAN agent → local/remote disk
 * ===========================================================================
 */

#ifndef QUANTAVIRT_SAN_BACKEND_H
#define QUANTAVIRT_SAN_BACKEND_H

#include "backend.h"

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

/* SAN backend type (extends blk_backend_type_t) */
#define BLK_BACKEND_SAN 8

/* SAN protocol modes */
#define SAN_MODE_ISCSI  0  /* iSCSI over TCP (RFC 7143) */
#define SAN_MODE_NVMEOF 1  /* NVMe over Fabrics */
#define SAN_MODE_LOCAL  2  /* Direct local chunk access */

/* SAN volume states */
#define SAN_VOL_HEALTHY    0
#define SAN_VOL_DEGRADED   1
#define SAN_VOL_REBUILDING 2
#define SAN_VOL_OFFLINE    3

/* SAN I/O queue depth */
#define SAN_MAX_PENDING_REQS 64

/* Chunk size (must match block_store.rs DEFAULT_CHUNK_SIZE) */
#define SAN_CHUNK_SIZE (4 * 1024 * 1024)  /* 4 MB */

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* SAN volume configuration */
typedef struct san_volume_config {
    char volume_id[64];     /* SAN volume UUID */
    char pool_id[64];       /* Storage pool ID */
    uint64_t size_bytes;    /* Volume size */
    int replicas;           /* Number of replicas (1-5) */
    int mode;               /* SAN_MODE_* */
    bool encryption;        /* PQC at-rest encryption */
    bool read_only;         /* Read-only access */

    /* iSCSI connection */
    char iscsi_target[256]; /* IQN of the iSCSI target */
    char iscsi_host[64];    /* SAN agent IP */
    uint16_t iscsi_port;    /* iSCSI port (default 3260) */

    /* NVMe-oF connection */
    char nvmeof_host[64];   /* NVMe-oF target IP */
    uint16_t nvmeof_port;   /* NVMe-oF port */
    int nvmeof_nsid;        /* NVMe namespace ID */

} san_volume_config_t;

/* SAN backend private state */
typedef struct san_backend_state {
    san_volume_config_t config;
    int connected;          /* Connection state */
    int volume_state;       /* SAN_VOL_* */

    /* I/O statistics */
    uint64_t read_ops;
    uint64_t write_ops;
    uint64_t read_bytes;
    uint64_t write_bytes;
    uint64_t read_latency_ns;
    uint64_t write_latency_ns;

    /* Pending request queue */
    blk_request_t *pending[SAN_MAX_PENDING_REQS];
    int pending_count;

    /* Chunk mapping cache (LRU) */
    struct {
        uint64_t chunk_idx;
        char host_id[64];
        int valid;
    } chunk_cache[256];

} san_backend_state_t;

/* ===========================================================================
 * API Functions
 * ===========================================================================
 */

/**
 * Initialize SAN backend operations.
 * Registers the SAN backend type with the block backend framework.
 */
int san_backend_init(void);

/**
 * Create a new SAN backend for a volume.
 * @param config  Volume configuration
 * @return Backend handle, or NULL on failure
 */
blk_backend_t *san_backend_create(const san_volume_config_t *config);

/**
 * Connect to the SAN agent and open the volume.
 * @param backend  Backend handle from san_backend_create()
 * @return 0 on success, -errno on failure
 */
int san_backend_connect(blk_backend_t *backend);

/**
 * Disconnect from the SAN agent.
 * @param backend  Backend handle
 */
void san_backend_disconnect(blk_backend_t *backend);

/**
 * Get current volume health state.
 * @param backend  Backend handle
 * @return SAN_VOL_* state
 */
int san_backend_get_volume_state(blk_backend_t *backend);

/**
 * Get the backend operations table for the SAN backend.
 */
const blk_backend_ops_t *san_backend_get_ops(void);

#endif /* QUANTAVIRT_SAN_BACKEND_H */
