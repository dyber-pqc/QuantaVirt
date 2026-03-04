/* ===========================================================================
 * QuantaVirt Hypervisor - VM Live Migration
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * VM live migration types, state machine, and API.
 *
 * Supports precopy and postcopy migration strategies with optional
 * compression and PQC-encrypted transport.
 *
 * State machine:
 *   IDLE -> SETUP -> PRECOPY -> STOP_AND_COPY -> COMPLETED
 *                            \-> POSTCOPY -> COMPLETED
 *   Any state -> FAILED / CANCELLED
 * ===========================================================================
 */

#ifndef QUANTAVIRT_MIGRATION_H
#define QUANTAVIRT_MIGRATION_H

#include <quantavirt/types.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define MIGRATION_MAX_BANDWIDTH_MBPS    10000   /* 10 Gbps max */
#define MIGRATION_DEFAULT_BW_MBPS       1000    /* 1 Gbps default */
#define MIGRATION_MAX_DOWNTIME_MS       300     /* 300ms default max downtime */
#define MIGRATION_MIN_DOWNTIME_MS       1       /* 1ms minimum */
#define MIGRATION_STATUS_POLL_MS        100     /* Status polling interval */
#define MIGRATION_MAX_PRECOPY_ROUNDS    30      /* Max precopy iterations */
#define MIGRATION_CONVERGENCE_THRESHOLD 50      /* Pages dirty per second */
#define MIGRATION_MAGIC                 0x51564D494752ULL  /* "QVMIGR" */
#define MIGRATION_VERSION               1

/* ===========================================================================
 * Migration States
 * ===========================================================================
 */

typedef enum {
    MIGRATION_STATE_IDLE = 0,
    MIGRATION_STATE_SETUP,
    MIGRATION_STATE_PRECOPY,
    MIGRATION_STATE_STOP_AND_COPY,
    MIGRATION_STATE_POSTCOPY,
    MIGRATION_STATE_COMPLETED,
    MIGRATION_STATE_FAILED,
    MIGRATION_STATE_CANCELLED
} migration_state_t;

/* ===========================================================================
 * Migration Direction
 * ===========================================================================
 */

typedef enum {
    MIGRATION_DIR_OUTGOING = 0,     /* Source host */
    MIGRATION_DIR_INCOMING = 1      /* Target host */
} migration_direction_t;

/* ===========================================================================
 * Migration Capabilities
 * ===========================================================================
 */

typedef enum {
    MIGRATION_CAP_PRECOPY       = (1 << 0),
    MIGRATION_CAP_POSTCOPY      = (1 << 1),
    MIGRATION_CAP_COMPRESSION   = (1 << 2),
    MIGRATION_CAP_PQC           = (1 << 3),
    MIGRATION_CAP_RDMA          = (1 << 4),
    MIGRATION_CAP_ZERO_PAGE     = (1 << 5),
    MIGRATION_CAP_DIRTY_BITMAP  = (1 << 6),
    MIGRATION_CAP_AUTO_CONVERGE = (1 << 7)
} migration_cap_t;

/* ===========================================================================
 * Migration Status
 * ===========================================================================
 */

typedef struct {
    migration_state_t   state;
    uint64_t            total_bytes;
    uint64_t            transferred_bytes;
    uint64_t            remaining_bytes;
    uint64_t            pages_transferred;
    uint64_t            pages_remaining;
    uint64_t            pages_skipped_zero;
    uint64_t            dirty_pages_rate;       /* Pages dirtied per second */
    uint64_t            transfer_rate_bps;      /* Current transfer rate */
    uint64_t            downtime_ms;            /* Estimated downtime */
    uint64_t            elapsed_ms;             /* Total elapsed time */
    uint32_t            precopy_rounds;
    double              compression_ratio;
    int                 error_code;
    char                error_msg[256];
} migration_status_t;

/* ===========================================================================
 * Migration Parameters
 * ===========================================================================
 */

typedef struct {
    uint64_t            max_bandwidth_mbps;
    uint64_t            max_downtime_ms;
    uint32_t            max_precopy_rounds;
    uint32_t            convergence_threshold;
    uint32_t            capabilities;
    bool                use_postcopy;
    bool                use_compression;
    bool                use_pqc;
    bool                use_rdma;
    bool                auto_converge;
} migration_params_t;

/* ===========================================================================
 * Migration Transport (vtable)
 * ===========================================================================
 */

typedef struct {
    int  (*connect)(void *ctx, const char *host, uint16_t port);
    int  (*listen)(void *ctx, const char *bind_addr, uint16_t port);
    int  (*send)(void *ctx, const void *buf, size_t len);
    int  (*recv)(void *ctx, void *buf, size_t len);
    void (*close)(void *ctx);
    void *ctx;
} migration_transport_ops_t;

/* ===========================================================================
 * Migration Callbacks
 * ===========================================================================
 */

/**
 * State transition callback.
 */
typedef void (*migration_state_cb_t)(migration_state_t old_state,
                                     migration_state_t new_state,
                                     void *user_data);

/* ===========================================================================
 * Migration Protocol
 * ===========================================================================
 */

/**
 * Protocol header sent between source and target.
 */
typedef struct {
    uint64_t    magic;
    uint32_t    version;
    uint32_t    msg_type;
    uint64_t    payload_len;
    uint64_t    sequence;
    uint32_t    flags;
    uint32_t    checksum;
} __attribute__((packed)) migration_header_t;

/**
 * Protocol message types.
 */
typedef enum {
    MIG_MSG_HANDSHAKE       = 0x01,
    MIG_MSG_CAPABILITIES    = 0x02,
    MIG_MSG_RAM_PAGES       = 0x10,
    MIG_MSG_DIRTY_BITMAP    = 0x11,
    MIG_MSG_ZERO_PAGES      = 0x12,
    MIG_MSG_DEVICE_STATE    = 0x20,
    MIG_MSG_VCPU_STATE      = 0x21,
    MIG_MSG_POSTCOPY_REQ    = 0x30,
    MIG_MSG_POSTCOPY_PAGE   = 0x31,
    MIG_MSG_COMPLETE        = 0xF0,
    MIG_MSG_CANCEL          = 0xF1,
    MIG_MSG_ERROR           = 0xFF
} migration_msg_type_t;

/* ===========================================================================
 * Migration Context
 * ===========================================================================
 */

typedef struct {
    uint64_t                    magic;
    uint32_t                    version;
    migration_state_t           state;
    migration_direction_t       direction;
    migration_params_t          params;
    migration_status_t          status;
    migration_transport_ops_t   *transport;

    /* VM reference */
    void                        *vm;
    uint64_t                    vm_id;
    uint64_t                    guest_ram_size;

    /* Target host info */
    char                        target_host[256];
    uint16_t                    target_port;

    /* Subsystem contexts */
    void                        *precopy_ctx;
    void                        *postcopy_ctx;
    void                        *dirty_ctx;
    void                        *compress_ctx;
    void                        *pqc_ctx;

    /* State machine */
    migration_state_cb_t        state_callback;
    void                        *callback_data;

    /* Timing */
    uint64_t                    start_time_ns;
    uint64_t                    stop_time_ns;

    /* Bandwidth throttle */
    uint64_t                    throttle_bps;
    uint64_t                    bytes_this_window;
    uint64_t                    window_start_ns;

    /* Synchronization */
    bool                        cancel_requested;
    bool                        initialized;
} migration_ctx_t;

/* ===========================================================================
 * Migration API
 * ===========================================================================
 */

/**
 * Initialize a migration context.
 * @param ctx       Migration context to initialize
 * @param vm        VM to migrate
 * @param direction Outgoing (source) or incoming (target)
 * @return          0 on success
 */
int migration_init(migration_ctx_t *ctx, void *vm,
                   migration_direction_t direction);

/**
 * Set migration parameters.
 * @param ctx       Migration context
 * @param params    Parameters to apply
 * @return          0 on success
 */
int migration_set_params(migration_ctx_t *ctx,
                         const migration_params_t *params);

/**
 * Set the transport layer.
 * @param ctx       Migration context
 * @param transport Transport operations
 * @return          0 on success
 */
int migration_set_transport(migration_ctx_t *ctx,
                            migration_transport_ops_t *transport);

/**
 * Register a state change callback.
 * @param ctx       Migration context
 * @param cb        Callback function
 * @param user_data Opaque user data
 */
void migration_set_state_callback(migration_ctx_t *ctx,
                                  migration_state_cb_t cb,
                                  void *user_data);

/**
 * Start outgoing migration to a target host.
 * @param ctx       Migration context
 * @param host      Target hostname or IP
 * @param port      Target port
 * @return          0 on success
 */
int migration_start(migration_ctx_t *ctx, const char *host, uint16_t port);

/**
 * Start listening for incoming migration.
 * @param ctx       Migration context
 * @param bind_addr Address to bind to
 * @param port      Port to listen on
 * @return          0 on success
 */
int migration_listen(migration_ctx_t *ctx, const char *bind_addr,
                     uint16_t port);

/**
 * Cancel a migration in progress.
 * @param ctx   Migration context
 * @return      0 on success
 */
int migration_cancel(migration_ctx_t *ctx);

/**
 * Get current migration status.
 * @param ctx       Migration context
 * @param status    Output: current status
 * @return          0 on success
 */
int migration_get_status(const migration_ctx_t *ctx,
                         migration_status_t *status);

/**
 * Clean up migration context and release resources.
 * @param ctx   Migration context
 */
void migration_cleanup(migration_ctx_t *ctx);

/**
 * Get human-readable name for a migration state.
 */
const char *migration_state_name(migration_state_t state);

#endif /* QUANTAVIRT_MIGRATION_H */
