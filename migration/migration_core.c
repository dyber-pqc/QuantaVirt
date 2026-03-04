/* ===========================================================================
 * QuantaVirt Hypervisor - Migration Core State Machine
 * File: migration/migration_core.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Core migration state machine and orchestration layer.
 *
 * Manages the lifecycle of a VM live migration from source to target host.
 * Coordinates between memory transfer (precopy/postcopy), device state
 * serialization, vCPU state capture, and transport layers.
 *
 * State machine:
 *   IDLE -> SETUP -> PRECOPY -> STOP_AND_COPY -> COMPLETED
 *                            \-> POSTCOPY -> COMPLETED
 *   Any state -> FAILED / CANCELLED
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/vm.h>
#include <quantavirt/mm.h>
#include <quantavirt/log.h>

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
 * Data Structures
 * ===========================================================================
 */

/**
 * Migration status and progress tracking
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

/**
 * Migration parameters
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

/**
 * Migration transport operations (vtable)
 */
typedef struct {
    int  (*connect)(void *ctx, const char *host, uint16_t port);
    int  (*listen)(void *ctx, const char *bind_addr, uint16_t port);
    int  (*send)(void *ctx, const void *buf, size_t len);
    int  (*recv)(void *ctx, void *buf, size_t len);
    void (*close)(void *ctx);
    void *ctx;
} migration_transport_ops_t;

/**
 * Migration state transition callback
 */
typedef void (*migration_state_cb_t)(migration_state_t old_state,
                                     migration_state_t new_state,
                                     void *user_data);

/**
 * Core migration context
 */
typedef struct {
    uint64_t                magic;
    uint32_t                version;
    migration_state_t       state;
    migration_direction_t   direction;
    migration_params_t      params;
    migration_status_t      status;
    migration_transport_ops_t *transport;

    /* VM reference */
    void                    *vm;
    uint64_t                vm_id;
    uint64_t                guest_ram_size;

    /* Target host info */
    char                    target_host[256];
    uint16_t                target_port;

    /* Subsystem contexts */
    void                    *precopy_ctx;
    void                    *postcopy_ctx;
    void                    *dirty_ctx;
    void                    *compress_ctx;
    void                    *pqc_ctx;

    /* State machine */
    migration_state_cb_t    state_callback;
    void                    *callback_data;

    /* Timing */
    uint64_t                start_time_ns;
    uint64_t                stop_time_ns;

    /* Bandwidth throttle */
    uint64_t                throttle_bps;
    uint64_t                bytes_this_window;
    uint64_t                window_start_ns;

    /* Synchronization */
    bool                    cancel_requested;
    bool                    initialized;
} migration_ctx_t;

/**
 * Migration protocol header sent between source and target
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
 * Migration message types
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
 * State Transition Table
 * ===========================================================================
 */

/**
 * Valid state transitions.
 * Returns true if transition from 'from' to 'to' is allowed.
 */
static bool migration_transition_valid(migration_state_t from,
                                       migration_state_t to)
{
    switch (from) {
    case MIGRATION_STATE_IDLE:
        return (to == MIGRATION_STATE_SETUP);

    case MIGRATION_STATE_SETUP:
        return (to == MIGRATION_STATE_PRECOPY ||
                to == MIGRATION_STATE_FAILED ||
                to == MIGRATION_STATE_CANCELLED);

    case MIGRATION_STATE_PRECOPY:
        return (to == MIGRATION_STATE_STOP_AND_COPY ||
                to == MIGRATION_STATE_POSTCOPY ||
                to == MIGRATION_STATE_FAILED ||
                to == MIGRATION_STATE_CANCELLED);

    case MIGRATION_STATE_STOP_AND_COPY:
        return (to == MIGRATION_STATE_COMPLETED ||
                to == MIGRATION_STATE_FAILED ||
                to == MIGRATION_STATE_CANCELLED);

    case MIGRATION_STATE_POSTCOPY:
        return (to == MIGRATION_STATE_COMPLETED ||
                to == MIGRATION_STATE_FAILED ||
                to == MIGRATION_STATE_CANCELLED);

    case MIGRATION_STATE_COMPLETED:
    case MIGRATION_STATE_FAILED:
    case MIGRATION_STATE_CANCELLED:
        return (to == MIGRATION_STATE_IDLE);

    default:
        return false;
    }
}

/**
 * Get human-readable name for migration state
 */
static const char *migration_state_name(migration_state_t state)
{
    switch (state) {
    case MIGRATION_STATE_IDLE:          return "IDLE";
    case MIGRATION_STATE_SETUP:         return "SETUP";
    case MIGRATION_STATE_PRECOPY:       return "PRECOPY";
    case MIGRATION_STATE_STOP_AND_COPY: return "STOP_AND_COPY";
    case MIGRATION_STATE_POSTCOPY:      return "POSTCOPY";
    case MIGRATION_STATE_COMPLETED:     return "COMPLETED";
    case MIGRATION_STATE_FAILED:        return "FAILED";
    case MIGRATION_STATE_CANCELLED:     return "CANCELLED";
    default:                            return "UNKNOWN";
    }
}

/* ===========================================================================
 * Internal Helpers
 * ===========================================================================
 */

/**
 * Get current monotonic time in nanoseconds
 */
static uint64_t migration_get_time_ns(void)
{
    /* Platform-specific monotonic clock */
    return 0;  /* Placeholder: integrate with quantavirt timer subsystem */
}

/**
 * Compute elapsed milliseconds since start
 */
static uint64_t migration_elapsed_ms(migration_ctx_t *ctx)
{
    if (ctx->start_time_ns == 0)
        return 0;

    uint64_t now = migration_get_time_ns();
    return (now - ctx->start_time_ns) / 1000000ULL;
}

/**
 * Perform state transition with validation and callback
 */
static int migration_set_state(migration_ctx_t *ctx,
                               migration_state_t new_state)
{
    migration_state_t old_state;

    if (!ctx)
        return -EINVAL;

    old_state = ctx->state;

    if (old_state == new_state)
        return 0;

    if (!migration_transition_valid(old_state, new_state)) {
        pr_err("migration: invalid state transition %s -> %s\n",
               migration_state_name(old_state),
               migration_state_name(new_state));
        return -EINVAL;
    }

    pr_info("migration: state transition %s -> %s\n",
            migration_state_name(old_state),
            migration_state_name(new_state));

    ctx->state = new_state;
    ctx->status.state = new_state;

    if (ctx->state_callback)
        ctx->state_callback(old_state, new_state, ctx->callback_data);

    return 0;
}

/**
 * Set migration error with message
 */
static void migration_set_error(migration_ctx_t *ctx, int error_code,
                                const char *msg)
{
    if (!ctx)
        return;

    ctx->status.error_code = error_code;

    if (msg) {
        size_t len = 0;
        while (msg[len] && len < sizeof(ctx->status.error_msg) - 1)
            len++;
        for (size_t i = 0; i < len; i++)
            ctx->status.error_msg[i] = msg[i];
        ctx->status.error_msg[len] = '\0';
    }

    migration_set_state(ctx, MIGRATION_STATE_FAILED);
}

/**
 * Compute a simple checksum for protocol header integrity
 */
static uint32_t migration_compute_checksum(const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    uint32_t csum = 0;

    for (size_t i = 0; i < len; i++)
        csum = (csum << 5) + csum + p[i];

    return csum;
}

/**
 * Send a migration protocol message
 */
static int migration_send_msg(migration_ctx_t *ctx,
                              migration_msg_type_t type,
                              const void *payload, uint64_t payload_len)
{
    migration_header_t hdr;
    int ret;

    if (!ctx || !ctx->transport || !ctx->transport->send)
        return -EINVAL;

    hdr.magic = MIGRATION_MAGIC;
    hdr.version = MIGRATION_VERSION;
    hdr.msg_type = (uint32_t)type;
    hdr.payload_len = payload_len;
    hdr.sequence = ctx->status.pages_transferred;
    hdr.flags = 0;
    hdr.checksum = 0;

    if (payload && payload_len > 0)
        hdr.checksum = migration_compute_checksum(payload, payload_len);

    ret = ctx->transport->send(ctx->transport->ctx, &hdr, sizeof(hdr));
    if (ret < 0) {
        pr_err("migration: failed to send message header: %d\n", ret);
        return ret;
    }

    if (payload && payload_len > 0) {
        ret = ctx->transport->send(ctx->transport->ctx, payload, payload_len);
        if (ret < 0) {
            pr_err("migration: failed to send message payload: %d\n", ret);
            return ret;
        }
    }

    ctx->status.transferred_bytes += sizeof(hdr) + payload_len;
    return 0;
}

/**
 * Receive a migration protocol message
 */
static int migration_recv_msg(migration_ctx_t *ctx,
                              migration_header_t *hdr,
                              void *payload, uint64_t max_payload_len)
{
    int ret;

    if (!ctx || !ctx->transport || !ctx->transport->recv || !hdr)
        return -EINVAL;

    ret = ctx->transport->recv(ctx->transport->ctx, hdr, sizeof(*hdr));
    if (ret < 0) {
        pr_err("migration: failed to receive message header: %d\n", ret);
        return ret;
    }

    if (hdr->magic != MIGRATION_MAGIC) {
        pr_err("migration: invalid magic 0x%llx\n",
               (unsigned long long)hdr->magic);
        return -EPROTO;
    }

    if (hdr->version != MIGRATION_VERSION) {
        pr_err("migration: version mismatch: local=%u remote=%u\n",
               MIGRATION_VERSION, hdr->version);
        return -EPROTO;
    }

    if (hdr->payload_len > 0 && payload) {
        if (hdr->payload_len > max_payload_len) {
            pr_err("migration: payload too large: %llu > %llu\n",
                   (unsigned long long)hdr->payload_len,
                   (unsigned long long)max_payload_len);
            return -ENOSPC;
        }

        ret = ctx->transport->recv(ctx->transport->ctx,
                                   payload, hdr->payload_len);
        if (ret < 0) {
            pr_err("migration: failed to receive payload: %d\n", ret);
            return ret;
        }

        uint32_t csum = migration_compute_checksum(payload, hdr->payload_len);
        if (csum != hdr->checksum) {
            pr_err("migration: checksum mismatch: expected=%u got=%u\n",
                   hdr->checksum, csum);
            return -EIO;
        }
    }

    return 0;
}

/**
 * Apply bandwidth throttling
 */
static void migration_throttle(migration_ctx_t *ctx, uint64_t bytes_sent)
{
    if (!ctx || ctx->throttle_bps == 0)
        return;

    ctx->bytes_this_window += bytes_sent;

    uint64_t now_ns = migration_get_time_ns();
    uint64_t window_elapsed_ns = now_ns - ctx->window_start_ns;

    /* 100ms throttle window */
    if (window_elapsed_ns >= 100000000ULL) {
        ctx->bytes_this_window = 0;
        ctx->window_start_ns = now_ns;
        return;
    }

    /* Check if we exceeded the rate for this window */
    uint64_t max_bytes_window = (ctx->throttle_bps / 10);  /* per 100ms */
    if (ctx->bytes_this_window >= max_bytes_window) {
        /* Yield: in a real implementation, sleep until window expires */
        ctx->bytes_this_window = 0;
        ctx->window_start_ns = migration_get_time_ns();
    }
}

/**
 * Update transfer rate statistics
 */
static void migration_update_stats(migration_ctx_t *ctx)
{
    uint64_t elapsed = migration_elapsed_ms(ctx);

    if (elapsed > 0) {
        ctx->status.transfer_rate_bps =
            (ctx->status.transferred_bytes * 8 * 1000) / elapsed;
    }

    ctx->status.elapsed_ms = elapsed;
    ctx->status.remaining_bytes = ctx->status.total_bytes -
                                  ctx->status.transferred_bytes;

    /* Estimate downtime based on remaining data and current rate */
    if (ctx->status.transfer_rate_bps > 0) {
        ctx->status.downtime_ms =
            (ctx->status.remaining_bytes * 8 * 1000) /
            ctx->status.transfer_rate_bps;
    }
}

/* ===========================================================================
 * Default Parameters
 * ===========================================================================
 */

/**
 * Initialize migration parameters to safe defaults
 */
static void migration_params_defaults(migration_params_t *params)
{
    if (!params)
        return;

    params->max_bandwidth_mbps = MIGRATION_DEFAULT_BW_MBPS;
    params->max_downtime_ms = MIGRATION_MAX_DOWNTIME_MS;
    params->max_precopy_rounds = MIGRATION_MAX_PRECOPY_ROUNDS;
    params->convergence_threshold = MIGRATION_CONVERGENCE_THRESHOLD;
    params->capabilities = MIGRATION_CAP_PRECOPY |
                           MIGRATION_CAP_ZERO_PAGE |
                           MIGRATION_CAP_DIRTY_BITMAP;
    params->use_postcopy = false;
    params->use_compression = true;
    params->use_pqc = true;
    params->use_rdma = false;
    params->auto_converge = true;
}

/* ===========================================================================
 * Capability Negotiation
 * ===========================================================================
 */

/**
 * Exchange capabilities with peer during handshake
 */
static int migration_negotiate_capabilities(migration_ctx_t *ctx)
{
    uint32_t local_caps;
    uint32_t remote_caps;
    int ret;

    if (!ctx)
        return -EINVAL;

    local_caps = ctx->params.capabilities;

    if (ctx->direction == MIGRATION_DIR_OUTGOING) {
        /* Source sends capabilities first */
        ret = migration_send_msg(ctx, MIG_MSG_CAPABILITIES,
                                 &local_caps, sizeof(local_caps));
        if (ret < 0)
            return ret;

        migration_header_t hdr;
        ret = migration_recv_msg(ctx, &hdr,
                                 &remote_caps, sizeof(remote_caps));
        if (ret < 0)
            return ret;
    } else {
        /* Target receives first */
        migration_header_t hdr;
        ret = migration_recv_msg(ctx, &hdr,
                                 &remote_caps, sizeof(remote_caps));
        if (ret < 0)
            return ret;

        ret = migration_send_msg(ctx, MIG_MSG_CAPABILITIES,
                                 &local_caps, sizeof(local_caps));
        if (ret < 0)
            return ret;
    }

    /* Use intersection of capabilities */
    ctx->params.capabilities = local_caps & remote_caps;

    pr_info("migration: negotiated capabilities: 0x%x "
            "(local=0x%x remote=0x%x)\n",
            ctx->params.capabilities, local_caps, remote_caps);

    /* Update feature flags based on negotiated caps */
    ctx->params.use_postcopy =
        (ctx->params.capabilities & MIGRATION_CAP_POSTCOPY) != 0;
    ctx->params.use_compression =
        (ctx->params.capabilities & MIGRATION_CAP_COMPRESSION) != 0;
    ctx->params.use_rdma =
        (ctx->params.capabilities & MIGRATION_CAP_RDMA) != 0;

    return 0;
}

/* ===========================================================================
 * Setup Phase
 * ===========================================================================
 */

/**
 * Perform handshake with peer
 */
static int migration_handshake(migration_ctx_t *ctx)
{
    int ret;

    if (!ctx)
        return -EINVAL;

    pr_info("migration: performing handshake with %s:%u\n",
            ctx->target_host, ctx->target_port);

    /* Send handshake message */
    ret = migration_send_msg(ctx, MIG_MSG_HANDSHAKE, NULL, 0);
    if (ret < 0) {
        pr_err("migration: handshake send failed: %d\n", ret);
        return ret;
    }

    /* Receive handshake response */
    migration_header_t hdr;
    ret = migration_recv_msg(ctx, &hdr, NULL, 0);
    if (ret < 0) {
        pr_err("migration: handshake recv failed: %d\n", ret);
        return ret;
    }

    if (hdr.msg_type != MIG_MSG_HANDSHAKE) {
        pr_err("migration: unexpected handshake response type: %u\n",
               hdr.msg_type);
        return -EPROTO;
    }

    /* Negotiate capabilities */
    ret = migration_negotiate_capabilities(ctx);
    if (ret < 0)
        return ret;

    pr_info("migration: handshake completed successfully\n");
    return 0;
}

/**
 * Perform setup phase: connect, handshake, initialize subsystems
 */
static int migration_do_setup(migration_ctx_t *ctx)
{
    int ret;

    if (!ctx)
        return -EINVAL;

    ret = migration_set_state(ctx, MIGRATION_STATE_SETUP);
    if (ret < 0)
        return ret;

    /* Connect transport to target */
    if (ctx->direction == MIGRATION_DIR_OUTGOING) {
        if (!ctx->transport || !ctx->transport->connect) {
            migration_set_error(ctx, -ENODEV,
                                "no transport configured");
            return -ENODEV;
        }

        ret = ctx->transport->connect(ctx->transport->ctx,
                                      ctx->target_host,
                                      ctx->target_port);
        if (ret < 0) {
            migration_set_error(ctx, ret,
                                "transport connect failed");
            return ret;
        }
    }

    /* Perform protocol handshake */
    ret = migration_handshake(ctx);
    if (ret < 0) {
        migration_set_error(ctx, ret, "handshake failed");
        return ret;
    }

    /* Calculate total guest RAM to transfer */
    ctx->status.total_bytes = ctx->guest_ram_size;
    ctx->status.remaining_bytes = ctx->guest_ram_size;

    /* Set bandwidth throttle */
    ctx->throttle_bps = ctx->params.max_bandwidth_mbps * 1000000ULL / 8;
    ctx->window_start_ns = migration_get_time_ns();
    ctx->bytes_this_window = 0;

    pr_info("migration: setup complete, guest RAM = %llu MB\n",
            (unsigned long long)(ctx->guest_ram_size / (1024 * 1024)));

    return 0;
}

/* ===========================================================================
 * Precopy Phase
 * ===========================================================================
 */

/**
 * Run the iterative precopy loop
 */
static int migration_do_precopy(migration_ctx_t *ctx)
{
    uint32_t round;
    int ret;

    if (!ctx)
        return -EINVAL;

    ret = migration_set_state(ctx, MIGRATION_STATE_PRECOPY);
    if (ret < 0)
        return ret;

    pr_info("migration: starting precopy phase\n");

    for (round = 0; round < ctx->params.max_precopy_rounds; round++) {
        if (ctx->cancel_requested) {
            pr_info("migration: cancelled during precopy round %u\n", round);
            migration_set_state(ctx, MIGRATION_STATE_CANCELLED);
            return -ECANCELED;
        }

        ctx->status.precopy_rounds = round + 1;

        pr_debug("migration: precopy round %u/%u\n",
                 round + 1, ctx->params.max_precopy_rounds);

        /*
         * In a full implementation, this calls into precopy_iterate()
         * to transfer dirty pages for this round.
         *
         * Placeholder: the precopy subsystem handles the actual
         * dirty page transfer. Here we coordinate the rounds.
         */

        migration_update_stats(ctx);
        migration_throttle(ctx, 0);

        /*
         * Check convergence: if the dirty rate is low enough that
         * remaining pages can be transferred within the downtime
         * budget, proceed to stop-and-copy.
         */
        if (ctx->status.dirty_pages_rate <=
            ctx->params.convergence_threshold) {
            pr_info("migration: converged at round %u "
                    "(dirty_rate=%llu pages/s)\n",
                    round + 1,
                    (unsigned long long)ctx->status.dirty_pages_rate);
            break;
        }

        /* Check if we should switch to postcopy mode */
        if (ctx->params.use_postcopy &&
            round >= ctx->params.max_precopy_rounds / 2) {
            pr_info("migration: switching to postcopy mode at round %u\n",
                    round + 1);
            return migration_set_state(ctx, MIGRATION_STATE_POSTCOPY);
        }
    }

    if (round >= ctx->params.max_precopy_rounds) {
        if (ctx->params.use_postcopy) {
            pr_warn("migration: precopy did not converge, "
                    "switching to postcopy\n");
            return migration_set_state(ctx, MIGRATION_STATE_POSTCOPY);
        }

        if (ctx->params.auto_converge) {
            pr_warn("migration: precopy did not converge, "
                    "proceeding with stop-and-copy anyway\n");
        } else {
            migration_set_error(ctx, -EAGAIN,
                                "precopy did not converge");
            return -EAGAIN;
        }
    }

    return 0;
}

/* ===========================================================================
 * Stop-and-Copy Phase
 * ===========================================================================
 */

/**
 * Stop vCPUs and transfer final state
 */
static int migration_do_stop_and_copy(migration_ctx_t *ctx)
{
    int ret;

    if (!ctx)
        return -EINVAL;

    ret = migration_set_state(ctx, MIGRATION_STATE_STOP_AND_COPY);
    if (ret < 0)
        return ret;

    ctx->stop_time_ns = migration_get_time_ns();
    pr_info("migration: stop-and-copy phase started\n");

    if (ctx->cancel_requested) {
        migration_set_state(ctx, MIGRATION_STATE_CANCELLED);
        return -ECANCELED;
    }

    /*
     * 1. Stop all vCPUs
     * In a full implementation: vm_pause(ctx->vm);
     */
    pr_info("migration: vCPUs stopped\n");

    /*
     * 2. Send final dirty pages
     * In a full implementation, this calls precopy_finalize()
     * to collect and send the last set of dirty pages.
     */
    pr_debug("migration: sending final dirty pages\n");

    /*
     * 3. Send device state
     * Serialize all virtual device states (virtio, PCI, etc.)
     */
    pr_debug("migration: sending device state\n");
    ret = migration_send_msg(ctx, MIG_MSG_DEVICE_STATE, NULL, 0);
    if (ret < 0) {
        migration_set_error(ctx, ret, "failed to send device state");
        return ret;
    }

    /*
     * 4. Send vCPU state
     * Serialize all vCPU register states
     */
    pr_debug("migration: sending vCPU state\n");
    ret = migration_send_msg(ctx, MIG_MSG_VCPU_STATE, NULL, 0);
    if (ret < 0) {
        migration_set_error(ctx, ret, "failed to send vCPU state");
        return ret;
    }

    /*
     * 5. Send completion marker
     */
    ret = migration_send_msg(ctx, MIG_MSG_COMPLETE, NULL, 0);
    if (ret < 0) {
        migration_set_error(ctx, ret, "failed to send completion");
        return ret;
    }

    /* Record actual downtime */
    uint64_t downtime_ns = migration_get_time_ns() - ctx->stop_time_ns;
    ctx->status.downtime_ms = downtime_ns / 1000000ULL;

    pr_info("migration: stop-and-copy complete, downtime=%llu ms\n",
            (unsigned long long)ctx->status.downtime_ms);

    return 0;
}

/* ===========================================================================
 * Postcopy Phase
 * ===========================================================================
 */

/**
 * Run postcopy phase (demand-paged migration)
 */
static int migration_do_postcopy(migration_ctx_t *ctx)
{
    int ret;

    if (!ctx)
        return -EINVAL;

    ret = migration_set_state(ctx, MIGRATION_STATE_POSTCOPY);
    if (ret < 0)
        return ret;

    pr_info("migration: postcopy phase started\n");

    /*
     * In postcopy mode:
     * 1. Stop vCPUs briefly
     * 2. Transfer vCPU and device state
     * 3. Resume vCPUs on target
     * 4. Handle page faults from target on demand
     * 5. Push remaining pages in background
     *
     * This coordination is handled by the postcopy subsystem.
     * Here we just manage the state transitions.
     */

    /* Send device and vCPU state first (brief stop) */
    ctx->stop_time_ns = migration_get_time_ns();

    ret = migration_send_msg(ctx, MIG_MSG_DEVICE_STATE, NULL, 0);
    if (ret < 0) {
        migration_set_error(ctx, ret,
                            "postcopy: failed to send device state");
        return ret;
    }

    ret = migration_send_msg(ctx, MIG_MSG_VCPU_STATE, NULL, 0);
    if (ret < 0) {
        migration_set_error(ctx, ret,
                            "postcopy: failed to send vCPU state");
        return ret;
    }

    uint64_t downtime_ns = migration_get_time_ns() - ctx->stop_time_ns;
    ctx->status.downtime_ms = downtime_ns / 1000000ULL;

    pr_info("migration: postcopy switchover downtime=%llu ms\n",
            (unsigned long long)ctx->status.downtime_ms);

    /*
     * Now the postcopy subsystem takes over to handle
     * demand-page faults and background pushing.
     * This continues until all pages are transferred.
     */

    return 0;
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

/**
 * Initialize the migration subsystem
 *
 * @return  0 on success, negative errno on failure
 */
int migration_init(void)
{
    pr_info("migration: subsystem initialized (version %d)\n",
            MIGRATION_VERSION);
    return 0;
}

/**
 * Create a new migration context
 *
 * @param vm            Opaque VM handle
 * @param vm_id         VM identifier
 * @param ram_size      Guest RAM size in bytes
 * @return              Allocated context, or NULL on failure
 */
migration_ctx_t *migration_create(void *vm, uint64_t vm_id,
                                  uint64_t ram_size)
{
    migration_ctx_t *ctx;

    ctx = kzalloc(sizeof(*ctx), 0);
    if (!ctx) {
        pr_err("migration: failed to allocate context\n");
        return NULL;
    }

    ctx->magic = MIGRATION_MAGIC;
    ctx->version = MIGRATION_VERSION;
    ctx->state = MIGRATION_STATE_IDLE;
    ctx->status.state = MIGRATION_STATE_IDLE;
    ctx->direction = MIGRATION_DIR_OUTGOING;
    ctx->vm = vm;
    ctx->vm_id = vm_id;
    ctx->guest_ram_size = ram_size;
    ctx->cancel_requested = false;
    ctx->initialized = true;

    migration_params_defaults(&ctx->params);

    pr_info("migration: context created for VM %llu "
            "(RAM=%llu MB)\n",
            (unsigned long long)vm_id,
            (unsigned long long)(ram_size / (1024 * 1024)));

    return ctx;
}

/**
 * Destroy a migration context and free resources
 *
 * @param ctx   Migration context to destroy
 */
void migration_destroy(migration_ctx_t *ctx)
{
    if (!ctx)
        return;

    if (ctx->magic != MIGRATION_MAGIC) {
        pr_err("migration: destroy called with invalid context\n");
        return;
    }

    if (ctx->state != MIGRATION_STATE_IDLE &&
        ctx->state != MIGRATION_STATE_COMPLETED &&
        ctx->state != MIGRATION_STATE_FAILED &&
        ctx->state != MIGRATION_STATE_CANCELLED) {
        pr_warn("migration: destroying context in active state %s\n",
                migration_state_name(ctx->state));
    }

    /* Close transport if still open */
    if (ctx->transport && ctx->transport->close)
        ctx->transport->close(ctx->transport->ctx);

    ctx->magic = 0;
    ctx->initialized = false;

    kfree(ctx);
    pr_debug("migration: context destroyed\n");
}

/**
 * Set migration parameters
 *
 * @param ctx       Migration context
 * @param params    Parameters to apply
 * @return          0 on success, negative errno on failure
 */
int migration_set_params(migration_ctx_t *ctx,
                         const migration_params_t *params)
{
    if (!ctx || !params)
        return -EINVAL;

    if (ctx->state != MIGRATION_STATE_IDLE) {
        pr_err("migration: cannot change params in state %s\n",
               migration_state_name(ctx->state));
        return -EBUSY;
    }

    if (params->max_bandwidth_mbps > MIGRATION_MAX_BANDWIDTH_MBPS) {
        pr_err("migration: bandwidth %llu exceeds max %u Mbps\n",
               (unsigned long long)params->max_bandwidth_mbps,
               MIGRATION_MAX_BANDWIDTH_MBPS);
        return -EINVAL;
    }

    if (params->max_downtime_ms < MIGRATION_MIN_DOWNTIME_MS) {
        pr_err("migration: downtime %llu below minimum %u ms\n",
               (unsigned long long)params->max_downtime_ms,
               MIGRATION_MIN_DOWNTIME_MS);
        return -EINVAL;
    }

    ctx->params = *params;

    pr_info("migration: params set - bw=%llu Mbps, downtime=%llu ms, "
            "postcopy=%s, compression=%s, pqc=%s\n",
            (unsigned long long)params->max_bandwidth_mbps,
            (unsigned long long)params->max_downtime_ms,
            params->use_postcopy ? "yes" : "no",
            params->use_compression ? "yes" : "no",
            params->use_pqc ? "yes" : "no");

    return 0;
}

/**
 * Set the transport layer for migration
 *
 * @param ctx       Migration context
 * @param ops       Transport operations vtable
 * @return          0 on success
 */
int migration_set_transport(migration_ctx_t *ctx,
                            migration_transport_ops_t *ops)
{
    if (!ctx || !ops)
        return -EINVAL;

    if (ctx->state != MIGRATION_STATE_IDLE) {
        pr_err("migration: cannot set transport in state %s\n",
               migration_state_name(ctx->state));
        return -EBUSY;
    }

    ctx->transport = ops;
    pr_debug("migration: transport layer configured\n");
    return 0;
}

/**
 * Set state transition callback
 *
 * @param ctx           Migration context
 * @param callback      Callback function
 * @param user_data     Opaque user data passed to callback
 * @return              0 on success
 */
int migration_set_state_callback(migration_ctx_t *ctx,
                                 migration_state_cb_t callback,
                                 void *user_data)
{
    if (!ctx)
        return -EINVAL;

    ctx->state_callback = callback;
    ctx->callback_data = user_data;
    return 0;
}

/**
 * Start migration to target host
 *
 * @param ctx           Migration context
 * @param target_host   Target hostname or IP address
 * @param target_port   Target migration port
 * @return              0 on success, negative errno on failure
 */
int migration_start(migration_ctx_t *ctx, const char *target_host,
                    uint16_t target_port)
{
    int ret;

    if (!ctx || !target_host)
        return -EINVAL;

    if (ctx->state != MIGRATION_STATE_IDLE) {
        pr_err("migration: cannot start in state %s\n",
               migration_state_name(ctx->state));
        return -EBUSY;
    }

    /* Store target info */
    size_t host_len = 0;
    while (target_host[host_len] && host_len < sizeof(ctx->target_host) - 1)
        host_len++;
    for (size_t i = 0; i < host_len; i++)
        ctx->target_host[i] = target_host[i];
    ctx->target_host[host_len] = '\0';
    ctx->target_port = target_port;

    ctx->direction = MIGRATION_DIR_OUTGOING;
    ctx->cancel_requested = false;
    ctx->start_time_ns = migration_get_time_ns();

    pr_info("migration: starting migration of VM %llu to %s:%u\n",
            (unsigned long long)ctx->vm_id,
            ctx->target_host, ctx->target_port);

    /* Phase 1: Setup */
    ret = migration_do_setup(ctx);
    if (ret < 0)
        return ret;

    /* Phase 2: Precopy */
    ret = migration_do_precopy(ctx);
    if (ret < 0)
        return ret;

    /* Phase 3: Stop-and-copy or postcopy */
    if (ctx->state == MIGRATION_STATE_POSTCOPY) {
        ret = migration_do_postcopy(ctx);
    } else {
        ret = migration_do_stop_and_copy(ctx);
    }
    if (ret < 0)
        return ret;

    /* Mark completed */
    ret = migration_set_state(ctx, MIGRATION_STATE_COMPLETED);
    if (ret < 0)
        return ret;

    migration_update_stats(ctx);

    pr_info("migration: completed successfully in %llu ms "
            "(transferred=%llu MB, downtime=%llu ms)\n",
            (unsigned long long)ctx->status.elapsed_ms,
            (unsigned long long)(ctx->status.transferred_bytes /
                                 (1024 * 1024)),
            (unsigned long long)ctx->status.downtime_ms);

    return 0;
}

/**
 * Cancel an in-progress migration
 *
 * @param ctx   Migration context
 * @return      0 on success, negative errno on failure
 */
int migration_cancel(migration_ctx_t *ctx)
{
    if (!ctx)
        return -EINVAL;

    if (ctx->state == MIGRATION_STATE_IDLE ||
        ctx->state == MIGRATION_STATE_COMPLETED ||
        ctx->state == MIGRATION_STATE_FAILED ||
        ctx->state == MIGRATION_STATE_CANCELLED) {
        pr_warn("migration: cancel called in terminal state %s\n",
                migration_state_name(ctx->state));
        return -EINVAL;
    }

    pr_info("migration: cancellation requested in state %s\n",
            migration_state_name(ctx->state));

    ctx->cancel_requested = true;

    /* Send cancel message to peer */
    migration_send_msg(ctx, MIG_MSG_CANCEL, NULL, 0);

    /* Transition to cancelled */
    migration_set_state(ctx, MIGRATION_STATE_CANCELLED);

    /*
     * Resume vCPUs if they were stopped.
     * In a full implementation: vm_resume(ctx->vm);
     */

    return 0;
}

/**
 * Get migration status and progress
 *
 * @param ctx       Migration context
 * @param status    Output status structure
 * @return          0 on success
 */
int migration_get_status(migration_ctx_t *ctx,
                         migration_status_t *status)
{
    if (!ctx || !status)
        return -EINVAL;

    migration_update_stats(ctx);
    *status = ctx->status;
    return 0;
}

/**
 * Get current migration state
 *
 * @param ctx   Migration context
 * @return      Current state
 */
migration_state_t migration_get_state(migration_ctx_t *ctx)
{
    if (!ctx)
        return MIGRATION_STATE_IDLE;

    return ctx->state;
}

/**
 * Accept an incoming migration on the target side
 *
 * @param ctx       Migration context
 * @param bind_addr Address to bind listener
 * @param port      Port to listen on
 * @return          0 on success
 */
int migration_accept(migration_ctx_t *ctx, const char *bind_addr,
                     uint16_t port)
{
    int ret;

    if (!ctx || !bind_addr)
        return -EINVAL;

    if (ctx->state != MIGRATION_STATE_IDLE) {
        pr_err("migration: cannot accept in state %s\n",
               migration_state_name(ctx->state));
        return -EBUSY;
    }

    ctx->direction = MIGRATION_DIR_INCOMING;

    if (!ctx->transport || !ctx->transport->listen) {
        pr_err("migration: no transport configured for listening\n");
        return -ENODEV;
    }

    pr_info("migration: listening for incoming migration on %s:%u\n",
            bind_addr, port);

    ret = ctx->transport->listen(ctx->transport->ctx, bind_addr, port);
    if (ret < 0) {
        migration_set_error(ctx, ret, "failed to listen");
        return ret;
    }

    /* Setup phase for incoming */
    ret = migration_set_state(ctx, MIGRATION_STATE_SETUP);
    if (ret < 0)
        return ret;

    /* Receive handshake */
    migration_header_t hdr;
    ret = migration_recv_msg(ctx, &hdr, NULL, 0);
    if (ret < 0) {
        migration_set_error(ctx, ret, "incoming handshake failed");
        return ret;
    }

    /* Send handshake response */
    ret = migration_send_msg(ctx, MIG_MSG_HANDSHAKE, NULL, 0);
    if (ret < 0)
        return ret;

    /* Negotiate capabilities */
    ret = migration_negotiate_capabilities(ctx);
    if (ret < 0)
        return ret;

    pr_info("migration: incoming migration accepted\n");
    return 0;
}

/**
 * Reset migration context for reuse
 *
 * @param ctx   Migration context
 * @return      0 on success
 */
int migration_reset(migration_ctx_t *ctx)
{
    if (!ctx)
        return -EINVAL;

    if (ctx->state != MIGRATION_STATE_COMPLETED &&
        ctx->state != MIGRATION_STATE_FAILED &&
        ctx->state != MIGRATION_STATE_CANCELLED) {
        pr_err("migration: cannot reset in state %s\n",
               migration_state_name(ctx->state));
        return -EBUSY;
    }

    /* Close transport */
    if (ctx->transport && ctx->transport->close)
        ctx->transport->close(ctx->transport->ctx);

    /* Reset status */
    migration_status_t zero_status = {0};
    ctx->status = zero_status;
    ctx->state = MIGRATION_STATE_IDLE;
    ctx->status.state = MIGRATION_STATE_IDLE;
    ctx->cancel_requested = false;
    ctx->start_time_ns = 0;
    ctx->stop_time_ns = 0;
    ctx->bytes_this_window = 0;
    ctx->window_start_ns = 0;

    pr_info("migration: context reset to idle\n");
    return 0;
}

/**
 * Shutdown the migration subsystem
 */
void migration_shutdown(void)
{
    pr_info("migration: subsystem shutdown\n");
}
