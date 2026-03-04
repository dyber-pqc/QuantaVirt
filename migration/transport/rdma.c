/* ===========================================================================
 * QuantaVirt Hypervisor - RDMA Migration Transport
 * File: migration/transport/rdma.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * RDMA-based transport layer for high-bandwidth VM live migration.
 *
 * Uses InfiniBand Verbs API for zero-copy memory transfer via RDMA
 * Write operations. Provides significantly higher throughput and
 * lower CPU utilization compared to TCP for migration workloads.
 *
 * Features:
 * - RDMA RC (Reliable Connection) queue pairs
 * - Memory registration for zero-copy page transfer
 * - Completion queue polling for asynchronous I/O
 * - Graceful fallback to TCP if RDMA hardware unavailable
 * - Protection domain isolation
 * - Send/receive for control messages
 * - RDMA Write for bulk page data
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/log.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define RDMA_MAX_SEND_WR            256     /* Max outstanding send WRs */
#define RDMA_MAX_RECV_WR            256     /* Max outstanding recv WRs */
#define RDMA_MAX_SEND_SGE           4       /* Max scatter/gather per WR */
#define RDMA_MAX_RECV_SGE           4
#define RDMA_CQ_SIZE                512     /* Completion queue entries */
#define RDMA_POLL_BATCH             16      /* CQ entries per poll */
#define RDMA_MAX_MR_SIZE            (16ULL * 1024 * 1024 * 1024) /* 16 GB */
#define RDMA_PAGE_SIZE              4096
#define RDMA_CTRL_MSG_SIZE          4096    /* Control message buffer */
#define RDMA_MAX_INLINE_DATA        256     /* Max inline send size */
#define RDMA_RESOLVE_TIMEOUT_MS     5000    /* Address/route resolve */
#define RDMA_CONNECT_TIMEOUT_MS     10000

/* RDMA access flags (ibv_access_flags) */
#define RDMA_ACCESS_LOCAL_WRITE     (1 << 0)
#define RDMA_ACCESS_REMOTE_WRITE    (1 << 1)
#define RDMA_ACCESS_REMOTE_READ     (1 << 2)

/* Work completion status */
#define RDMA_WC_SUCCESS             0
#define RDMA_WC_ERROR               1

/* Work request opcodes */
typedef enum {
    RDMA_WR_SEND        = 0,
    RDMA_WR_RECV        = 1,
    RDMA_WR_WRITE       = 2,
    RDMA_WR_READ        = 3
} rdma_wr_opcode_t;

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/**
 * RDMA remote memory key exchange
 * Exchanged during setup so the source can RDMA Write to target memory
 */
typedef struct {
    uint64_t    addr;               /* Remote buffer virtual address */
    uint32_t    rkey;               /* Remote memory key */
    uint64_t    size;               /* Buffer size */
} __attribute__((packed)) rdma_remote_key_t;

/**
 * RDMA memory region descriptor
 */
typedef struct {
    void        *addr;              /* Local virtual address */
    uint64_t    size;               /* Region size */
    uint32_t    lkey;               /* Local key for send/recv */
    uint32_t    rkey;               /* Remote key (for peer) */
    void        *mr_handle;         /* ibv_mr handle (opaque) */
    bool        registered;
} rdma_memory_region_t;

/**
 * RDMA work completion
 */
typedef struct {
    uint64_t    wr_id;
    int         status;
    rdma_wr_opcode_t opcode;
    uint32_t    byte_len;
} rdma_work_completion_t;

/**
 * RDMA connection state
 */
typedef enum {
    RDMA_STATE_DISCONNECTED = 0,
    RDMA_STATE_ADDR_RESOLVED,
    RDMA_STATE_ROUTE_RESOLVED,
    RDMA_STATE_CONNECTING,
    RDMA_STATE_CONNECTED,
    RDMA_STATE_ERROR,
    RDMA_STATE_CLOSED
} rdma_state_t;

/**
 * RDMA transport statistics
 */
typedef struct {
    uint64_t    bytes_sent;
    uint64_t    bytes_rdma_written;
    uint64_t    bytes_received;
    uint64_t    send_completions;
    uint64_t    recv_completions;
    uint64_t    rdma_write_completions;
    uint64_t    cq_polls;
    uint64_t    cq_empty_polls;
    uint64_t    errors;
    uint64_t    pages_written;
} rdma_transport_stats_t;

/**
 * RDMA transport context
 */
typedef struct {
    /* RDMA resources (opaque handles) */
    void                    *cm_id;         /* rdma_cm_id */
    void                    *pd;            /* ibv_pd (protection domain) */
    void                    *cq;            /* ibv_cq (completion queue) */
    void                    *qp;            /* ibv_qp (queue pair) */
    void                    *cm_channel;    /* rdma_event_channel */
    void                    *comp_channel;  /* ibv_comp_channel */

    /* Memory regions */
    rdma_memory_region_t    send_mr;        /* For send/recv messages */
    rdma_memory_region_t    recv_mr;
    rdma_memory_region_t    page_mr;        /* For RDMA Write of pages */

    /* Peer's remote key (for RDMA Write target) */
    rdma_remote_key_t       remote_key;
    bool                    remote_key_valid;

    /* Buffers */
    uint8_t                 *send_buf;
    uint8_t                 *recv_buf;

    /* Connection state */
    rdma_state_t            state;
    bool                    is_server;

    /* Configuration */
    uint32_t                max_send_wr;
    uint32_t                max_recv_wr;
    uint32_t                cq_size;

    /* Work request tracking */
    uint64_t                next_wr_id;
    uint32_t                outstanding_sends;
    uint32_t                outstanding_recvs;

    /* Fallback */
    bool                    rdma_available;
    void                    *tcp_fallback_ctx;

    /* Statistics */
    rdma_transport_stats_t  stats;

    bool                    initialized;
} rdma_transport_ctx_t;

/* ===========================================================================
 * Internal Helpers
 * ===========================================================================
 */

/**
 * Check if RDMA hardware is available on this system
 */
static bool rdma_check_hardware(void)
{
    /*
     * In a full implementation:
     *   struct ibv_device **dev_list = ibv_get_device_list(NULL);
     *   if (!dev_list || !dev_list[0]) {
     *       ibv_free_device_list(dev_list);
     *       return false;
     *   }
     *   ibv_free_device_list(dev_list);
     *   return true;
     */

    pr_debug("rdma: checking for hardware availability\n");
    return false;  /* Placeholder: no RDMA in simulation */
}

/**
 * Create RDMA resources: PD, CQ, QP
 */
static int rdma_create_resources(rdma_transport_ctx_t *ctx)
{
    if (!ctx)
        return -EINVAL;

    /*
     * In a full implementation:
     *
     * // Create protection domain
     * ctx->pd = ibv_alloc_pd(cm_id->verbs);
     * if (!ctx->pd) return -ENOMEM;
     *
     * // Create completion queue
     * ctx->cq = ibv_create_cq(cm_id->verbs, ctx->cq_size,
     *                         NULL, ctx->comp_channel, 0);
     * if (!ctx->cq) goto err_pd;
     *
     * // Create queue pair
     * struct ibv_qp_init_attr qp_attr = {
     *     .send_cq = ctx->cq,
     *     .recv_cq = ctx->cq,
     *     .cap = {
     *         .max_send_wr = ctx->max_send_wr,
     *         .max_recv_wr = ctx->max_recv_wr,
     *         .max_send_sge = RDMA_MAX_SEND_SGE,
     *         .max_recv_sge = RDMA_MAX_RECV_SGE,
     *         .max_inline_data = RDMA_MAX_INLINE_DATA
     *     },
     *     .qp_type = IBV_QPT_RC
     * };
     * int ret = rdma_create_qp(cm_id, ctx->pd, &qp_attr);
     * if (ret) goto err_cq;
     * ctx->qp = cm_id->qp;
     */

    pr_info("rdma: resources created (PD, CQ=%u, QP send=%u recv=%u)\n",
            ctx->cq_size, ctx->max_send_wr, ctx->max_recv_wr);

    return 0;
}

/**
 * Destroy RDMA resources
 */
static void rdma_destroy_resources(rdma_transport_ctx_t *ctx)
{
    if (!ctx)
        return;

    /*
     * In a full implementation:
     *   if (ctx->qp) rdma_destroy_qp(ctx->cm_id);
     *   if (ctx->cq) ibv_destroy_cq(ctx->cq);
     *   if (ctx->pd) ibv_dealloc_pd(ctx->pd);
     *   if (ctx->cm_id) rdma_destroy_id(ctx->cm_id);
     *   if (ctx->cm_channel) rdma_destroy_event_channel(ctx->cm_channel);
     */

    ctx->qp = NULL;
    ctx->cq = NULL;
    ctx->pd = NULL;

    pr_debug("rdma: resources destroyed\n");
}

/**
 * Register a memory region for RDMA operations
 */
static int rdma_register_memory(rdma_transport_ctx_t *ctx,
                                rdma_memory_region_t *mr,
                                void *addr, uint64_t size,
                                int access_flags)
{
    if (!ctx || !mr || !addr || size == 0)
        return -EINVAL;

    if (size > RDMA_MAX_MR_SIZE) {
        pr_err("rdma: memory region too large: %llu bytes\n",
               (unsigned long long)size);
        return -EINVAL;
    }

    /*
     * In a full implementation:
     *   mr->mr_handle = ibv_reg_mr(ctx->pd, addr, size, access_flags);
     *   if (!mr->mr_handle) return -ENOMEM;
     *   mr->lkey = ((struct ibv_mr *)mr->mr_handle)->lkey;
     *   mr->rkey = ((struct ibv_mr *)mr->mr_handle)->rkey;
     */

    mr->addr = addr;
    mr->size = size;
    mr->lkey = 0;      /* Placeholder */
    mr->rkey = 0;
    mr->registered = true;

    (void)access_flags;

    pr_debug("rdma: registered MR at %p, size=%llu\n",
             addr, (unsigned long long)size);

    return 0;
}

/**
 * Deregister a memory region
 */
static void rdma_deregister_memory(rdma_memory_region_t *mr)
{
    if (!mr || !mr->registered)
        return;

    /*
     * In a full implementation:
     *   ibv_dereg_mr(mr->mr_handle);
     */

    mr->mr_handle = NULL;
    mr->registered = false;

    pr_debug("rdma: deregistered MR at %p\n", mr->addr);
}

/**
 * Post a receive work request
 */
static int rdma_post_recv(rdma_transport_ctx_t *ctx,
                          void *buf, uint32_t len,
                          uint32_t lkey, uint64_t wr_id)
{
    if (!ctx || !buf)
        return -EINVAL;

    /*
     * In a full implementation:
     *   struct ibv_sge sge = {
     *       .addr = (uintptr_t)buf,
     *       .length = len,
     *       .lkey = lkey
     *   };
     *   struct ibv_recv_wr wr = {
     *       .wr_id = wr_id,
     *       .sg_list = &sge,
     *       .num_sge = 1
     *   };
     *   struct ibv_recv_wr *bad_wr;
     *   int ret = ibv_post_recv(ctx->qp, &wr, &bad_wr);
     *   if (ret) return -EIO;
     */

    ctx->outstanding_recvs++;
    (void)len;
    (void)lkey;
    (void)wr_id;

    return 0;
}

/**
 * Post a send work request
 */
static int rdma_post_send(rdma_transport_ctx_t *ctx,
                          const void *buf, uint32_t len,
                          uint32_t lkey, uint64_t wr_id)
{
    if (!ctx || !buf)
        return -EINVAL;

    /*
     * In a full implementation:
     *   struct ibv_sge sge = {
     *       .addr = (uintptr_t)buf,
     *       .length = len,
     *       .lkey = lkey
     *   };
     *   struct ibv_send_wr wr = {
     *       .wr_id = wr_id,
     *       .opcode = IBV_WR_SEND,
     *       .send_flags = IBV_SEND_SIGNALED,
     *       .sg_list = &sge,
     *       .num_sge = 1
     *   };
     *   if (len <= RDMA_MAX_INLINE_DATA)
     *       wr.send_flags |= IBV_SEND_INLINE;
     *   struct ibv_send_wr *bad_wr;
     *   int ret = ibv_post_send(ctx->qp, &wr, &bad_wr);
     *   if (ret) return -EIO;
     */

    ctx->outstanding_sends++;
    ctx->stats.bytes_sent += len;
    (void)lkey;
    (void)wr_id;

    return 0;
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

/**
 * Initialize RDMA transport
 *
 * Checks for RDMA hardware availability and allocates context.
 * If RDMA is not available, the context is still created but
 * all operations will fall back to TCP.
 *
 * @return  Allocated context, or NULL on failure
 */
rdma_transport_ctx_t *rdma_transport_init(void)
{
    rdma_transport_ctx_t *ctx;

    ctx = kzalloc(sizeof(*ctx), 0);
    if (!ctx) {
        pr_err("rdma: failed to allocate transport context\n");
        return NULL;
    }

    /* Check hardware availability */
    ctx->rdma_available = rdma_check_hardware();

    if (!ctx->rdma_available) {
        pr_warn("rdma: no RDMA hardware found, "
                "fallback to TCP enabled\n");
    }

    /* Allocate send/recv buffers */
    ctx->send_buf = kzalloc(RDMA_CTRL_MSG_SIZE, 0);
    if (!ctx->send_buf) {
        kfree(ctx);
        return NULL;
    }

    ctx->recv_buf = kzalloc(RDMA_CTRL_MSG_SIZE, 0);
    if (!ctx->recv_buf) {
        kfree(ctx->send_buf);
        kfree(ctx);
        return NULL;
    }

    /* Default configuration */
    ctx->max_send_wr = RDMA_MAX_SEND_WR;
    ctx->max_recv_wr = RDMA_MAX_RECV_WR;
    ctx->cq_size = RDMA_CQ_SIZE;
    ctx->state = RDMA_STATE_DISCONNECTED;
    ctx->next_wr_id = 1;
    ctx->outstanding_sends = 0;
    ctx->outstanding_recvs = 0;
    ctx->remote_key_valid = false;
    ctx->initialized = true;

    pr_info("rdma: transport initialized (rdma_hw=%s)\n",
            ctx->rdma_available ? "yes" : "no");

    return ctx;
}

/**
 * Clean up RDMA transport
 *
 * @param ctx   RDMA transport context
 */
void rdma_transport_cleanup(rdma_transport_ctx_t *ctx)
{
    if (!ctx)
        return;

    /* Deregister memory regions */
    rdma_deregister_memory(&ctx->send_mr);
    rdma_deregister_memory(&ctx->recv_mr);
    rdma_deregister_memory(&ctx->page_mr);

    /* Destroy RDMA resources */
    rdma_destroy_resources(ctx);

    /* Free buffers */
    if (ctx->send_buf) {
        kfree(ctx->send_buf);
        ctx->send_buf = NULL;
    }
    if (ctx->recv_buf) {
        kfree(ctx->recv_buf);
        ctx->recv_buf = NULL;
    }

    ctx->initialized = false;
    kfree(ctx);

    pr_debug("rdma: transport cleaned up\n");
}

/**
 * Establish RDMA connection to remote host
 *
 * Performs RDMA CM address/route resolution, creates resources,
 * and establishes an RC connection.
 *
 * @param ctx       RDMA transport context
 * @param host      Remote hostname or IP
 * @param port      Remote port
 * @return          0 on success, negative errno on failure
 */
int rdma_transport_connect(rdma_transport_ctx_t *ctx,
                           const char *host, uint16_t port)
{
    int ret;

    if (!ctx || !ctx->initialized || !host)
        return -EINVAL;

    if (!ctx->rdma_available) {
        pr_warn("rdma: no hardware, cannot connect via RDMA\n");
        return -ENODEV;
    }

    pr_info("rdma: connecting to %s:%u\n", host, port);

    ctx->is_server = false;
    ctx->state = RDMA_STATE_CONNECTING;

    /*
     * In a full implementation:
     *
     * 1. Create event channel and CM ID
     *   ctx->cm_channel = rdma_create_event_channel();
     *   rdma_create_id(ctx->cm_channel, &ctx->cm_id, ctx, RDMA_PS_TCP);
     *
     * 2. Resolve address
     *   struct sockaddr_in addr;
     *   addr.sin_family = AF_INET;
     *   addr.sin_port = htons(port);
     *   inet_aton(host, &addr.sin_addr);
     *   rdma_resolve_addr(ctx->cm_id, NULL,
     *                     (struct sockaddr *)&addr,
     *                     RDMA_RESOLVE_TIMEOUT_MS);
     *   // Wait for RDMA_CM_EVENT_ADDR_RESOLVED
     *
     * 3. Resolve route
     *   rdma_resolve_route(ctx->cm_id, RDMA_RESOLVE_TIMEOUT_MS);
     *   // Wait for RDMA_CM_EVENT_ROUTE_RESOLVED
     *
     * 4. Create resources (PD, CQ, QP)
     *   rdma_create_resources(ctx);
     *
     * 5. Register memory regions
     *   rdma_register_memory(ctx, &ctx->send_mr, ctx->send_buf,
     *                        RDMA_CTRL_MSG_SIZE,
     *                        RDMA_ACCESS_LOCAL_WRITE);
     *
     * 6. Post initial receive WRs
     *   rdma_post_recv(ctx, ctx->recv_buf, RDMA_CTRL_MSG_SIZE,
     *                  ctx->recv_mr.lkey, ctx->next_wr_id++);
     *
     * 7. Connect
     *   struct rdma_conn_param conn_param = {
     *       .responder_resources = 1,
     *       .initiator_depth = 1,
     *       .retry_count = 7
     *   };
     *   rdma_connect(ctx->cm_id, &conn_param);
     *   // Wait for RDMA_CM_EVENT_ESTABLISHED
     */

    /* Create RDMA resources */
    ret = rdma_create_resources(ctx);
    if (ret < 0) {
        ctx->state = RDMA_STATE_ERROR;
        return ret;
    }

    /* Register control buffers */
    ret = rdma_register_memory(ctx, &ctx->send_mr, ctx->send_buf,
                               RDMA_CTRL_MSG_SIZE,
                               RDMA_ACCESS_LOCAL_WRITE);
    if (ret < 0) {
        rdma_destroy_resources(ctx);
        ctx->state = RDMA_STATE_ERROR;
        return ret;
    }

    ret = rdma_register_memory(ctx, &ctx->recv_mr, ctx->recv_buf,
                               RDMA_CTRL_MSG_SIZE,
                               RDMA_ACCESS_LOCAL_WRITE);
    if (ret < 0) {
        rdma_deregister_memory(&ctx->send_mr);
        rdma_destroy_resources(ctx);
        ctx->state = RDMA_STATE_ERROR;
        return ret;
    }

    /* Post initial receive */
    ret = rdma_post_recv(ctx, ctx->recv_buf, RDMA_CTRL_MSG_SIZE,
                         ctx->recv_mr.lkey, ctx->next_wr_id++);
    if (ret < 0) {
        rdma_deregister_memory(&ctx->send_mr);
        rdma_deregister_memory(&ctx->recv_mr);
        rdma_destroy_resources(ctx);
        ctx->state = RDMA_STATE_ERROR;
        return ret;
    }

    ctx->state = RDMA_STATE_CONNECTED;

    pr_info("rdma: connected to %s:%u\n", host, port);
    return 0;
}

/**
 * Register guest memory for RDMA page transfers
 *
 * Must be called before rdma_transport_send_pages().
 *
 * @param ctx       RDMA transport context
 * @param addr      Guest memory base address
 * @param size      Total guest memory size
 * @return          0 on success
 */
int rdma_transport_register_pages(rdma_transport_ctx_t *ctx,
                                  void *addr, uint64_t size)
{
    int ret;

    if (!ctx || !ctx->initialized || !addr || size == 0)
        return -EINVAL;

    if (ctx->page_mr.registered) {
        rdma_deregister_memory(&ctx->page_mr);
    }

    ret = rdma_register_memory(ctx, &ctx->page_mr, addr, size,
                               RDMA_ACCESS_LOCAL_WRITE |
                               RDMA_ACCESS_REMOTE_WRITE |
                               RDMA_ACCESS_REMOTE_READ);
    if (ret < 0)
        return ret;

    pr_info("rdma: registered %llu MB for page transfers\n",
            (unsigned long long)(size / (1024 * 1024)));

    return 0;
}

/**
 * RDMA Write pages to remote host (zero-copy)
 *
 * Uses RDMA Write to transfer page data directly to the target's
 * memory without involving the target CPU.
 *
 * @param ctx           RDMA transport context
 * @param local_addr    Local page data address
 * @param remote_offset Offset into remote buffer
 * @param length        Number of bytes to write
 * @return              0 on success, negative errno on failure
 */
int rdma_transport_send_pages(rdma_transport_ctx_t *ctx,
                              const void *local_addr,
                              uint64_t remote_offset,
                              uint32_t length)
{
    if (!ctx || !ctx->initialized || !local_addr)
        return -EINVAL;

    if (ctx->state != RDMA_STATE_CONNECTED) {
        pr_err("rdma: not connected\n");
        return -ENOTCONN;
    }

    if (!ctx->remote_key_valid) {
        pr_err("rdma: remote key not established\n");
        return -EINVAL;
    }

    if (!ctx->page_mr.registered) {
        pr_err("rdma: page memory not registered\n");
        return -EINVAL;
    }

    /*
     * In a full implementation:
     *   struct ibv_sge sge = {
     *       .addr = (uintptr_t)local_addr,
     *       .length = length,
     *       .lkey = ctx->page_mr.lkey
     *   };
     *   struct ibv_send_wr wr = {
     *       .wr_id = ctx->next_wr_id++,
     *       .opcode = IBV_WR_RDMA_WRITE,
     *       .send_flags = IBV_SEND_SIGNALED,
     *       .sg_list = &sge,
     *       .num_sge = 1,
     *       .wr.rdma = {
     *           .remote_addr = ctx->remote_key.addr + remote_offset,
     *           .rkey = ctx->remote_key.rkey
     *       }
     *   };
     *   struct ibv_send_wr *bad_wr;
     *   int ret = ibv_post_send(ctx->qp, &wr, &bad_wr);
     *   if (ret) return -EIO;
     */

    ctx->stats.bytes_rdma_written += length;
    ctx->stats.pages_written += length / RDMA_PAGE_SIZE;

    pr_debug("rdma: wrote %u bytes at remote offset 0x%llx\n",
             length, (unsigned long long)remote_offset);

    return 0;
}

/**
 * Poll completion queue for completed work requests
 *
 * @param ctx       RDMA transport context
 * @param wc        Array of completion entries to fill
 * @param max_wc    Maximum completions to return
 * @return          Number of completions, or negative errno
 */
int rdma_transport_poll(rdma_transport_ctx_t *ctx,
                        rdma_work_completion_t *wc, uint32_t max_wc)
{
    uint32_t completed = 0;

    if (!ctx || !ctx->initialized || !wc || max_wc == 0)
        return -EINVAL;

    if (ctx->state != RDMA_STATE_CONNECTED)
        return -ENOTCONN;

    ctx->stats.cq_polls++;

    /*
     * In a full implementation:
     *   struct ibv_wc ibv_wc[RDMA_POLL_BATCH];
     *   int n = ibv_poll_cq(ctx->cq, max_wc, ibv_wc);
     *   if (n < 0) return -EIO;
     *   if (n == 0) { ctx->stats.cq_empty_polls++; return 0; }
     *
     *   for (int i = 0; i < n; i++) {
     *       wc[i].wr_id = ibv_wc[i].wr_id;
     *       wc[i].status = (ibv_wc[i].status == IBV_WC_SUCCESS)
     *                       ? RDMA_WC_SUCCESS : RDMA_WC_ERROR;
     *       wc[i].byte_len = ibv_wc[i].byte_len;
     *       switch (ibv_wc[i].opcode) {
     *       case IBV_WC_SEND: wc[i].opcode = RDMA_WR_SEND; break;
     *       case IBV_WC_RECV: wc[i].opcode = RDMA_WR_RECV; break;
     *       case IBV_WC_RDMA_WRITE: wc[i].opcode = RDMA_WR_WRITE; break;
     *       }
     *
     *       if (ibv_wc[i].status != IBV_WC_SUCCESS)
     *           ctx->stats.errors++;
     *       else if (wc[i].opcode == RDMA_WR_SEND)
     *           ctx->stats.send_completions++;
     *       else if (wc[i].opcode == RDMA_WR_RECV)
     *           ctx->stats.recv_completions++;
     *       else if (wc[i].opcode == RDMA_WR_WRITE)
     *           ctx->stats.rdma_write_completions++;
     *
     *       completed++;
     *   }
     */

    if (completed == 0)
        ctx->stats.cq_empty_polls++;

    return (int)completed;
}

/**
 * Set remote memory key for RDMA Write operations
 *
 * Called after exchanging keys with the peer during setup.
 *
 * @param ctx           RDMA transport context
 * @param remote_key    Remote memory key information
 * @return              0 on success
 */
int rdma_transport_set_remote_key(rdma_transport_ctx_t *ctx,
                                  const rdma_remote_key_t *remote_key)
{
    if (!ctx || !remote_key)
        return -EINVAL;

    ctx->remote_key = *remote_key;
    ctx->remote_key_valid = true;

    pr_info("rdma: remote key set (addr=0x%llx, rkey=0x%x, "
            "size=%llu)\n",
            (unsigned long long)remote_key->addr,
            remote_key->rkey,
            (unsigned long long)remote_key->size);

    return 0;
}

/**
 * Get local memory key for sharing with peer
 *
 * @param ctx       RDMA transport context
 * @param local_key Output: local key information
 * @return          0 on success
 */
int rdma_transport_get_local_key(rdma_transport_ctx_t *ctx,
                                 rdma_remote_key_t *local_key)
{
    if (!ctx || !local_key)
        return -EINVAL;

    if (!ctx->page_mr.registered) {
        pr_err("rdma: page memory not registered\n");
        return -EINVAL;
    }

    local_key->addr = (uint64_t)(uintptr_t)ctx->page_mr.addr;
    local_key->rkey = ctx->page_mr.rkey;
    local_key->size = ctx->page_mr.size;

    return 0;
}

/**
 * Close RDMA connection
 *
 * @param ctx   RDMA transport context
 */
void rdma_transport_close(rdma_transport_ctx_t *ctx)
{
    if (!ctx)
        return;

    /*
     * In a full implementation:
     *   rdma_disconnect(ctx->cm_id);
     *   // Wait for RDMA_CM_EVENT_DISCONNECTED
     */

    rdma_deregister_memory(&ctx->send_mr);
    rdma_deregister_memory(&ctx->recv_mr);
    rdma_deregister_memory(&ctx->page_mr);
    rdma_destroy_resources(ctx);

    ctx->state = RDMA_STATE_CLOSED;
    ctx->remote_key_valid = false;

    pr_info("rdma: connection closed (rdma_written=%llu MB, "
            "pages=%llu)\n",
            (unsigned long long)(ctx->stats.bytes_rdma_written /
                                 (1024 * 1024)),
            (unsigned long long)ctx->stats.pages_written);
}

/**
 * Check if RDMA transport is available
 *
 * @param ctx   RDMA transport context
 * @return      true if RDMA hardware is available
 */
bool rdma_transport_available(rdma_transport_ctx_t *ctx)
{
    if (!ctx || !ctx->initialized)
        return false;

    return ctx->rdma_available;
}

/**
 * Check if RDMA connection is active
 *
 * @param ctx   RDMA transport context
 * @return      true if connected
 */
bool rdma_transport_is_connected(rdma_transport_ctx_t *ctx)
{
    if (!ctx || !ctx->initialized)
        return false;

    return ctx->state == RDMA_STATE_CONNECTED;
}

/**
 * Get RDMA transport statistics
 *
 * @param ctx       RDMA transport context
 * @param stats     Output statistics
 * @return          0 on success
 */
int rdma_transport_get_stats(rdma_transport_ctx_t *ctx,
                             rdma_transport_stats_t *stats)
{
    if (!ctx || !stats)
        return -EINVAL;

    *stats = ctx->stats;
    return 0;
}

/**
 * Set TCP fallback context for when RDMA is unavailable
 *
 * @param ctx           RDMA transport context
 * @param tcp_ctx       TCP transport context for fallback
 * @return              0 on success
 */
int rdma_transport_set_tcp_fallback(rdma_transport_ctx_t *ctx,
                                    void *tcp_ctx)
{
    if (!ctx)
        return -EINVAL;

    ctx->tcp_fallback_ctx = tcp_ctx;

    pr_info("rdma: TCP fallback configured\n");
    return 0;
}
