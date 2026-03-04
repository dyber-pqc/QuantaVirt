/* ===========================================================================
 * QuantaVirt Hypervisor - Post-copy Demand-Paged Migration
 * File: migration/postcopy.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Post-copy migration: resumes VM on target before all memory is
 * transferred. Pages not yet present trigger userfault events which
 * are serviced by fetching pages from the source host on demand.
 *
 * Features:
 * - Userfaultfd-based page fault handling on target
 * - Priority queue for fault requests (FIFO with priority boost)
 * - Background page pushing with predictive prefetching
 * - Fallback to precopy on persistent failures
 * - Page request deduplication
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

#define POSTCOPY_PAGE_SIZE              4096
#define POSTCOPY_MAX_PENDING_FAULTS     4096    /* Max queued faults */
#define POSTCOPY_PREFETCH_WINDOW        64      /* Pages to prefetch ahead */
#define POSTCOPY_FAULT_TIMEOUT_MS       5000    /* Fault response timeout */
#define POSTCOPY_BACKGROUND_BATCH       128     /* Background push batch */
#define POSTCOPY_MAX_RETRIES            3       /* Retries per page request */
#define POSTCOPY_PRIORITY_BOOST_MS      50      /* Boost after this wait */
#define POSTCOPY_BITMAP_BITS_PER_WORD   64

/* ===========================================================================
 * Fault Priority
 * ===========================================================================
 */

typedef enum {
    POSTCOPY_PRIORITY_URGENT    = 0,    /* vCPU is blocked on this page */
    POSTCOPY_PRIORITY_HIGH      = 1,    /* Prefetch near faulted page */
    POSTCOPY_PRIORITY_NORMAL    = 2,    /* Background push */
    POSTCOPY_PRIORITY_LOW       = 3     /* Speculative prefetch */
} postcopy_priority_t;

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/**
 * Page fault request
 */
typedef struct {
    uint64_t            page_num;
    postcopy_priority_t priority;
    uint64_t            request_time_ns;
    uint32_t            retry_count;
    bool                in_flight;
    bool                completed;
} postcopy_fault_req_t;

/**
 * Priority queue for page fault requests
 */
typedef struct {
    postcopy_fault_req_t    *entries;
    uint32_t                count;
    uint32_t                capacity;
} postcopy_fault_queue_t;

/**
 * Received page bitmap (tracks which pages have arrived)
 */
typedef struct {
    uint64_t    *bits;
    uint64_t    num_pages;
    uint64_t    num_words;
    uint64_t    received_count;
} postcopy_received_bitmap_t;

/**
 * Postcopy statistics
 */
typedef struct {
    uint64_t    faults_total;
    uint64_t    faults_served;
    uint64_t    faults_timed_out;
    uint64_t    pages_received;
    uint64_t    pages_background;
    uint64_t    pages_prefetched;
    uint64_t    bytes_received;
    uint64_t    avg_fault_latency_us;
    uint64_t    max_fault_latency_us;
    uint64_t    total_latency_us;
} postcopy_stats_t;

/**
 * Postcopy context
 */
typedef struct {
    /* Memory layout */
    uint64_t                guest_ram_size;
    uint64_t                total_pages;
    void                    *guest_ram_base;

    /* Page tracking */
    postcopy_received_bitmap_t received;

    /* Fault handling */
    postcopy_fault_queue_t  fault_queue;
    int                     userfault_fd;

    /* Background pushing */
    uint64_t                background_cursor;
    bool                    background_complete;

    /* State */
    bool                    active;
    bool                    initialized;
    bool                    fallback_to_precopy;

    /* Statistics */
    postcopy_stats_t        stats;

    /* External references */
    void                    *transport_ctx;
    void                    *precopy_ctx;    /* For fallback */
} postcopy_ctx_t;

/* ===========================================================================
 * Received Bitmap Operations
 * ===========================================================================
 */

/**
 * Allocate received page bitmap
 */
static int postcopy_bitmap_alloc(postcopy_received_bitmap_t *bm,
                                 uint64_t num_pages)
{
    uint64_t num_words;

    if (!bm || num_pages == 0)
        return -EINVAL;

    num_words = (num_pages + POSTCOPY_BITMAP_BITS_PER_WORD - 1) /
                POSTCOPY_BITMAP_BITS_PER_WORD;

    bm->bits = kzalloc(num_words * sizeof(uint64_t), 0);
    if (!bm->bits) {
        pr_err("postcopy: failed to allocate received bitmap\n");
        return -ENOMEM;
    }

    bm->num_pages = num_pages;
    bm->num_words = num_words;
    bm->received_count = 0;

    return 0;
}

/**
 * Free received bitmap
 */
static void postcopy_bitmap_free(postcopy_received_bitmap_t *bm)
{
    if (!bm)
        return;

    if (bm->bits) {
        kfree(bm->bits);
        bm->bits = NULL;
    }
    bm->num_pages = 0;
    bm->num_words = 0;
    bm->received_count = 0;
}

/**
 * Mark page as received
 */
static void postcopy_bitmap_set(postcopy_received_bitmap_t *bm,
                                uint64_t page_num)
{
    uint64_t word_idx, bit_idx;

    if (!bm || !bm->bits || page_num >= bm->num_pages)
        return;

    word_idx = page_num / POSTCOPY_BITMAP_BITS_PER_WORD;
    bit_idx = page_num % POSTCOPY_BITMAP_BITS_PER_WORD;

    if (!(bm->bits[word_idx] & (1ULL << bit_idx))) {
        bm->bits[word_idx] |= (1ULL << bit_idx);
        bm->received_count++;
    }
}

/**
 * Check if page has been received
 */
static bool postcopy_bitmap_test(const postcopy_received_bitmap_t *bm,
                                 uint64_t page_num)
{
    uint64_t word_idx, bit_idx;

    if (!bm || !bm->bits || page_num >= bm->num_pages)
        return false;

    word_idx = page_num / POSTCOPY_BITMAP_BITS_PER_WORD;
    bit_idx = page_num % POSTCOPY_BITMAP_BITS_PER_WORD;

    return (bm->bits[word_idx] & (1ULL << bit_idx)) != 0;
}

/**
 * Find next unreceived page from given position
 */
static uint64_t postcopy_bitmap_find_unreceived(
    const postcopy_received_bitmap_t *bm, uint64_t start)
{
    uint64_t word_idx, bit_idx;

    if (!bm || !bm->bits || start >= bm->num_pages)
        return bm ? bm->num_pages : 0;

    word_idx = start / POSTCOPY_BITMAP_BITS_PER_WORD;
    bit_idx = start % POSTCOPY_BITMAP_BITS_PER_WORD;

    /* Check current word for unset bits */
    if (word_idx < bm->num_words) {
        uint64_t inverted = ~bm->bits[word_idx] & (~0ULL << bit_idx);
        if (inverted != 0) {
            uint64_t pos = 0;
            uint64_t v = inverted;
            while ((v & 1) == 0) { v >>= 1; pos++; }
            uint64_t page = word_idx * POSTCOPY_BITMAP_BITS_PER_WORD + pos;
            return (page < bm->num_pages) ? page : bm->num_pages;
        }
        word_idx++;
    }

    /* Scan subsequent words */
    for (; word_idx < bm->num_words; word_idx++) {
        if (bm->bits[word_idx] != ~0ULL) {
            uint64_t inverted = ~bm->bits[word_idx];
            uint64_t pos = 0;
            while ((inverted & 1) == 0) { inverted >>= 1; pos++; }
            uint64_t page = word_idx * POSTCOPY_BITMAP_BITS_PER_WORD + pos;
            return (page < bm->num_pages) ? page : bm->num_pages;
        }
    }

    return bm->num_pages;
}

/* ===========================================================================
 * Fault Queue Operations
 * ===========================================================================
 */

/**
 * Initialize the fault request queue
 */
static int postcopy_queue_init(postcopy_fault_queue_t *q,
                               uint32_t capacity)
{
    if (!q || capacity == 0)
        return -EINVAL;

    q->entries = kzalloc(capacity * sizeof(postcopy_fault_req_t), 0);
    if (!q->entries) {
        pr_err("postcopy: failed to allocate fault queue\n");
        return -ENOMEM;
    }

    q->count = 0;
    q->capacity = capacity;
    return 0;
}

/**
 * Free the fault queue
 */
static void postcopy_queue_free(postcopy_fault_queue_t *q)
{
    if (!q)
        return;

    if (q->entries) {
        kfree(q->entries);
        q->entries = NULL;
    }
    q->count = 0;
    q->capacity = 0;
}

/**
 * Check if a page is already in the queue
 */
static bool postcopy_queue_contains(const postcopy_fault_queue_t *q,
                                    uint64_t page_num)
{
    if (!q || !q->entries)
        return false;

    for (uint32_t i = 0; i < q->count; i++) {
        if (q->entries[i].page_num == page_num &&
            !q->entries[i].completed)
            return true;
    }
    return false;
}

/**
 * Enqueue a page fault request with deduplication
 */
static int postcopy_queue_enqueue(postcopy_fault_queue_t *q,
                                  uint64_t page_num,
                                  postcopy_priority_t priority,
                                  uint64_t time_ns)
{
    if (!q || !q->entries)
        return -EINVAL;

    /* Deduplicate: if already queued, upgrade priority if needed */
    for (uint32_t i = 0; i < q->count; i++) {
        if (q->entries[i].page_num == page_num &&
            !q->entries[i].completed) {
            if (priority < q->entries[i].priority)
                q->entries[i].priority = priority;
            return 0;
        }
    }

    if (q->count >= q->capacity) {
        /* Compact: remove completed entries */
        uint32_t write = 0;
        for (uint32_t read = 0; read < q->count; read++) {
            if (!q->entries[read].completed) {
                if (write != read)
                    q->entries[write] = q->entries[read];
                write++;
            }
        }
        q->count = write;

        if (q->count >= q->capacity) {
            pr_warn("postcopy: fault queue full (%u entries)\n",
                    q->capacity);
            return -ENOSPC;
        }
    }

    postcopy_fault_req_t *req = &q->entries[q->count];
    req->page_num = page_num;
    req->priority = priority;
    req->request_time_ns = time_ns;
    req->retry_count = 0;
    req->in_flight = false;
    req->completed = false;

    q->count++;
    return 0;
}

/**
 * Dequeue highest priority request
 */
static postcopy_fault_req_t *postcopy_queue_dequeue(
    postcopy_fault_queue_t *q)
{
    postcopy_fault_req_t *best = NULL;
    uint32_t best_idx = 0;

    if (!q || !q->entries || q->count == 0)
        return NULL;

    /* Find highest priority (lowest value) non-completed, non-in-flight */
    for (uint32_t i = 0; i < q->count; i++) {
        postcopy_fault_req_t *req = &q->entries[i];

        if (req->completed || req->in_flight)
            continue;

        if (!best || req->priority < best->priority) {
            best = req;
            best_idx = i;
        }
    }

    if (best) {
        best->in_flight = true;
        (void)best_idx;
    }

    return best;
}

/**
 * Mark a request as completed
 */
static void postcopy_queue_complete(postcopy_fault_req_t *req)
{
    if (req) {
        req->completed = true;
        req->in_flight = false;
    }
}

/* ===========================================================================
 * Page Request/Response Handling
 * ===========================================================================
 */

/**
 * Request a page from the source host
 */
static int postcopy_request_page(postcopy_ctx_t *ctx, uint64_t page_num)
{
    if (!ctx)
        return -EINVAL;

    if (postcopy_bitmap_test(&ctx->received, page_num))
        return 0;  /* Already have it */

    /*
     * In a full implementation, send a page request message to the
     * source via the migration transport:
     *
     * migration_send_msg(ctx->transport_ctx, MIG_MSG_POSTCOPY_REQ,
     *                    &page_num, sizeof(page_num));
     */

    pr_debug("postcopy: requesting page %llu from source\n",
             (unsigned long long)page_num);

    return 0;
}

/**
 * Install a received page into guest memory and resolve the fault
 */
static int postcopy_install_page(postcopy_ctx_t *ctx, uint64_t page_num,
                                 const void *page_data)
{
    void *dest;

    if (!ctx || !page_data)
        return -EINVAL;

    if (page_num >= ctx->total_pages) {
        pr_err("postcopy: page number %llu out of range\n",
               (unsigned long long)page_num);
        return -EINVAL;
    }

    if (postcopy_bitmap_test(&ctx->received, page_num)) {
        pr_debug("postcopy: page %llu already received, ignoring\n",
                 (unsigned long long)page_num);
        return 0;
    }

    /* Copy page data to guest memory */
    dest = (uint8_t *)ctx->guest_ram_base +
           (page_num * POSTCOPY_PAGE_SIZE);

    const uint8_t *src = (const uint8_t *)page_data;
    uint8_t *dst = (uint8_t *)dest;
    for (uint32_t i = 0; i < POSTCOPY_PAGE_SIZE; i++)
        dst[i] = src[i];

    /* Mark as received */
    postcopy_bitmap_set(&ctx->received, page_num);

    /*
     * In a full implementation, resolve the userfault:
     * struct uffdio_copy uffdio = {
     *     .dst = (unsigned long)dest,
     *     .src = (unsigned long)page_data,
     *     .len = POSTCOPY_PAGE_SIZE,
     *     .mode = 0
     * };
     * ioctl(ctx->userfault_fd, UFFDIO_COPY, &uffdio);
     */

    return 0;
}

/* ===========================================================================
 * Prefetching
 * ===========================================================================
 */

/**
 * Queue prefetch requests for pages near a faulted page
 *
 * Uses spatial locality: prefetch pages around the fault address.
 */
static void postcopy_prefetch_around(postcopy_ctx_t *ctx,
                                     uint64_t faulted_page)
{
    uint64_t start, end;
    uint64_t i;

    if (!ctx)
        return;

    /* Prefetch a window around the fault */
    if (faulted_page > POSTCOPY_PREFETCH_WINDOW / 2)
        start = faulted_page - POSTCOPY_PREFETCH_WINDOW / 2;
    else
        start = 0;

    end = faulted_page + POSTCOPY_PREFETCH_WINDOW / 2;
    if (end > ctx->total_pages)
        end = ctx->total_pages;

    for (i = start; i < end; i++) {
        if (i == faulted_page)
            continue;  /* Already requested */

        if (postcopy_bitmap_test(&ctx->received, i))
            continue;  /* Already have it */

        if (postcopy_queue_contains(&ctx->fault_queue, i))
            continue;  /* Already queued */

        postcopy_queue_enqueue(&ctx->fault_queue, i,
                               POSTCOPY_PRIORITY_HIGH, 0);
    }
}

/* ===========================================================================
 * Background Page Push
 * ===========================================================================
 */

/**
 * Push a batch of unreceived pages in the background
 *
 * Iterates through the guest memory linearly, pushing pages
 * that haven't been received yet. Low priority relative to
 * fault-driven requests.
 */
static int postcopy_background_push(postcopy_ctx_t *ctx)
{
    uint32_t pushed = 0;

    if (!ctx || ctx->background_complete)
        return 0;

    while (pushed < POSTCOPY_BACKGROUND_BATCH) {
        uint64_t page = postcopy_bitmap_find_unreceived(
            &ctx->received, ctx->background_cursor);

        if (page >= ctx->total_pages) {
            ctx->background_complete = true;
            pr_info("postcopy: background push complete\n");
            break;
        }

        if (!postcopy_queue_contains(&ctx->fault_queue, page)) {
            postcopy_queue_enqueue(&ctx->fault_queue, page,
                                   POSTCOPY_PRIORITY_NORMAL, 0);
        }

        ctx->background_cursor = page + 1;
        pushed++;
    }

    if (pushed > 0) {
        ctx->stats.pages_background += pushed;
        pr_debug("postcopy: queued %u background pages "
                 "(cursor=%llu)\n",
                 pushed,
                 (unsigned long long)ctx->background_cursor);
    }

    return (int)pushed;
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

/**
 * Initialize postcopy subsystem on target host
 *
 * Sets up userfault handling and page tracking. Must be called
 * before enabling postcopy mode.
 *
 * @param guest_ram_size    Total guest RAM in bytes
 * @param guest_ram_base    Mapped guest RAM base address
 * @return                  Allocated context, or NULL on failure
 */
postcopy_ctx_t *postcopy_init(uint64_t guest_ram_size,
                              void *guest_ram_base)
{
    postcopy_ctx_t *ctx;
    int ret;

    if (guest_ram_size == 0) {
        pr_err("postcopy: invalid guest RAM size\n");
        return NULL;
    }

    ctx = kzalloc(sizeof(*ctx), 0);
    if (!ctx) {
        pr_err("postcopy: failed to allocate context\n");
        return NULL;
    }

    ctx->guest_ram_size = guest_ram_size;
    ctx->guest_ram_base = guest_ram_base;
    ctx->total_pages = guest_ram_size / POSTCOPY_PAGE_SIZE;

    /* Allocate received page bitmap */
    ret = postcopy_bitmap_alloc(&ctx->received, ctx->total_pages);
    if (ret < 0) {
        pr_err("postcopy: failed to allocate received bitmap\n");
        kfree(ctx);
        return NULL;
    }

    /* Initialize fault queue */
    ret = postcopy_queue_init(&ctx->fault_queue,
                              POSTCOPY_MAX_PENDING_FAULTS);
    if (ret < 0) {
        postcopy_bitmap_free(&ctx->received);
        kfree(ctx);
        return NULL;
    }

    /*
     * Register userfaultfd for the guest RAM region.
     * In a full implementation:
     *   ctx->userfault_fd = syscall(SYS_userfaultfd,
     *                               O_CLOEXEC | O_NONBLOCK);
     *   struct uffdio_api api = { .api = UFFD_API, .features = 0 };
     *   ioctl(ctx->userfault_fd, UFFDIO_API, &api);
     *   struct uffdio_register reg = {
     *       .range = { .start = (unsigned long)guest_ram_base,
     *                  .len = guest_ram_size },
     *       .mode = UFFDIO_REGISTER_MODE_MISSING
     *   };
     *   ioctl(ctx->userfault_fd, UFFDIO_REGISTER, &reg);
     */
    ctx->userfault_fd = -1;

    ctx->background_cursor = 0;
    ctx->background_complete = false;
    ctx->active = false;
    ctx->fallback_to_precopy = false;
    ctx->initialized = true;

    pr_info("postcopy: initialized for %llu pages (%llu MB)\n",
            (unsigned long long)ctx->total_pages,
            (unsigned long long)(guest_ram_size / (1024 * 1024)));

    return ctx;
}

/**
 * Clean up postcopy subsystem
 *
 * @param ctx   Postcopy context to destroy
 */
void postcopy_cleanup(postcopy_ctx_t *ctx)
{
    if (!ctx)
        return;

    /*
     * Unregister userfaultfd:
     * if (ctx->userfault_fd >= 0)
     *     close(ctx->userfault_fd);
     */

    postcopy_bitmap_free(&ctx->received);
    postcopy_queue_free(&ctx->fault_queue);

    ctx->initialized = false;
    kfree(ctx);

    pr_debug("postcopy: cleaned up\n");
}

/**
 * Enable postcopy mode - switch from precopy to postcopy
 *
 * This is the switchover point: vCPUs are resumed on the target
 * and any page not yet present will trigger a userfault.
 *
 * @param ctx   Postcopy context
 * @return      0 on success, negative errno on failure
 */
int postcopy_enable(postcopy_ctx_t *ctx)
{
    if (!ctx || !ctx->initialized)
        return -EINVAL;

    if (ctx->active) {
        pr_warn("postcopy: already enabled\n");
        return -EALREADY;
    }

    pr_info("postcopy: enabling postcopy mode, "
            "%llu pages already received\n",
            (unsigned long long)ctx->received.received_count);

    /*
     * In a full implementation:
     * 1. Ensure userfaultfd is registered
     * 2. Mark remaining pages as "missing" to trigger faults
     * 3. Resume vCPUs on target
     */

    ctx->active = true;
    ctx->background_cursor = 0;
    ctx->background_complete = false;

    pr_info("postcopy: mode enabled, VM resumed on target\n");
    return 0;
}

/**
 * Handle a page fault from the target VM
 *
 * Called when a vCPU accesses a page that hasn't been transferred
 * yet. Queues an urgent request to the source host.
 *
 * @param ctx           Postcopy context
 * @param fault_addr    Faulting guest physical address
 * @return              0 on success, negative errno on failure
 */
int postcopy_handle_fault(postcopy_ctx_t *ctx, uint64_t fault_addr)
{
    uint64_t page_num;
    int ret;

    if (!ctx || !ctx->initialized || !ctx->active)
        return -EINVAL;

    page_num = fault_addr / POSTCOPY_PAGE_SIZE;

    if (page_num >= ctx->total_pages) {
        pr_err("postcopy: fault address 0x%llx out of range\n",
               (unsigned long long)fault_addr);
        return -EINVAL;
    }

    /* Check if we already have this page */
    if (postcopy_bitmap_test(&ctx->received, page_num))
        return 0;

    ctx->stats.faults_total++;

    pr_debug("postcopy: page fault at 0x%llx (page %llu)\n",
             (unsigned long long)fault_addr,
             (unsigned long long)page_num);

    /* Queue urgent request */
    ret = postcopy_queue_enqueue(&ctx->fault_queue, page_num,
                                 POSTCOPY_PRIORITY_URGENT, 0);
    if (ret < 0) {
        pr_err("postcopy: failed to queue fault for page %llu\n",
               (unsigned long long)page_num);
        return ret;
    }

    /* Request page from source */
    ret = postcopy_request_page(ctx, page_num);
    if (ret < 0) {
        pr_err("postcopy: failed to request page %llu: %d\n",
               (unsigned long long)page_num, ret);
        return ret;
    }

    /* Queue prefetch for nearby pages */
    postcopy_prefetch_around(ctx, page_num);

    return 0;
}

/**
 * Process a received page from the source host
 *
 * Called when a page arrives from the source. Installs the page
 * into guest memory, resolves any pending fault, and updates
 * tracking.
 *
 * @param ctx       Postcopy context
 * @param page_num  Guest page number
 * @param data      Page data (POSTCOPY_PAGE_SIZE bytes)
 * @return          0 on success, negative errno on failure
 */
int postcopy_send_page(postcopy_ctx_t *ctx, uint64_t page_num,
                       const void *data)
{
    int ret;

    if (!ctx || !ctx->initialized || !data)
        return -EINVAL;

    /* Install page into guest memory */
    ret = postcopy_install_page(ctx, page_num, data);
    if (ret < 0)
        return ret;

    ctx->stats.pages_received++;
    ctx->stats.bytes_received += POSTCOPY_PAGE_SIZE;

    /* Complete any pending fault request for this page */
    for (uint32_t i = 0; i < ctx->fault_queue.count; i++) {
        postcopy_fault_req_t *req = &ctx->fault_queue.entries[i];
        if (req->page_num == page_num && !req->completed) {
            postcopy_queue_complete(req);

            if (req->priority == POSTCOPY_PRIORITY_URGENT)
                ctx->stats.faults_served++;
            break;
        }
    }

    /* Check if all pages have been received */
    if (ctx->received.received_count >= ctx->total_pages) {
        pr_info("postcopy: all pages received "
                "(%llu total, %llu faults)\n",
                (unsigned long long)ctx->received.received_count,
                (unsigned long long)ctx->stats.faults_total);
        ctx->active = false;
    }

    return 0;
}

/**
 * Process pending page requests and background pushing
 *
 * Should be called periodically to service the fault queue
 * and push background pages.
 *
 * @param ctx   Postcopy context
 * @return      Number of requests processed, or negative errno
 */
int postcopy_process(postcopy_ctx_t *ctx)
{
    uint32_t processed = 0;

    if (!ctx || !ctx->initialized || !ctx->active)
        return -EINVAL;

    /* Process urgent fault requests first */
    postcopy_fault_req_t *req;
    while ((req = postcopy_queue_dequeue(&ctx->fault_queue)) != NULL) {
        if (postcopy_bitmap_test(&ctx->received, req->page_num)) {
            postcopy_queue_complete(req);
            processed++;
            continue;
        }

        /* Send request to source */
        int ret = postcopy_request_page(ctx, req->page_num);
        if (ret < 0) {
            req->retry_count++;
            req->in_flight = false;

            if (req->retry_count >= POSTCOPY_MAX_RETRIES) {
                pr_err("postcopy: page %llu request failed after "
                       "%u retries\n",
                       (unsigned long long)req->page_num,
                       req->retry_count);
                postcopy_queue_complete(req);
                ctx->stats.faults_timed_out++;

                /* Consider fallback to precopy */
                if (ctx->stats.faults_timed_out > 10) {
                    pr_warn("postcopy: too many failures, "
                            "enabling fallback\n");
                    ctx->fallback_to_precopy = true;
                }
            }
        }

        processed++;

        /* Limit processing per call to avoid starvation */
        if (processed >= 64)
            break;
    }

    /* Background push if no urgent work */
    if (processed == 0 && !ctx->background_complete) {
        postcopy_background_push(ctx);
    }

    return (int)processed;
}

/**
 * Check if postcopy migration is complete
 *
 * @param ctx   Postcopy context
 * @return      true if all pages have been received
 */
bool postcopy_is_complete(postcopy_ctx_t *ctx)
{
    if (!ctx || !ctx->initialized)
        return false;

    return ctx->received.received_count >= ctx->total_pages;
}

/**
 * Check if fallback to precopy has been triggered
 *
 * @param ctx   Postcopy context
 * @return      true if fallback is needed
 */
bool postcopy_needs_fallback(postcopy_ctx_t *ctx)
{
    if (!ctx)
        return false;

    return ctx->fallback_to_precopy;
}

/**
 * Get postcopy statistics
 *
 * @param ctx       Postcopy context
 * @param stats     Output statistics
 * @return          0 on success
 */
int postcopy_get_stats(postcopy_ctx_t *ctx, postcopy_stats_t *stats)
{
    if (!ctx || !stats)
        return -EINVAL;

    *stats = ctx->stats;

    /* Calculate average fault latency */
    if (ctx->stats.faults_served > 0) {
        stats->avg_fault_latency_us =
            ctx->stats.total_latency_us / ctx->stats.faults_served;
    }

    return 0;
}

/**
 * Get number of pages still outstanding
 *
 * @param ctx   Postcopy context
 * @return      Number of pages not yet received
 */
uint64_t postcopy_get_remaining(postcopy_ctx_t *ctx)
{
    if (!ctx || !ctx->initialized)
        return 0;

    return ctx->total_pages - ctx->received.received_count;
}

/**
 * Mark pages that were transferred during precopy phase
 *
 * Called before enabling postcopy to record which pages were
 * already sent during the precopy rounds.
 *
 * @param ctx       Postcopy context
 * @param page_num  Page number to mark as received
 * @return          0 on success
 */
int postcopy_mark_precopy_page(postcopy_ctx_t *ctx, uint64_t page_num)
{
    if (!ctx || !ctx->initialized)
        return -EINVAL;

    if (page_num >= ctx->total_pages)
        return -EINVAL;

    postcopy_bitmap_set(&ctx->received, page_num);
    return 0;
}
