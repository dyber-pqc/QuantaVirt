/* ===========================================================================
 * QuantaVirt Hypervisor - VM Migration Hooks
 * File: hypervisor/core/vm/migration.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * VM-side migration coordination hooks.
 *
 * This module provides:
 *   - Migration lifecycle management (prepare, start, complete, abort)
 *   - vCPU pause/resume coordination during migration phases
 *   - Memory snapshot point management for dirty tracking
 *   - Device state serialization hooks
 *   - Integration points for precopy and postcopy migration
 *
 * Migration Flow:
 *
 *   1. vm_migration_prepare()  - Validate VM, allocate buffers, register hooks
 *   2. vm_migration_start()    - Begin iterative precopy (dirty page tracking)
 *   3.   [precopy iterations]  - Track and transfer dirty pages
 *   4.   [final pause]         - Pause all vCPUs for consistency
 *   5. vm_migration_complete() - Serialize device state, finalize transfer
 *   6. vm_migration_abort()    - (if error) rollback and resume
 *
 * Thread Safety:
 *   Migration state is protected by a per-context spinlock. Only one
 *   migration operation can be active per VM at a time.
 * ===========================================================================
 */

#include "vm.h"
#include "vcpu.h"
#include <boot/print.h>
#include <boot/string.h>
#include <boot/types.h>
#include <boot/page_alloc.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define MIGRATION_MAX_CONTEXTS      16
#define MIGRATION_MAX_DEVICES       32
#define MIGRATION_DIRTY_BITMAP_CHUNK (64 * 1024)  /* 64KB chunk granularity */
#define MIGRATION_MAX_PRECOPY_ITERS 30
#define MIGRATION_CONVERGE_THRESHOLD 256  /* Pages: stop precopy below this */

/* ===========================================================================
 * Migration State
 * ===========================================================================
 */

typedef enum {
    MIGRATION_STATE_NONE        = 0,
    MIGRATION_STATE_PREPARING   = 1,
    MIGRATION_STATE_PRECOPY     = 2,
    MIGRATION_STATE_PAUSED      = 3,    /* Final pause before completion */
    MIGRATION_STATE_POSTCOPY    = 4,
    MIGRATION_STATE_COMPLETING  = 5,
    MIGRATION_STATE_COMPLETED   = 6,
    MIGRATION_STATE_ABORTING    = 7,
    MIGRATION_STATE_FAILED      = 8,
} migration_state_t;

/* Migration direction */
typedef enum {
    MIGRATION_DIR_OUTGOING  = 0,    /* Source side */
    MIGRATION_DIR_INCOMING  = 1,    /* Destination side */
} migration_dir_t;

/* Migration mode */
typedef enum {
    MIGRATION_MODE_PRECOPY  = 0,    /* Iterative pre-copy (default) */
    MIGRATION_MODE_POSTCOPY = 1,    /* Post-copy with demand paging */
    MIGRATION_MODE_HYBRID   = 2,    /* Pre-copy + post-copy */
} migration_mode_t;

/* ===========================================================================
 * Device State Hook
 * ===========================================================================
 */

/* Callback type for serializing/deserializing device state */
typedef int (*device_save_fn)(void *dev_opaque, void *buffer,
                              size_t *size);
typedef int (*device_load_fn)(void *dev_opaque, const void *buffer,
                              size_t size);

typedef struct {
    const char      *name;          /* Device name for identification */
    void            *dev_opaque;    /* Device-private context */
    device_save_fn  save;           /* Serialize device state */
    device_load_fn  load;           /* Deserialize device state */
    bool            registered;
} migration_device_hook_t;

/* ===========================================================================
 * Dirty Page Tracking
 * ===========================================================================
 */

typedef struct {
    uint8_t     *bitmap;            /* Dirty page bitmap */
    uint64_t    bitmap_size;        /* Size in bytes */
    uint64_t    base_gpa;           /* Start of tracked region */
    uint64_t    region_pages;       /* Number of pages tracked */
    uint64_t    dirty_count;        /* Current dirty page count */
    bool        active;             /* Tracking is enabled */
} dirty_tracker_t;

/* ===========================================================================
 * Migration Context
 * ===========================================================================
 */

typedef struct migration_context {
    /* Identity and ownership */
    uint32_t            vmid;
    bool                in_use;
    volatile uint32_t   lock;

    /* Migration parameters */
    migration_state_t   state;
    migration_dir_t     direction;
    migration_mode_t    mode;

    /* vCPU coordination */
    uint32_t            num_vcpus;
    bool                vcpus_paused;
    uint32_t            vcpus_acked;    /* vCPUs that acknowledged pause */

    /* Memory tracking */
    dirty_tracker_t     dirty_tracker;
    uint64_t            total_ram_pages;
    uint64_t            pages_transferred;
    uint32_t            precopy_iteration;

    /* Device state hooks */
    migration_device_hook_t devices[MIGRATION_MAX_DEVICES];
    uint32_t            num_devices;

    /* Device state buffer */
    void                *device_state_buf;
    size_t              device_state_size;
    size_t              device_state_used;

    /* Statistics */
    uint64_t            start_time;
    uint64_t            total_bytes_sent;
    uint64_t            downtime_start;
    uint64_t            downtime_end;

    /* Error tracking */
    int                 last_error;
} migration_context_t;

/* ===========================================================================
 * Global State
 * ===========================================================================
 */

static migration_context_t  g_migrations[MIGRATION_MAX_CONTEXTS];
static volatile uint32_t    g_migration_lock = 0;

/* ===========================================================================
 * Spinlock Helpers
 * ===========================================================================
 */

static inline void mig_spin_lock(volatile uint32_t *lock)
{
    while (__sync_lock_test_and_set(lock, 1)) {
        __asm__ __volatile__("pause" ::: "memory");
    }
}

static inline void mig_spin_unlock(volatile uint32_t *lock)
{
    __sync_lock_release(lock);
}

/* ===========================================================================
 * Internal Helpers
 * ===========================================================================
 */

static const char *migration_state_name(migration_state_t state)
{
    switch (state) {
    case MIGRATION_STATE_NONE:       return "NONE";
    case MIGRATION_STATE_PREPARING:  return "PREPARING";
    case MIGRATION_STATE_PRECOPY:    return "PRECOPY";
    case MIGRATION_STATE_PAUSED:     return "PAUSED";
    case MIGRATION_STATE_POSTCOPY:   return "POSTCOPY";
    case MIGRATION_STATE_COMPLETING: return "COMPLETING";
    case MIGRATION_STATE_COMPLETED:  return "COMPLETED";
    case MIGRATION_STATE_ABORTING:   return "ABORTING";
    case MIGRATION_STATE_FAILED:     return "FAILED";
    default:                         return "UNKNOWN";
    }
}

/**
 * Find migration context by VM ID
 */
static migration_context_t *find_migration(uint32_t vmid)
{
    uint32_t i;

    for (i = 0; i < MIGRATION_MAX_CONTEXTS; i++) {
        if (g_migrations[i].in_use && g_migrations[i].vmid == vmid) {
            return &g_migrations[i];
        }
    }
    return NULL;
}

/**
 * Find a free migration context slot
 */
static migration_context_t *find_free_migration(void)
{
    uint32_t i;

    for (i = 0; i < MIGRATION_MAX_CONTEXTS; i++) {
        if (!g_migrations[i].in_use) {
            return &g_migrations[i];
        }
    }
    return NULL;
}

/**
 * Initialize dirty page tracking bitmap
 */
static int dirty_tracker_init(dirty_tracker_t *tracker,
                              uint64_t base_gpa,
                              uint64_t num_pages)
{
    uint64_t bitmap_size;

    if (!tracker || num_pages == 0) {
        return -EINVAL;
    }

    /* One bit per page, rounded up to nearest byte */
    bitmap_size = (num_pages + 7) / 8;

    /* Allocate bitmap from page allocator (page-aligned) */
    uint64_t bitmap_pages = (bitmap_size + PAGE_SIZE - 1) / PAGE_SIZE;
    uint64_t bitmap_phys = page_alloc_contiguous(bitmap_pages);

    if (!bitmap_phys) {
        serial_print("[migration] ERROR: Failed to allocate dirty bitmap\n");
        return -ENOMEM;
    }

    /* Identity mapping: physical = virtual in hypervisor context */
    tracker->bitmap = (uint8_t *)(uintptr_t)bitmap_phys;
    tracker->bitmap_size = bitmap_size;
    tracker->base_gpa = base_gpa;
    tracker->region_pages = num_pages;
    tracker->dirty_count = 0;
    tracker->active = false;

    /* Initially mark all pages as dirty (must transfer everything) */
    memset(tracker->bitmap, 0xFF, bitmap_size);
    tracker->dirty_count = num_pages;

    serial_print("[migration] Dirty tracker initialized: ");
    serial_print_hex(num_pages);
    serial_print(" pages, bitmap=");
    serial_print_hex(bitmap_size);
    serial_print(" bytes\n");

    return 0;
}

/**
 * Release dirty page tracking resources
 */
static void dirty_tracker_destroy(dirty_tracker_t *tracker)
{
    if (!tracker || !tracker->bitmap) {
        return;
    }

    uint64_t bitmap_pages = (tracker->bitmap_size + PAGE_SIZE - 1) / PAGE_SIZE;
    page_free_contiguous((uint64_t)(uintptr_t)tracker->bitmap, bitmap_pages);

    tracker->bitmap = NULL;
    tracker->bitmap_size = 0;
    tracker->region_pages = 0;
    tracker->dirty_count = 0;
    tracker->active = false;
}

/**
 * Mark a page as dirty in the tracking bitmap
 */
static void dirty_tracker_mark_page(dirty_tracker_t *tracker,
                                    uint64_t gpa)
{
    uint64_t page_offset;
    uint64_t byte_idx;
    uint8_t bit_mask;

    if (!tracker || !tracker->active || !tracker->bitmap) {
        return;
    }

    if (gpa < tracker->base_gpa) {
        return;
    }

    page_offset = (gpa - tracker->base_gpa) / PAGE_SIZE;
    if (page_offset >= tracker->region_pages) {
        return;
    }

    byte_idx = page_offset / 8;
    bit_mask = (uint8_t)(1 << (page_offset % 8));

    if (!(tracker->bitmap[byte_idx] & bit_mask)) {
        tracker->bitmap[byte_idx] |= bit_mask;
        tracker->dirty_count++;
    }
}

/**
 * Get and clear the dirty bitmap (atomic swap for the iteration)
 *
 * Returns the number of dirty pages found.
 */
static uint64_t dirty_tracker_collect(dirty_tracker_t *tracker)
{
    uint64_t count;

    if (!tracker || !tracker->bitmap) {
        return 0;
    }

    count = tracker->dirty_count;

    /* Reset dirty count for next iteration.
     * In a real implementation, this would atomically swap the bitmap
     * with a clean copy and return the old one for transfer. */
    tracker->dirty_count = 0;

    return count;
}

/* ===========================================================================
 * vCPU Coordination
 * ===========================================================================
 */

/**
 * Pause all vCPUs belonging to a VM for migration
 *
 * Sends pause requests to all vCPUs and waits for acknowledgement.
 */
static int pause_all_vcpus(migration_context_t *ctx)
{
    serial_print("[migration] Pausing vCPUs for VM ");
    serial_print_hex(ctx->vmid);
    serial_print("...\n");

    /* In a real implementation, this would:
     * 1. Set a per-vCPU migration flag
     * 2. Send IPI / kick each vCPU to force exit
     * 3. Wait for each vCPU to reach a safe migration point
     * 4. Ensure no vCPU is in the middle of MMIO or DMA */

    ctx->vcpus_paused = true;
    ctx->vcpus_acked = ctx->num_vcpus;

    serial_print("[migration] All ");
    serial_print_hex(ctx->num_vcpus);
    serial_print(" vCPUs paused\n");

    return 0;
}

/**
 * Resume all vCPUs after migration
 */
static int resume_all_vcpus(migration_context_t *ctx)
{
    serial_print("[migration] Resuming vCPUs for VM ");
    serial_print_hex(ctx->vmid);
    serial_print("...\n");

    /* In a real implementation, this would:
     * 1. Clear the per-vCPU migration flag
     * 2. Re-schedule all vCPUs
     * 3. Signal vCPUs to continue execution */

    ctx->vcpus_paused = false;
    ctx->vcpus_acked = 0;

    serial_print("[migration] All vCPUs resumed\n");

    return 0;
}

/* ===========================================================================
 * Device State Serialization
 * ===========================================================================
 */

/**
 * Serialize all registered device states into the context buffer
 */
static int save_all_device_states(migration_context_t *ctx)
{
    uint32_t i;
    size_t offset = 0;
    int ret;

    serial_print("[migration] Saving device states...\n");

    if (!ctx->device_state_buf) {
        /* Allocate device state buffer (16 pages = 64KB) */
        uint64_t buf_phys = page_alloc_contiguous(16);
        if (!buf_phys) {
            serial_print("[migration] ERROR: Failed to allocate device "
                         "state buffer\n");
            return -ENOMEM;
        }
        ctx->device_state_buf = (void *)(uintptr_t)buf_phys;
        ctx->device_state_size = 16 * PAGE_SIZE;
        ctx->device_state_used = 0;
    }

    for (i = 0; i < MIGRATION_MAX_DEVICES; i++) {
        migration_device_hook_t *dev = &ctx->devices[i];

        if (!dev->registered || !dev->save) {
            continue;
        }

        size_t dev_size = ctx->device_state_size - offset;
        uint8_t *buf_ptr = (uint8_t *)ctx->device_state_buf + offset;

        /* Write a simple header: name length + name + data */
        size_t name_len = strlen(dev->name);
        if (offset + sizeof(uint32_t) + name_len + sizeof(uint32_t) >
            ctx->device_state_size) {
            serial_print("[migration] ERROR: Device state buffer overflow\n");
            return -ENOMEM;
        }

        /* Write device name header */
        *(uint32_t *)buf_ptr = (uint32_t)name_len;
        buf_ptr += sizeof(uint32_t);
        offset += sizeof(uint32_t);

        memcpy(buf_ptr, dev->name, name_len);
        buf_ptr += name_len;
        offset += name_len;

        /* Reserve space for data length */
        uint32_t *data_len_ptr = (uint32_t *)buf_ptr;
        buf_ptr += sizeof(uint32_t);
        offset += sizeof(uint32_t);

        /* Call device save callback */
        dev_size = ctx->device_state_size - offset;
        ret = dev->save(dev->dev_opaque, buf_ptr, &dev_size);
        if (ret < 0) {
            serial_print("[migration] ERROR: Failed to save device '");
            serial_print(dev->name);
            serial_print("'\n");
            return ret;
        }

        *data_len_ptr = (uint32_t)dev_size;
        offset += dev_size;

        serial_print("[migration] Saved device '");
        serial_print(dev->name);
        serial_print("' (");
        serial_print_hex(dev_size);
        serial_print(" bytes)\n");
    }

    ctx->device_state_used = offset;

    serial_print("[migration] Total device state: ");
    serial_print_hex(offset);
    serial_print(" bytes\n");

    return 0;
}

/**
 * Restore all device states from the context buffer
 */
static int load_all_device_states(migration_context_t *ctx)
{
    size_t offset = 0;
    int ret;

    serial_print("[migration] Loading device states...\n");

    if (!ctx->device_state_buf || ctx->device_state_used == 0) {
        serial_print("[migration] No device state to load\n");
        return 0;
    }

    while (offset < ctx->device_state_used) {
        uint8_t *buf_ptr = (uint8_t *)ctx->device_state_buf + offset;

        /* Read device name */
        uint32_t name_len = *(uint32_t *)buf_ptr;
        buf_ptr += sizeof(uint32_t);
        offset += sizeof(uint32_t);

        char dev_name[64];
        size_t copy_len = (name_len < sizeof(dev_name) - 1) ?
                           name_len : sizeof(dev_name) - 1;
        memcpy(dev_name, buf_ptr, copy_len);
        dev_name[copy_len] = '\0';
        buf_ptr += name_len;
        offset += name_len;

        /* Read data length */
        uint32_t data_len = *(uint32_t *)buf_ptr;
        buf_ptr += sizeof(uint32_t);
        offset += sizeof(uint32_t);

        /* Find matching device hook */
        bool found = false;
        uint32_t i;

        for (i = 0; i < MIGRATION_MAX_DEVICES; i++) {
            migration_device_hook_t *dev = &ctx->devices[i];

            if (!dev->registered || !dev->load) {
                continue;
            }

            if (strcmp(dev->name, dev_name) == 0) {
                ret = dev->load(dev->dev_opaque, buf_ptr, data_len);
                if (ret < 0) {
                    serial_print("[migration] ERROR: Failed to load "
                                 "device '");
                    serial_print(dev_name);
                    serial_print("'\n");
                    return ret;
                }
                found = true;
                break;
            }
        }

        if (!found) {
            serial_print("[migration] WARNING: No handler for device '");
            serial_print(dev_name);
            serial_print("'\n");
        }

        offset += data_len;
    }

    serial_print("[migration] Device state loaded\n");

    return 0;
}

/* ===========================================================================
 * Public API - Migration Lifecycle
 * ===========================================================================
 */

/**
 * vm_migration_prepare - Prepare a VM for migration
 * @vmid:       Virtual machine identifier
 * @direction:  MIGRATION_DIR_OUTGOING or MIGRATION_DIR_INCOMING
 * @mode:       Migration mode (precopy, postcopy, hybrid)
 * @ram_pages:  Total number of guest RAM pages
 * @num_vcpus:  Number of vCPUs in the VM
 *
 * Validates that the VM is in a migratable state, allocates migration
 * resources (dirty bitmap, device state buffer), and initializes the
 * migration context.
 *
 * Returns 0 on success, negative errno on error.
 */
int vm_migration_prepare(uint32_t vmid, int direction, int mode,
                         uint64_t ram_pages, uint32_t num_vcpus)
{
    migration_context_t *ctx;
    int ret;

    serial_print("[migration] Preparing migration for VM ");
    serial_print_hex(vmid);
    serial_print(" (direction=");
    serial_print_hex(direction);
    serial_print(", mode=");
    serial_print_hex(mode);
    serial_print(")\n");

    /* Validate parameters */
    if (ram_pages == 0 || num_vcpus == 0) {
        serial_print("[migration] ERROR: Invalid parameters\n");
        return -EINVAL;
    }

    mig_spin_lock(&g_migration_lock);

    /* Check for existing migration */
    if (find_migration(vmid) != NULL) {
        mig_spin_unlock(&g_migration_lock);
        serial_print("[migration] ERROR: Migration already in progress "
                     "for VM ");
        serial_print_hex(vmid);
        serial_print("\n");
        return -EBUSY;
    }

    /* Find free slot */
    ctx = find_free_migration();
    if (!ctx) {
        mig_spin_unlock(&g_migration_lock);
        serial_print("[migration] ERROR: No free migration slots\n");
        return -ENOMEM;
    }

    /* Initialize context */
    memset(ctx, 0, sizeof(*ctx));
    ctx->vmid = vmid;
    ctx->in_use = true;
    ctx->lock = 0;
    ctx->state = MIGRATION_STATE_PREPARING;
    ctx->direction = (migration_dir_t)direction;
    ctx->mode = (migration_mode_t)mode;
    ctx->num_vcpus = num_vcpus;
    ctx->vcpus_paused = false;
    ctx->total_ram_pages = ram_pages;
    ctx->pages_transferred = 0;
    ctx->precopy_iteration = 0;
    ctx->num_devices = 0;
    ctx->device_state_buf = NULL;
    ctx->device_state_size = 0;
    ctx->device_state_used = 0;
    ctx->last_error = 0;

    mig_spin_unlock(&g_migration_lock);

    /* Initialize dirty page tracking for outgoing migration */
    if (direction == MIGRATION_DIR_OUTGOING) {
        ret = dirty_tracker_init(&ctx->dirty_tracker, 0, ram_pages);
        if (ret < 0) {
            mig_spin_lock(&g_migration_lock);
            ctx->in_use = false;
            mig_spin_unlock(&g_migration_lock);
            return ret;
        }
    }

    serial_print("[migration] Migration prepared for VM ");
    serial_print_hex(vmid);
    serial_print(" (");
    serial_print_hex(ram_pages);
    serial_print(" pages, ");
    serial_print_hex(num_vcpus);
    serial_print(" vCPUs)\n");

    return 0;
}

/**
 * vm_migration_start - Begin the migration process
 * @vmid:   Virtual machine identifier
 *
 * For outgoing precopy migration:
 *   - Enables dirty page tracking
 *   - Begins the iterative precopy phase
 *   - VM continues running during this phase
 *
 * For incoming migration:
 *   - Prepares to receive pages and device state
 *
 * Returns 0 on success, negative errno on error.
 */
int vm_migration_start(uint32_t vmid)
{
    migration_context_t *ctx;

    serial_print("[migration] Starting migration for VM ");
    serial_print_hex(vmid);
    serial_print("\n");

    mig_spin_lock(&g_migration_lock);

    ctx = find_migration(vmid);
    if (!ctx) {
        mig_spin_unlock(&g_migration_lock);
        serial_print("[migration] ERROR: No migration context for VM ");
        serial_print_hex(vmid);
        serial_print("\n");
        return -ENOENT;
    }

    mig_spin_lock(&ctx->lock);
    mig_spin_unlock(&g_migration_lock);

    /* Validate state */
    if (ctx->state != MIGRATION_STATE_PREPARING) {
        mig_spin_unlock(&ctx->lock);
        serial_print("[migration] ERROR: Invalid migration state ");
        serial_print(migration_state_name(ctx->state));
        serial_print("\n");
        return -EINVAL;
    }

    /* Transition to appropriate state */
    if (ctx->direction == MIGRATION_DIR_OUTGOING) {
        if (ctx->mode == MIGRATION_MODE_POSTCOPY) {
            /* Postcopy: pause immediately, then start transferring */
            ctx->state = MIGRATION_STATE_POSTCOPY;
        } else {
            /* Precopy: enable dirty tracking, VM keeps running */
            ctx->state = MIGRATION_STATE_PRECOPY;
            ctx->dirty_tracker.active = true;
            ctx->precopy_iteration = 0;
        }
    } else {
        /* Incoming: ready to receive */
        ctx->state = MIGRATION_STATE_PRECOPY;
    }

    ctx->start_time = 0; /* Would be TSC in real implementation */

    mig_spin_unlock(&ctx->lock);

    serial_print("[migration] Migration started -> ");
    serial_print(migration_state_name(ctx->state));
    serial_print("\n");

    return 0;
}

/**
 * vm_migration_iterate - Perform one precopy iteration
 * @vmid:           Virtual machine identifier
 * @dirty_pages:    Output: number of dirty pages in this iteration
 *
 * Collects the current dirty bitmap and signals for transfer.
 * The caller is responsible for actually transferring the pages
 * via the transport layer.
 *
 * Returns:
 *   0  - More iterations needed
 *   1  - Converged (few enough dirty pages for final pause)
 *  <0  - Error
 */
int vm_migration_iterate(uint32_t vmid, uint64_t *dirty_pages)
{
    migration_context_t *ctx;
    uint64_t dirty_count;

    mig_spin_lock(&g_migration_lock);

    ctx = find_migration(vmid);
    if (!ctx) {
        mig_spin_unlock(&g_migration_lock);
        return -ENOENT;
    }

    mig_spin_lock(&ctx->lock);
    mig_spin_unlock(&g_migration_lock);

    if (ctx->state != MIGRATION_STATE_PRECOPY) {
        mig_spin_unlock(&ctx->lock);
        return -EINVAL;
    }

    ctx->precopy_iteration++;

    /* Collect dirty pages from this iteration */
    dirty_count = dirty_tracker_collect(&ctx->dirty_tracker);

    if (dirty_pages) {
        *dirty_pages = dirty_count;
    }

    ctx->pages_transferred += dirty_count;
    ctx->total_bytes_sent += dirty_count * PAGE_SIZE;

    serial_print("[migration] Precopy iteration ");
    serial_print_hex(ctx->precopy_iteration);
    serial_print(": ");
    serial_print_hex(dirty_count);
    serial_print(" dirty pages\n");

    /* Check convergence */
    bool converged = (dirty_count <= MIGRATION_CONVERGE_THRESHOLD) ||
                     (ctx->precopy_iteration >= MIGRATION_MAX_PRECOPY_ITERS);

    if (converged) {
        serial_print("[migration] Precopy converged after ");
        serial_print_hex(ctx->precopy_iteration);
        serial_print(" iterations\n");
    }

    mig_spin_unlock(&ctx->lock);

    return converged ? 1 : 0;
}

/**
 * vm_migration_pause_vm - Pause the VM for final migration state capture
 * @vmid:   Virtual machine identifier
 *
 * Pauses all vCPUs to create a consistent snapshot point.
 * Called after precopy converges to capture the final delta.
 *
 * Returns 0 on success, negative errno on error.
 */
int vm_migration_pause_vm(uint32_t vmid)
{
    migration_context_t *ctx;
    int ret;

    serial_print("[migration] Pausing VM ");
    serial_print_hex(vmid);
    serial_print(" for final migration phase\n");

    mig_spin_lock(&g_migration_lock);

    ctx = find_migration(vmid);
    if (!ctx) {
        mig_spin_unlock(&g_migration_lock);
        return -ENOENT;
    }

    mig_spin_lock(&ctx->lock);
    mig_spin_unlock(&g_migration_lock);

    if (ctx->state != MIGRATION_STATE_PRECOPY &&
        ctx->state != MIGRATION_STATE_POSTCOPY) {
        mig_spin_unlock(&ctx->lock);
        return -EINVAL;
    }

    /* Pause all vCPUs */
    ret = pause_all_vcpus(ctx);
    if (ret < 0) {
        mig_spin_unlock(&ctx->lock);
        return ret;
    }

    /* Disable dirty tracking - we have the final state */
    ctx->dirty_tracker.active = false;

    ctx->state = MIGRATION_STATE_PAUSED;
    ctx->downtime_start = 0; /* Would be TSC */

    mig_spin_unlock(&ctx->lock);

    serial_print("[migration] VM ");
    serial_print_hex(vmid);
    serial_print(" paused for migration\n");

    return 0;
}

/**
 * vm_migration_complete - Complete the migration
 * @vmid:   Virtual machine identifier
 *
 * For outgoing migration:
 *   - Serializes all device state
 *   - Captures final dirty pages
 *   - Signals the transport layer to send final state
 *   - Marks the VM as migrated (will not resume locally)
 *
 * For incoming migration:
 *   - Loads device state from received data
 *   - Resumes vCPUs on the destination
 *
 * Returns 0 on success, negative errno on error.
 */
int vm_migration_complete(uint32_t vmid)
{
    migration_context_t *ctx;
    int ret;

    serial_print("[migration] Completing migration for VM ");
    serial_print_hex(vmid);
    serial_print("\n");

    mig_spin_lock(&g_migration_lock);

    ctx = find_migration(vmid);
    if (!ctx) {
        mig_spin_unlock(&g_migration_lock);
        serial_print("[migration] ERROR: No migration context\n");
        return -ENOENT;
    }

    mig_spin_lock(&ctx->lock);
    mig_spin_unlock(&g_migration_lock);

    /* Must be paused or in postcopy for outgoing */
    if (ctx->direction == MIGRATION_DIR_OUTGOING &&
        ctx->state != MIGRATION_STATE_PAUSED) {
        mig_spin_unlock(&ctx->lock);
        serial_print("[migration] ERROR: VM must be paused before "
                     "completing outgoing migration\n");
        return -EINVAL;
    }

    ctx->state = MIGRATION_STATE_COMPLETING;

    mig_spin_unlock(&ctx->lock);

    if (ctx->direction == MIGRATION_DIR_OUTGOING) {
        /* Serialize all device states */
        ret = save_all_device_states(ctx);
        if (ret < 0) {
            serial_print("[migration] ERROR: Device state save failed\n");
            ctx->state = MIGRATION_STATE_FAILED;
            ctx->last_error = ret;
            return ret;
        }

        /* Collect final dirty pages */
        uint64_t final_dirty = dirty_tracker_collect(&ctx->dirty_tracker);
        serial_print("[migration] Final dirty pages: ");
        serial_print_hex(final_dirty);
        serial_print("\n");

    } else {
        /* Incoming: load device state and resume vCPUs */
        ret = load_all_device_states(ctx);
        if (ret < 0) {
            serial_print("[migration] ERROR: Device state load failed\n");
            ctx->state = MIGRATION_STATE_FAILED;
            ctx->last_error = ret;
            return ret;
        }

        /* Resume vCPUs on the destination */
        if (ctx->vcpus_paused) {
            ret = resume_all_vcpus(ctx);
            if (ret < 0) {
                ctx->state = MIGRATION_STATE_FAILED;
                ctx->last_error = ret;
                return ret;
            }
        }
    }

    ctx->downtime_end = 0; /* Would be TSC */

    mig_spin_lock(&ctx->lock);
    ctx->state = MIGRATION_STATE_COMPLETED;
    mig_spin_unlock(&ctx->lock);

    serial_print("[migration] Migration completed for VM ");
    serial_print_hex(vmid);
    serial_print(" (total transferred: ");
    serial_print_hex(ctx->pages_transferred);
    serial_print(" pages, ");
    serial_print_hex(ctx->total_bytes_sent);
    serial_print(" bytes)\n");

    return 0;
}

/**
 * vm_migration_abort - Abort an in-progress migration
 * @vmid:       Virtual machine identifier
 * @reason:     Reason code for the abort
 *
 * Rolls back the migration:
 *   - Resumes vCPUs if they were paused
 *   - Disables dirty tracking
 *   - Releases migration resources
 *   - Returns the VM to its pre-migration state
 *
 * Returns 0 on success, negative errno on error.
 */
int vm_migration_abort(uint32_t vmid, int reason)
{
    migration_context_t *ctx;

    serial_print("[migration] Aborting migration for VM ");
    serial_print_hex(vmid);
    serial_print(" (reason=");
    serial_print_hex(reason);
    serial_print(")\n");

    mig_spin_lock(&g_migration_lock);

    ctx = find_migration(vmid);
    if (!ctx) {
        mig_spin_unlock(&g_migration_lock);
        serial_print("[migration] ERROR: No migration context\n");
        return -ENOENT;
    }

    mig_spin_lock(&ctx->lock);
    mig_spin_unlock(&g_migration_lock);

    /* Cannot abort a completed migration */
    if (ctx->state == MIGRATION_STATE_COMPLETED) {
        mig_spin_unlock(&ctx->lock);
        serial_print("[migration] ERROR: Cannot abort completed migration\n");
        return -EINVAL;
    }

    ctx->state = MIGRATION_STATE_ABORTING;
    ctx->last_error = reason;

    mig_spin_unlock(&ctx->lock);

    /* Resume vCPUs if paused */
    if (ctx->vcpus_paused) {
        resume_all_vcpus(ctx);
    }

    /* Disable dirty tracking */
    ctx->dirty_tracker.active = false;

    /* Release dirty tracker resources */
    dirty_tracker_destroy(&ctx->dirty_tracker);

    /* Release device state buffer */
    if (ctx->device_state_buf) {
        uint64_t buf_pages = (ctx->device_state_size + PAGE_SIZE - 1) /
                              PAGE_SIZE;
        page_free_contiguous((uint64_t)(uintptr_t)ctx->device_state_buf,
                             buf_pages);
        ctx->device_state_buf = NULL;
        ctx->device_state_size = 0;
    }

    mig_spin_lock(&ctx->lock);
    ctx->state = MIGRATION_STATE_FAILED;
    mig_spin_unlock(&ctx->lock);

    serial_print("[migration] Migration aborted for VM ");
    serial_print_hex(vmid);
    serial_print("\n");

    return 0;
}

/* ===========================================================================
 * Device Hook Registration
 * ===========================================================================
 */

/**
 * vm_migration_register_device - Register a device for state migration
 * @vmid:       Virtual machine identifier
 * @name:       Device name for identification in the stream
 * @opaque:     Device-private context pointer
 * @save:       Callback to serialize device state
 * @load:       Callback to deserialize device state
 *
 * Devices must register before migration starts. The save/load callbacks
 * will be invoked during vm_migration_complete.
 *
 * Returns 0 on success, negative errno on error.
 */
int vm_migration_register_device(uint32_t vmid, const char *name,
                                 void *opaque,
                                 device_save_fn save,
                                 device_load_fn load)
{
    migration_context_t *ctx;
    uint32_t i;

    if (!name || (!save && !load)) {
        return -EINVAL;
    }

    mig_spin_lock(&g_migration_lock);

    ctx = find_migration(vmid);
    if (!ctx) {
        mig_spin_unlock(&g_migration_lock);
        return -ENOENT;
    }

    mig_spin_lock(&ctx->lock);
    mig_spin_unlock(&g_migration_lock);

    /* Find free device slot */
    for (i = 0; i < MIGRATION_MAX_DEVICES; i++) {
        if (!ctx->devices[i].registered) {
            ctx->devices[i].name = name;
            ctx->devices[i].dev_opaque = opaque;
            ctx->devices[i].save = save;
            ctx->devices[i].load = load;
            ctx->devices[i].registered = true;
            ctx->num_devices++;

            mig_spin_unlock(&ctx->lock);

            serial_print("[migration] Registered device '");
            serial_print(name);
            serial_print("' for VM ");
            serial_print_hex(vmid);
            serial_print("\n");

            return 0;
        }
    }

    mig_spin_unlock(&ctx->lock);
    serial_print("[migration] ERROR: No free device slots\n");
    return -ENOMEM;
}

/* ===========================================================================
 * Dirty Page Notification
 * ===========================================================================
 */

/**
 * vm_migration_mark_dirty - Notify migration that a page was dirtied
 * @vmid:   Virtual machine identifier
 * @gpa:    Guest physical address of the dirty page
 *
 * Called by the EPT/NPT violation handler when a write is detected
 * during active migration dirty tracking.
 */
void vm_migration_mark_dirty(uint32_t vmid, uint64_t gpa)
{
    migration_context_t *ctx;

    /* Fast path: skip if no migrations active */
    ctx = find_migration(vmid);
    if (!ctx || ctx->state != MIGRATION_STATE_PRECOPY) {
        return;
    }

    dirty_tracker_mark_page(&ctx->dirty_tracker, gpa);
}

/* ===========================================================================
 * Migration Status Query
 * ===========================================================================
 */

/**
 * vm_migration_get_state - Get the current migration state
 * @vmid:   Virtual machine identifier
 *
 * Returns migration state, or -ENOENT if no migration is active.
 */
int vm_migration_get_state(uint32_t vmid)
{
    migration_context_t *ctx;
    migration_state_t state;

    mig_spin_lock(&g_migration_lock);

    ctx = find_migration(vmid);
    if (!ctx) {
        mig_spin_unlock(&g_migration_lock);
        return -ENOENT;
    }

    state = ctx->state;
    mig_spin_unlock(&g_migration_lock);

    return (int)state;
}

/**
 * vm_migration_get_progress - Get migration progress information
 * @vmid:               Virtual machine identifier
 * @pages_transferred:  Output: total pages transferred
 * @bytes_sent:         Output: total bytes sent
 * @precopy_iters:      Output: number of precopy iterations completed
 *
 * Returns 0 on success, negative errno on error.
 */
int vm_migration_get_progress(uint32_t vmid, uint64_t *pages_transferred,
                              uint64_t *bytes_sent,
                              uint32_t *precopy_iters)
{
    migration_context_t *ctx;

    mig_spin_lock(&g_migration_lock);

    ctx = find_migration(vmid);
    if (!ctx) {
        mig_spin_unlock(&g_migration_lock);
        return -ENOENT;
    }

    if (pages_transferred) {
        *pages_transferred = ctx->pages_transferred;
    }
    if (bytes_sent) {
        *bytes_sent = ctx->total_bytes_sent;
    }
    if (precopy_iters) {
        *precopy_iters = ctx->precopy_iteration;
    }

    mig_spin_unlock(&g_migration_lock);

    return 0;
}

/* ===========================================================================
 * Cleanup
 * ===========================================================================
 */

/**
 * vm_migration_cleanup - Release all migration resources for a VM
 * @vmid:   Virtual machine identifier
 *
 * Called after migration is completed or aborted to free the context.
 *
 * Returns 0 on success, negative errno on error.
 */
int vm_migration_cleanup(uint32_t vmid)
{
    migration_context_t *ctx;

    serial_print("[migration] Cleaning up migration for VM ");
    serial_print_hex(vmid);
    serial_print("\n");

    mig_spin_lock(&g_migration_lock);

    ctx = find_migration(vmid);
    if (!ctx) {
        mig_spin_unlock(&g_migration_lock);
        return -ENOENT;
    }

    /* Release dirty tracker */
    dirty_tracker_destroy(&ctx->dirty_tracker);

    /* Release device state buffer */
    if (ctx->device_state_buf) {
        uint64_t buf_pages = (ctx->device_state_size + PAGE_SIZE - 1) /
                              PAGE_SIZE;
        page_free_contiguous((uint64_t)(uintptr_t)ctx->device_state_buf,
                             buf_pages);
        ctx->device_state_buf = NULL;
    }

    /* Mark as free */
    ctx->in_use = false;

    mig_spin_unlock(&g_migration_lock);

    serial_print("[migration] Cleanup complete for VM ");
    serial_print_hex(vmid);
    serial_print("\n");

    return 0;
}

/* ===========================================================================
 * Subsystem Init/Shutdown
 * ===========================================================================
 */

/**
 * vm_migration_init - Initialize the migration subsystem
 *
 * Returns 0 on success.
 */
int vm_migration_init(void)
{
    serial_print("[migration] Initializing migration subsystem...\n");

    memset(g_migrations, 0, sizeof(g_migrations));
    g_migration_lock = 0;

    serial_print("[migration] Migration subsystem initialized (max: ");
    serial_print_hex(MIGRATION_MAX_CONTEXTS);
    serial_print(" concurrent migrations)\n");

    return 0;
}

/**
 * vm_migration_shutdown - Shutdown the migration subsystem
 *
 * Aborts all active migrations and releases resources.
 */
void vm_migration_shutdown(void)
{
    uint32_t i;

    serial_print("[migration] Shutting down migration subsystem...\n");

    for (i = 0; i < MIGRATION_MAX_CONTEXTS; i++) {
        if (g_migrations[i].in_use) {
            if (g_migrations[i].state != MIGRATION_STATE_COMPLETED &&
                g_migrations[i].state != MIGRATION_STATE_FAILED) {
                vm_migration_abort(g_migrations[i].vmid, -1);
            }
            vm_migration_cleanup(g_migrations[i].vmid);
        }
    }

    serial_print("[migration] Migration subsystem shutdown complete\n");
}
