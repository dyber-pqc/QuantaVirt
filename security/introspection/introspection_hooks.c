/* ===========================================================================
 * QuantaVirt Hypervisor - VM Introspection Hooks
 * File: security/introspection/introspection_hooks.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * EPT/NPT violation-based memory introspection hooks. Security modules
 * register watches on guest physical address ranges. When the guest
 * triggers an EPT/NPT violation in a watched region, the corresponding
 * callback is invoked to inspect or deny the access.
 *
 * Integration: The VMexit handler calls introspect_on_ept_violation()
 * for every EPT/NPT violation before forwarding to default handling.
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/log.h>
#include "introspection_hooks.h"

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define IHOOK_TAG               "introspect"

/* ===========================================================================
 * Data Types
 * ===========================================================================
 */

/**
 * Single watch entry — monitors a contiguous GPA range for a VM
 */
typedef struct {
    bool                    active;
    uint32_t                vm_id;
    uint64_t                gpa_start;
    uint64_t                gpa_end;        /* exclusive */
    uint32_t                access_mask;    /* INTROSPECT_ACCESS_* */
    introspect_callback_t   callback;
    void                    *user_data;
    uint64_t                hit_count;
} introspect_watch_t;

/**
 * Global introspection context
 */
typedef struct {
    bool                initialized;
    introspect_watch_t  watches[INTROSPECT_MAX_WATCHES];
    uint32_t            watch_count;
    introspect_stats_t  stats;
} introspect_ctx_t;

/* ===========================================================================
 * Module State
 * ===========================================================================
 */

static introspect_ctx_t *g_ihook_ctx = NULL;

/* ===========================================================================
 * Private Helpers
 * ===========================================================================
 */

/**
 * introspect_find_watch - Find a watch by VM and GPA
 *
 * @param vm_id     Virtual machine identifier
 * @param gpa       Guest physical address (must be within range)
 * @return          Pointer to watch entry or NULL
 */
static introspect_watch_t *introspect_find_watch(uint32_t vm_id, uint64_t gpa)
{
    uint32_t i;

    for (i = 0; i < INTROSPECT_MAX_WATCHES; i++) {
        introspect_watch_t *w = &g_ihook_ctx->watches[i];
        if (w->active && w->vm_id == vm_id &&
            gpa >= w->gpa_start && gpa < w->gpa_end)
            return w;
    }

    return NULL;
}

/**
 * introspect_find_watch_exact - Find a watch by VM and exact start GPA
 *
 * @param vm_id     Virtual machine identifier
 * @param gpa       Start address of the watched region
 * @return          Pointer to watch entry or NULL
 */
static introspect_watch_t *introspect_find_watch_exact(uint32_t vm_id,
                                                         uint64_t gpa)
{
    uint32_t i;

    for (i = 0; i < INTROSPECT_MAX_WATCHES; i++) {
        introspect_watch_t *w = &g_ihook_ctx->watches[i];
        if (w->active && w->vm_id == vm_id && w->gpa_start == gpa)
            return w;
    }

    return NULL;
}

/**
 * introspect_alloc_watch - Allocate a free watch slot
 *
 * @return  Pointer to an unused watch entry or NULL
 */
static introspect_watch_t *introspect_alloc_watch(void)
{
    uint32_t i;

    for (i = 0; i < INTROSPECT_MAX_WATCHES; i++) {
        if (!g_ihook_ctx->watches[i].active)
            return &g_ihook_ctx->watches[i];
    }

    return NULL;
}

/* ===========================================================================
 * Initialization
 * ===========================================================================
 */

/**
 * introspect_init - Initialize the introspection hooks subsystem
 *
 * @return 0 on success, negative errno on error
 */
int introspect_init(void)
{
    if (g_ihook_ctx) {
        pr_warn("%s: already initialized\n", IHOOK_TAG);
        return -EALREADY;
    }

    g_ihook_ctx = kzalloc(sizeof(introspect_ctx_t), 0);
    if (!g_ihook_ctx) {
        pr_err("%s: failed to allocate context\n", IHOOK_TAG);
        return -ENOMEM;
    }

    g_ihook_ctx->initialized = true;

    pr_info("%s: initialized (max %u watches)\n", IHOOK_TAG,
            INTROSPECT_MAX_WATCHES);
    return 0;
}

/**
 * introspect_shutdown - Shutdown the introspection hooks subsystem
 */
void introspect_shutdown(void)
{
    if (!g_ihook_ctx)
        return;

    pr_info("%s: shutdown — %llu violations caught, %u watches active\n",
            IHOOK_TAG,
            (unsigned long long)g_ihook_ctx->stats.violations_caught,
            g_ihook_ctx->stats.watches_active);

    kfree(g_ihook_ctx);
    g_ihook_ctx = NULL;
}

/* ===========================================================================
 * Watch Registration
 * ===========================================================================
 */

/**
 * introspect_watch_region - Register a memory watch on a GPA range
 *
 * When the guest accesses the range with matching access type, the
 * callback is invoked from the VMexit handler context.
 *
 * @param vm_id         Virtual machine identifier
 * @param gpa           Start of the guest physical address range
 * @param size          Size of the region in bytes (must be > 0)
 * @param access_mask   Bitmask of INTROSPECT_ACCESS_* flags to watch
 * @param callback      Function to call on violation
 * @param user_data     Opaque pointer passed to callback
 * @return              0 on success, negative errno on error
 */
int introspect_watch_region(uint32_t vm_id, uint64_t gpa, uint64_t size,
                             uint32_t access_mask,
                             introspect_callback_t callback,
                             void *user_data)
{
    introspect_watch_t *watch;

    if (!g_ihook_ctx || !g_ihook_ctx->initialized)
        return -EINVAL;

    if (size == 0 || !callback)
        return -EINVAL;

    if (access_mask == 0)
        return -EINVAL;

    /* Check for duplicate watch on same VM + GPA */
    if (introspect_find_watch_exact(vm_id, gpa)) {
        pr_warn("%s: watch already exists for VM %u GPA 0x%llx\n",
                IHOOK_TAG, vm_id, (unsigned long long)gpa);
        return -EEXIST;
    }

    watch = introspect_alloc_watch();
    if (!watch) {
        pr_err("%s: no free watch slots\n", IHOOK_TAG);
        return -ENOSPC;
    }

    watch->active = true;
    watch->vm_id = vm_id;
    watch->gpa_start = gpa;
    watch->gpa_end = gpa + size;
    watch->access_mask = access_mask;
    watch->callback = callback;
    watch->user_data = user_data;
    watch->hit_count = 0;

    g_ihook_ctx->watch_count++;
    g_ihook_ctx->stats.watches_active++;

    pr_debug("%s: VM %u watch [0x%llx - 0x%llx) access=0x%x\n",
             IHOOK_TAG, vm_id,
             (unsigned long long)gpa,
             (unsigned long long)(gpa + size),
             access_mask);
    return 0;
}

/**
 * introspect_unwatch_region - Remove a watch on a guest physical address
 *
 * @param vm_id     Virtual machine identifier
 * @param gpa       Start address of the watched region
 * @return          0 on success, -ENOENT if no such watch
 */
int introspect_unwatch_region(uint32_t vm_id, uint64_t gpa)
{
    introspect_watch_t *watch;

    if (!g_ihook_ctx || !g_ihook_ctx->initialized)
        return -EINVAL;

    watch = introspect_find_watch_exact(vm_id, gpa);
    if (!watch)
        return -ENOENT;

    pr_debug("%s: VM %u unwatch GPA 0x%llx (hits=%llu)\n",
             IHOOK_TAG, vm_id, (unsigned long long)gpa,
             (unsigned long long)watch->hit_count);

    watch->active = false;
    watch->callback = NULL;
    watch->user_data = NULL;

    if (g_ihook_ctx->watch_count > 0)
        g_ihook_ctx->watch_count--;
    if (g_ihook_ctx->stats.watches_active > 0)
        g_ihook_ctx->stats.watches_active--;

    return 0;
}

/* ===========================================================================
 * EPT/NPT Violation Dispatch
 * ===========================================================================
 */

/**
 * introspect_on_ept_violation - Handle an EPT/NPT violation
 *
 * Called from the VMexit handler for every EPT/NPT violation before
 * the default handling path. Iterates all active watches to find
 * matching regions and dispatches their callbacks.
 *
 * @param vm_id         Virtual machine identifier
 * @param gpa           Guest physical address that faulted
 * @param access_type   Bitmask of INTROSPECT_ACCESS_* indicating the access
 * @return              0 if no watch matched or all allowed,
 *                      -EACCES if any callback denied the access,
 *                      negative errno on error
 */
int introspect_on_ept_violation(uint32_t vm_id, uint64_t gpa,
                                 uint32_t access_type)
{
    uint32_t i;
    bool matched = false;
    int result = 0;

    if (!g_ihook_ctx || !g_ihook_ctx->initialized)
        return 0;

    for (i = 0; i < INTROSPECT_MAX_WATCHES; i++) {
        introspect_watch_t *w = &g_ihook_ctx->watches[i];
        int cb_rc;

        if (!w->active)
            continue;
        if (w->vm_id != vm_id)
            continue;
        if (gpa < w->gpa_start || gpa >= w->gpa_end)
            continue;
        if ((w->access_mask & access_type) == 0)
            continue;

        /* Watch matches this violation */
        matched = true;
        w->hit_count++;
        g_ihook_ctx->stats.violations_caught++;

        cb_rc = w->callback(vm_id, gpa, access_type, w->user_data);
        if (cb_rc == -EACCES) {
            g_ihook_ctx->stats.violations_denied++;
            result = -EACCES;
            pr_debug("%s: VM %u GPA 0x%llx access DENIED by watch\n",
                     IHOOK_TAG, vm_id, (unsigned long long)gpa);
        } else {
            g_ihook_ctx->stats.violations_allowed++;
        }
    }

    if (!matched) {
        /* No watch covers this GPA — let default VMexit handling proceed */
        return 0;
    }

    return result;
}

/* ===========================================================================
 * Statistics
 * ===========================================================================
 */

/**
 * introspect_get_stats - Retrieve introspection statistics
 *
 * @param stats     Output: statistics structure
 */
void introspect_get_stats(introspect_stats_t *stats)
{
    if (!stats)
        return;

    if (!g_ihook_ctx) {
        stats->violations_caught = 0;
        stats->violations_allowed = 0;
        stats->violations_denied = 0;
        stats->watches_active = 0;
        return;
    }

    *stats = g_ihook_ctx->stats;
}
