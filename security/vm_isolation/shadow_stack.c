/* ===========================================================================
 * QuantaVirt Hypervisor - Shadow Stack
 * File: security/vm_isolation/shadow_stack.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Shadow stack implementation for backward-edge Control Flow Integrity.
 * Maintains a parallel stack of return addresses that is verified on
 * function return. Detects ROP (Return-Oriented Programming) and other
 * return address corruption attacks. Supports hardware CET shadow stacks
 * (Intel CET-SS) and software fallback.
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/log.h>
#include <pqc/crypto.h>
#include <pqc/sha3.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define SS_MAX_THREADS          256
#define SS_MAX_DEPTH            1024    /* Max call depth per thread */
#define SS_MAX_NAME_LEN         64

/* Shadow stack modes */
#define SS_MODE_DISABLED        0x00
#define SS_MODE_SOFTWARE        0x01    /* Software shadow stack */
#define SS_MODE_HARDWARE        0x02    /* Intel CET-SS / AMD Shadow Stack */
#define SS_MODE_HYBRID          0x03    /* HW + SW verification */

/* Shadow stack states */
#define SS_STATE_FREE           0x00
#define SS_STATE_ACTIVE         0x01
#define SS_STATE_SUSPENDED      0x02
#define SS_STATE_OVERFLOW       0x03

/* Violation types */
#define SS_VIOL_RETURN_MISMATCH 0x01   /* Return address mismatch */
#define SS_VIOL_UNDERFLOW       0x02   /* Pop from empty stack */
#define SS_VIOL_OVERFLOW        0x03   /* Stack depth exceeded */
#define SS_VIOL_CORRUPTION      0x04   /* Shadow stack memory corrupted */
#define SS_VIOL_TOKEN_INVALID   0x05   /* CET restore token invalid */

/* ===========================================================================
 * Data Types
 * ===========================================================================
 */

/**
 * Shadow stack entry
 */
typedef struct {
    uint64_t        return_addr;
    uint64_t        frame_ptr;      /* For additional validation */
    uint64_t        call_site;      /* Address of the call instruction */
} ss_entry_t;

/**
 * Per-thread shadow stack
 */
typedef struct {
    uint32_t        thread_id;
    uint32_t        state;
    ss_entry_t      stack[SS_MAX_DEPTH];
    uint32_t        depth;          /* Current stack depth */
    uint32_t        max_depth;      /* Max depth reached */
    uint64_t        push_count;
    uint64_t        pop_count;
    uint64_t        violation_count;
    uint64_t        token;          /* CET restore token */
} ss_thread_t;

/**
 * Shadow stack violation record
 */
typedef struct {
    uint32_t        thread_id;
    uint32_t        violation_type;
    uint64_t        expected_addr;
    uint64_t        actual_addr;
    uint64_t        call_site;
    uint32_t        depth_at_violation;
    uint64_t        timestamp;
} ss_violation_t;

/**
 * Shadow stack context
 */
typedef struct {
    bool                initialized;
    uint32_t            mode;
    ss_thread_t         threads[SS_MAX_THREADS];
    uint32_t            thread_count;
    uint32_t            next_thread_id;
    ss_violation_t      last_violation;
    uint64_t            total_pushes;
    uint64_t            total_pops;
    uint64_t            total_violations;
    uint64_t            total_matches;
    bool                hw_available;       /* Hardware CET available */
} ss_ctx_t;

/* ===========================================================================
 * Module State
 * ===========================================================================
 */

static ss_ctx_t *g_ss_ctx = NULL;

/* ===========================================================================
 * Private Functions
 * ===========================================================================
 */

static uint64_t ss_get_timestamp(void)
{
    static uint64_t counter = 1000000;
    return counter++;
}

static ss_thread_t *ss_find_thread(uint32_t thread_id)
{
    uint32_t i;

    if (!g_ss_ctx)
        return NULL;

    for (i = 0; i < g_ss_ctx->thread_count; i++) {
        if (g_ss_ctx->threads[i].thread_id == thread_id &&
            g_ss_ctx->threads[i].state != SS_STATE_FREE)
            return &g_ss_ctx->threads[i];
    }

    return NULL;
}

/**
 * Record a violation
 */
static void ss_record_violation(uint32_t thread_id,
                                 uint32_t violation_type,
                                 uint64_t expected_addr,
                                 uint64_t actual_addr,
                                 uint64_t call_site,
                                 uint32_t depth)
{
    ss_violation_t *v = &g_ss_ctx->last_violation;
    ss_thread_t *thread;

    v->thread_id = thread_id;
    v->violation_type = violation_type;
    v->expected_addr = expected_addr;
    v->actual_addr = actual_addr;
    v->call_site = call_site;
    v->depth_at_violation = depth;
    v->timestamp = ss_get_timestamp();

    g_ss_ctx->total_violations++;

    thread = ss_find_thread(thread_id);
    if (thread)
        thread->violation_count++;

    pr_warn("shadow_stack: violation thread=%u type=%u "
            "expected=0x%llx actual=0x%llx depth=%u\n",
            thread_id, violation_type,
            (unsigned long long)expected_addr,
            (unsigned long long)actual_addr, depth);
}

/**
 * Generate a CET-style restore token
 */
static uint64_t ss_generate_token(uint32_t thread_id)
{
    uint8_t seed[12];
    uint8_t hash[SHA3_256_DIGEST_SIZE];
    uint64_t token;

    memcpy(seed, &thread_id, 4);
    uint64_t ts = ss_get_timestamp();
    memcpy(seed + 4, &ts, 8);

    crypto_sha3_256(seed, sizeof(seed), hash);

    memcpy(&token, hash, sizeof(token));
    return token;
}

/* ===========================================================================
 * Initialization
 * ===========================================================================
 */

/**
 * Initialize the shadow stack subsystem
 *
 * @param mode  Shadow stack mode (SOFTWARE/HARDWARE/HYBRID)
 * @return      0 on success, negative on error
 */
int ss_init(uint32_t mode)
{
    if (g_ss_ctx) {
        pr_warn("shadow_stack: already initialized\n");
        return -EALREADY;
    }

    g_ss_ctx = kzalloc(sizeof(ss_ctx_t), 0);
    if (!g_ss_ctx) {
        pr_err("shadow_stack: failed to allocate context\n");
        return -ENOMEM;
    }

    g_ss_ctx->mode = mode;
    g_ss_ctx->next_thread_id = 1;
    g_ss_ctx->initialized = true;

    /* Check hardware CET availability */
    /* In a real implementation: check CPUID for CET-SS support */
    g_ss_ctx->hw_available = (mode == SS_MODE_HARDWARE ||
                               mode == SS_MODE_HYBRID);

    pr_info("shadow_stack: initialized (mode=%s, hw=%s)\n",
            mode == SS_MODE_HARDWARE ? "hardware" :
            mode == SS_MODE_HYBRID ? "hybrid" :
            mode == SS_MODE_SOFTWARE ? "software" : "disabled",
            g_ss_ctx->hw_available ? "yes" : "no");
    return 0;
}

/**
 * Shutdown the shadow stack subsystem
 */
void ss_shutdown(void)
{
    if (!g_ss_ctx)
        return;

    kfree(g_ss_ctx);
    g_ss_ctx = NULL;

    pr_info("shadow_stack: shutdown complete\n");
}

/* ===========================================================================
 * Thread Management
 * ===========================================================================
 */

/**
 * Create a shadow stack for a thread
 *
 * @param thread_id     Output: assigned thread ID
 * @return              0 on success, negative on error
 */
int ss_create_thread(uint32_t *thread_id)
{
    ss_thread_t *thread;

    if (!g_ss_ctx || !g_ss_ctx->initialized)
        return -EINVAL;

    if (!thread_id)
        return -EINVAL;

    if (g_ss_ctx->thread_count >= SS_MAX_THREADS)
        return -ENOSPC;

    thread = &g_ss_ctx->threads[g_ss_ctx->thread_count];
    crypto_secure_zero(thread, sizeof(ss_thread_t));

    thread->thread_id = g_ss_ctx->next_thread_id++;
    thread->state = SS_STATE_ACTIVE;
    thread->token = ss_generate_token(thread->thread_id);

    *thread_id = thread->thread_id;
    g_ss_ctx->thread_count++;

    pr_debug("shadow_stack: created thread %u\n", thread->thread_id);
    return 0;
}

/**
 * Destroy a thread's shadow stack
 *
 * @param thread_id     Thread ID
 * @return              0 on success, negative on error
 */
int ss_destroy_thread(uint32_t thread_id)
{
    ss_thread_t *thread;

    thread = ss_find_thread(thread_id);
    if (!thread)
        return -ENOENT;

    crypto_secure_zero(thread, sizeof(ss_thread_t));
    thread->state = SS_STATE_FREE;
    return 0;
}

/**
 * Suspend a thread's shadow stack (e.g., on context switch)
 *
 * @param thread_id     Thread ID
 * @return              0 on success, negative on error
 */
int ss_suspend_thread(uint32_t thread_id)
{
    ss_thread_t *thread;

    thread = ss_find_thread(thread_id);
    if (!thread)
        return -ENOENT;

    if (thread->state != SS_STATE_ACTIVE)
        return -EINVAL;

    thread->state = SS_STATE_SUSPENDED;
    return 0;
}

/**
 * Resume a thread's shadow stack
 *
 * @param thread_id     Thread ID
 * @return              0 on success, negative on error
 */
int ss_resume_thread(uint32_t thread_id)
{
    ss_thread_t *thread;

    thread = ss_find_thread(thread_id);
    if (!thread)
        return -ENOENT;

    if (thread->state != SS_STATE_SUSPENDED)
        return -EINVAL;

    thread->state = SS_STATE_ACTIVE;
    return 0;
}

/* ===========================================================================
 * Shadow Stack Operations
 * ===========================================================================
 */

/**
 * Push a return address on the shadow stack (called on function entry)
 *
 * @param thread_id     Thread ID
 * @param return_addr   Return address to save
 * @param frame_ptr     Frame pointer (for extra validation)
 * @param call_site     Address of the call instruction
 * @return              0 on success, -EACCES on overflow
 */
int ss_push(uint32_t thread_id, uint64_t return_addr,
             uint64_t frame_ptr, uint64_t call_site)
{
    ss_thread_t *thread;
    ss_entry_t *entry;

    if (!g_ss_ctx || g_ss_ctx->mode == SS_MODE_DISABLED)
        return 0;

    thread = ss_find_thread(thread_id);
    if (!thread)
        return -ENOENT;

    if (thread->state != SS_STATE_ACTIVE)
        return -EINVAL;

    if (thread->depth >= SS_MAX_DEPTH) {
        thread->state = SS_STATE_OVERFLOW;
        ss_record_violation(thread_id, SS_VIOL_OVERFLOW,
                            return_addr, 0, call_site, thread->depth);
        return -EACCES;
    }

    entry = &thread->stack[thread->depth];
    entry->return_addr = return_addr;
    entry->frame_ptr = frame_ptr;
    entry->call_site = call_site;

    thread->depth++;
    thread->push_count++;
    g_ss_ctx->total_pushes++;

    if (thread->depth > thread->max_depth)
        thread->max_depth = thread->depth;

    return 0;
}

/**
 * Verify and pop a return address from the shadow stack (called on return)
 *
 * @param thread_id     Thread ID
 * @param return_addr   Actual return address from the real stack
 * @return              0 if match, -EACCES if mismatch (violation)
 */
int ss_pop_verify(uint32_t thread_id, uint64_t return_addr)
{
    ss_thread_t *thread;
    ss_entry_t *entry;

    if (!g_ss_ctx || g_ss_ctx->mode == SS_MODE_DISABLED)
        return 0;

    thread = ss_find_thread(thread_id);
    if (!thread)
        return -ENOENT;

    if (thread->state != SS_STATE_ACTIVE)
        return -EINVAL;

    if (thread->depth == 0) {
        ss_record_violation(thread_id, SS_VIOL_UNDERFLOW,
                            0, return_addr, 0, 0);
        return -EACCES;
    }

    thread->depth--;
    entry = &thread->stack[thread->depth];
    thread->pop_count++;
    g_ss_ctx->total_pops++;

    if (entry->return_addr != return_addr) {
        /* Return address mismatch - possible ROP attack */
        ss_record_violation(thread_id, SS_VIOL_RETURN_MISMATCH,
                            entry->return_addr, return_addr,
                            entry->call_site, thread->depth);

        /* Restore depth for potential recovery */
        thread->depth++;

        return -EACCES;
    }

    g_ss_ctx->total_matches++;
    return 0;
}

/**
 * Peek at the top of the shadow stack without popping
 *
 * @param thread_id     Thread ID
 * @param return_addr   Output: top return address
 * @param call_site     Output: corresponding call site
 * @return              0 on success, negative on error
 */
int ss_peek(uint32_t thread_id, uint64_t *return_addr,
             uint64_t *call_site)
{
    ss_thread_t *thread;
    ss_entry_t *entry;

    if (!g_ss_ctx)
        return -EINVAL;

    thread = ss_find_thread(thread_id);
    if (!thread)
        return -ENOENT;

    if (thread->depth == 0)
        return -ENOENT;

    entry = &thread->stack[thread->depth - 1];

    if (return_addr) *return_addr = entry->return_addr;
    if (call_site)   *call_site = entry->call_site;

    return 0;
}

/**
 * Verify the restore token for a shadow stack switch (CET-style)
 *
 * @param thread_id     Thread ID
 * @param token         Token to verify
 * @return              0 if valid, -EACCES if invalid
 */
int ss_verify_token(uint32_t thread_id, uint64_t token)
{
    ss_thread_t *thread;

    thread = ss_find_thread(thread_id);
    if (!thread)
        return -ENOENT;

    if (thread->token != token) {
        ss_record_violation(thread_id, SS_VIOL_TOKEN_INVALID,
                            thread->token, token, 0, thread->depth);
        return -EACCES;
    }

    return 0;
}

/**
 * Unwind the shadow stack to a specific depth (for exception handling)
 *
 * @param thread_id     Thread ID
 * @param target_depth  Target depth to unwind to
 * @return              0 on success, negative on error
 */
int ss_unwind(uint32_t thread_id, uint32_t target_depth)
{
    ss_thread_t *thread;

    thread = ss_find_thread(thread_id);
    if (!thread)
        return -ENOENT;

    if (target_depth > thread->depth)
        return -EINVAL;

    /* Clear unwound entries */
    while (thread->depth > target_depth) {
        thread->depth--;
        crypto_secure_zero(&thread->stack[thread->depth],
                           sizeof(ss_entry_t));
    }

    pr_debug("shadow_stack: unwound thread %u to depth %u\n",
             thread_id, target_depth);
    return 0;
}

/**
 * Get shadow stack depth for a thread
 *
 * @param thread_id     Thread ID
 * @param depth         Output: current depth
 * @param max_depth     Output: maximum depth reached
 * @return              0 on success, negative on error
 */
int ss_get_depth(uint32_t thread_id, uint32_t *depth,
                  uint32_t *max_depth)
{
    ss_thread_t *thread;

    thread = ss_find_thread(thread_id);
    if (!thread)
        return -ENOENT;

    if (depth)      *depth = thread->depth;
    if (max_depth)  *max_depth = thread->max_depth;

    return 0;
}

/**
 * Get the last violation record
 */
int ss_get_last_violation(uint32_t *thread_id, uint32_t *violation_type,
                           uint64_t *expected_addr, uint64_t *actual_addr)
{
    if (!g_ss_ctx || g_ss_ctx->total_violations == 0)
        return -ENOENT;

    ss_violation_t *v = &g_ss_ctx->last_violation;

    if (thread_id)      *thread_id = v->thread_id;
    if (violation_type)  *violation_type = v->violation_type;
    if (expected_addr)  *expected_addr = v->expected_addr;
    if (actual_addr)    *actual_addr = v->actual_addr;

    return 0;
}

/**
 * Set shadow stack mode
 */
void ss_set_mode(uint32_t mode)
{
    if (!g_ss_ctx)
        return;

    g_ss_ctx->mode = mode;
    pr_info("shadow_stack: mode set to %s\n",
            mode == SS_MODE_HARDWARE ? "hardware" :
            mode == SS_MODE_HYBRID ? "hybrid" :
            mode == SS_MODE_SOFTWARE ? "software" : "disabled");
}

/**
 * Get shadow stack statistics
 */
void ss_get_stats(uint64_t *total_pushes, uint64_t *total_pops,
                   uint64_t *total_matches, uint64_t *total_violations,
                   uint32_t *num_threads)
{
    if (!g_ss_ctx)
        return;

    if (total_pushes)       *total_pushes = g_ss_ctx->total_pushes;
    if (total_pops)         *total_pops = g_ss_ctx->total_pops;
    if (total_matches)      *total_matches = g_ss_ctx->total_matches;
    if (total_violations)   *total_violations = g_ss_ctx->total_violations;
    if (num_threads)        *num_threads = g_ss_ctx->thread_count;
}
