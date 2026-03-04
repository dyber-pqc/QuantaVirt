/* ===========================================================================
 * QuantaVirt Hypervisor - Control Flow Integrity
 * File: security/vm_isolation/cfi.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Control Flow Integrity (CFI) enforcement for the hypervisor and guest
 * VMs. Validates indirect branch targets against a pre-computed set of
 * allowed targets. Supports forward-edge CFI (indirect calls/jumps) and
 * integrates with shadow stack for backward-edge (return) protection.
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

#define CFI_MAX_TARGETS         1024
#define CFI_MAX_MODULES         64
#define CFI_MAX_NAME_LEN        64
#define CFI_DIGEST_SIZE         SHA3_256_DIGEST_SIZE

/* CFI policy modes */
#define CFI_MODE_DISABLED       0x00
#define CFI_MODE_PERMISSIVE     0x01    /* Log violations, don't block */
#define CFI_MODE_ENFORCING      0x02    /* Block violations */

/* Target types */
#define CFI_TARGET_FUNCTION     0x01    /* Valid function entry point */
#define CFI_TARGET_VTABLE       0x02    /* Virtual table entry */
#define CFI_TARGET_CALLBACK     0x03    /* Registered callback */
#define CFI_TARGET_LANDING_PAD  0x04    /* Landing pad (ENDBR) */

/* Violation types */
#define CFI_VIOL_INVALID_TARGET 0x01    /* Branch to non-target address */
#define CFI_VIOL_TYPE_MISMATCH  0x02    /* Target type mismatch */
#define CFI_VIOL_MODULE_CROSS   0x03    /* Cross-module branch violation */
#define CFI_VIOL_SHADOW_STACK   0x04    /* Shadow stack mismatch */

/* Module states */
#define CFI_MODULE_ACTIVE       0x01
#define CFI_MODULE_INACTIVE     0x02

/* ===========================================================================
 * Data Types
 * ===========================================================================
 */

/**
 * CFI-valid branch target
 */
typedef struct {
    uint64_t        address;
    uint32_t        target_type;
    uint32_t        type_hash;      /* Function signature hash for type CFI */
    uint32_t        module_id;
    bool            active;
} cfi_target_t;

/**
 * CFI-protected module
 */
typedef struct {
    uint32_t        module_id;
    uint32_t        state;
    char            name[CFI_MAX_NAME_LEN];
    uint64_t        base_addr;
    uint64_t        size;
    uint32_t        target_count;
    uint8_t         code_digest[CFI_DIGEST_SIZE];
    bool            cross_module_allowed;
    uint64_t        violation_count;
    uint64_t        check_count;
} cfi_module_t;

/**
 * CFI violation record
 */
typedef struct {
    uint32_t        violation_type;
    uint64_t        source_addr;
    uint64_t        target_addr;
    uint32_t        source_module_id;
    uint32_t        expected_type_hash;
    uint32_t        actual_type_hash;
    uint64_t        timestamp;
} cfi_violation_t;

/**
 * CFI context
 */
typedef struct {
    bool                initialized;
    uint32_t            mode;
    cfi_target_t        targets[CFI_MAX_TARGETS];
    uint32_t            target_count;
    cfi_module_t        modules[CFI_MAX_MODULES];
    uint32_t            module_count;
    uint32_t            next_module_id;
    cfi_violation_t     last_violation;
    uint64_t            total_checks;
    uint64_t            total_violations;
    uint64_t            total_allowed;
    bool                type_cfi_enabled;   /* Type-based CFI */
} cfi_ctx_t;

/* ===========================================================================
 * Module State
 * ===========================================================================
 */

static cfi_ctx_t *g_cfi_ctx = NULL;

/* ===========================================================================
 * Private Functions
 * ===========================================================================
 */

static uint64_t cfi_get_timestamp(void)
{
    static uint64_t counter = 1000000;
    return counter++;
}

static cfi_module_t *cfi_find_module(uint32_t module_id)
{
    uint32_t i;

    if (!g_cfi_ctx)
        return NULL;

    for (i = 0; i < g_cfi_ctx->module_count; i++) {
        if (g_cfi_ctx->modules[i].module_id == module_id &&
            g_cfi_ctx->modules[i].state == CFI_MODULE_ACTIVE)
            return &g_cfi_ctx->modules[i];
    }

    return NULL;
}

/**
 * Find module containing an address
 */
static cfi_module_t *cfi_find_module_by_addr(uint64_t addr)
{
    uint32_t i;

    for (i = 0; i < g_cfi_ctx->module_count; i++) {
        cfi_module_t *m = &g_cfi_ctx->modules[i];

        if (m->state != CFI_MODULE_ACTIVE)
            continue;

        if (addr >= m->base_addr && addr < m->base_addr + m->size)
            return m;
    }

    return NULL;
}

/**
 * Look up a target entry by address
 */
static cfi_target_t *cfi_find_target(uint64_t address)
{
    uint32_t i;

    for (i = 0; i < g_cfi_ctx->target_count; i++) {
        if (g_cfi_ctx->targets[i].address == address &&
            g_cfi_ctx->targets[i].active)
            return &g_cfi_ctx->targets[i];
    }

    return NULL;
}

/**
 * Record a CFI violation
 */
static void cfi_record_violation(uint32_t violation_type,
                                  uint64_t source_addr,
                                  uint64_t target_addr,
                                  uint32_t expected_hash,
                                  uint32_t actual_hash)
{
    cfi_violation_t *v = &g_cfi_ctx->last_violation;
    cfi_module_t *src_mod;

    v->violation_type = violation_type;
    v->source_addr = source_addr;
    v->target_addr = target_addr;
    v->expected_type_hash = expected_hash;
    v->actual_type_hash = actual_hash;
    v->timestamp = cfi_get_timestamp();

    src_mod = cfi_find_module_by_addr(source_addr);
    if (src_mod) {
        v->source_module_id = src_mod->module_id;
        src_mod->violation_count++;
    }

    g_cfi_ctx->total_violations++;

    pr_warn("cfi: violation type=%u src=0x%llx dst=0x%llx\n",
            violation_type,
            (unsigned long long)source_addr,
            (unsigned long long)target_addr);
}

/* ===========================================================================
 * Initialization
 * ===========================================================================
 */

/**
 * Initialize the CFI subsystem
 *
 * @param mode              CFI mode (DISABLED/PERMISSIVE/ENFORCING)
 * @param type_cfi_enabled  Enable type-based CFI checking
 * @return                  0 on success, negative on error
 */
int cfi_init(uint32_t mode, bool type_cfi_enabled)
{
    if (g_cfi_ctx) {
        pr_warn("cfi: already initialized\n");
        return -EALREADY;
    }

    g_cfi_ctx = kzalloc(sizeof(cfi_ctx_t), 0);
    if (!g_cfi_ctx) {
        pr_err("cfi: failed to allocate context\n");
        return -ENOMEM;
    }

    g_cfi_ctx->mode = mode;
    g_cfi_ctx->type_cfi_enabled = type_cfi_enabled;
    g_cfi_ctx->next_module_id = 1;
    g_cfi_ctx->initialized = true;

    pr_info("cfi: initialized (mode=%s, type_cfi=%s)\n",
            mode == CFI_MODE_ENFORCING ? "enforcing" :
            mode == CFI_MODE_PERMISSIVE ? "permissive" : "disabled",
            type_cfi_enabled ? "on" : "off");
    return 0;
}

/**
 * Shutdown the CFI subsystem
 */
void cfi_shutdown(void)
{
    if (!g_cfi_ctx)
        return;

    kfree(g_cfi_ctx);
    g_cfi_ctx = NULL;

    pr_info("cfi: shutdown complete\n");
}

/* ===========================================================================
 * Module Registration
 * ===========================================================================
 */

/**
 * Register a module for CFI protection
 *
 * @param name                  Module name
 * @param base_addr             Module base address
 * @param size                  Module size
 * @param code_data             Module code for digest computation
 * @param code_len              Code length
 * @param cross_module_allowed  Allow cross-module branches
 * @param module_id             Output: assigned module ID
 * @return                      0 on success, negative on error
 */
int cfi_register_module(const char *name, uint64_t base_addr, uint64_t size,
                         const uint8_t *code_data, size_t code_len,
                         bool cross_module_allowed, uint32_t *module_id)
{
    cfi_module_t *module;
    int ret;

    if (!g_cfi_ctx || !g_cfi_ctx->initialized)
        return -EINVAL;

    if (!name || !module_id)
        return -EINVAL;

    if (g_cfi_ctx->module_count >= CFI_MAX_MODULES)
        return -ENOSPC;

    module = &g_cfi_ctx->modules[g_cfi_ctx->module_count];
    crypto_secure_zero(module, sizeof(cfi_module_t));

    module->module_id = g_cfi_ctx->next_module_id++;
    module->state = CFI_MODULE_ACTIVE;
    module->base_addr = base_addr;
    module->size = size;
    module->cross_module_allowed = cross_module_allowed;

    size_t name_len = strlen(name);
    if (name_len >= CFI_MAX_NAME_LEN)
        name_len = CFI_MAX_NAME_LEN - 1;
    memcpy(module->name, name, name_len);

    /* Compute code digest */
    if (code_data && code_len > 0) {
        crypto_sha3_256(code_data, code_len, module->code_digest);
    }

    *module_id = module->module_id;
    g_cfi_ctx->module_count++;

    pr_info("cfi: registered module '%s' id=%u base=0x%llx size=0x%llx\n",
            name, module->module_id,
            (unsigned long long)base_addr,
            (unsigned long long)size);
    return 0;
}

/**
 * Unregister a module
 *
 * @param module_id     Module ID
 * @return              0 on success, negative on error
 */
int cfi_unregister_module(uint32_t module_id)
{
    cfi_module_t *module;
    uint32_t i;

    module = cfi_find_module(module_id);
    if (!module)
        return -ENOENT;

    /* Remove all targets belonging to this module */
    for (i = 0; i < g_cfi_ctx->target_count; i++) {
        if (g_cfi_ctx->targets[i].module_id == module_id)
            g_cfi_ctx->targets[i].active = false;
    }

    module->state = CFI_MODULE_INACTIVE;
    pr_info("cfi: unregistered module '%s' id=%u\n",
            module->name, module_id);
    return 0;
}

/* ===========================================================================
 * Target Management
 * ===========================================================================
 */

/**
 * Register a valid branch target
 *
 * @param module_id     Module the target belongs to
 * @param address       Target address
 * @param target_type   Target type (function, vtable, callback, etc.)
 * @param type_hash     Function signature hash (for type CFI, 0 to skip)
 * @return              0 on success, negative on error
 */
int cfi_add_target(uint32_t module_id, uint64_t address,
                    uint32_t target_type, uint32_t type_hash)
{
    cfi_module_t *module;
    cfi_target_t *target;

    if (!g_cfi_ctx || !g_cfi_ctx->initialized)
        return -EINVAL;

    module = cfi_find_module(module_id);
    if (!module)
        return -ENOENT;

    /* Check address is within module bounds */
    if (address < module->base_addr ||
        address >= module->base_addr + module->size) {
        pr_err("cfi: target 0x%llx outside module '%s' bounds\n",
               (unsigned long long)address, module->name);
        return -EINVAL;
    }

    if (g_cfi_ctx->target_count >= CFI_MAX_TARGETS)
        return -ENOSPC;

    target = &g_cfi_ctx->targets[g_cfi_ctx->target_count];
    target->address = address;
    target->target_type = target_type;
    target->type_hash = type_hash;
    target->module_id = module_id;
    target->active = true;

    g_cfi_ctx->target_count++;
    module->target_count++;

    return 0;
}

/**
 * Remove a branch target
 *
 * @param address   Target address to remove
 * @return          0 on success, negative on error
 */
int cfi_remove_target(uint64_t address)
{
    cfi_target_t *target;

    target = cfi_find_target(address);
    if (!target)
        return -ENOENT;

    target->active = false;
    return 0;
}

/**
 * Bulk-register targets for a module from a target table
 *
 * @param module_id     Module ID
 * @param addresses     Array of target addresses
 * @param type_hashes   Array of type hashes (NULL if not using type CFI)
 * @param count         Number of targets
 * @param target_type   Type for all targets
 * @return              0 on success, negative on error
 */
int cfi_add_targets_bulk(uint32_t module_id, const uint64_t *addresses,
                          const uint32_t *type_hashes, uint32_t count,
                          uint32_t target_type)
{
    uint32_t i;
    int ret;

    if (!addresses || count == 0)
        return -EINVAL;

    for (i = 0; i < count; i++) {
        uint32_t hash = type_hashes ? type_hashes[i] : 0;

        ret = cfi_add_target(module_id, addresses[i], target_type, hash);
        if (ret != 0)
            return ret;
    }

    return 0;
}

/* ===========================================================================
 * Branch Validation
 * ===========================================================================
 */

/**
 * Validate an indirect branch target
 *
 * This is the hot-path function called on every indirect branch.
 *
 * @param source_addr   Address of the branch instruction
 * @param target_addr   Target address of the branch
 * @param type_hash     Expected function signature hash (0 to skip type check)
 * @return              0 if valid, -EACCES if violation
 */
int cfi_check_branch(uint64_t source_addr, uint64_t target_addr,
                      uint32_t type_hash)
{
    cfi_target_t *target;
    cfi_module_t *src_mod, *dst_mod;

    if (!g_cfi_ctx || !g_cfi_ctx->initialized)
        return 0;

    if (g_cfi_ctx->mode == CFI_MODE_DISABLED)
        return 0;

    g_cfi_ctx->total_checks++;

    /* Look up target */
    target = cfi_find_target(target_addr);
    if (!target) {
        /* Not a valid target */
        cfi_record_violation(CFI_VIOL_INVALID_TARGET,
                             source_addr, target_addr, 0, 0);

        if (g_cfi_ctx->mode == CFI_MODE_ENFORCING)
            return -EACCES;

        return 0;
    }

    /* Cross-module check */
    src_mod = cfi_find_module_by_addr(source_addr);
    dst_mod = cfi_find_module(target->module_id);

    if (src_mod && dst_mod && src_mod != dst_mod) {
        if (!src_mod->cross_module_allowed &&
            !dst_mod->cross_module_allowed) {
            cfi_record_violation(CFI_VIOL_MODULE_CROSS,
                                 source_addr, target_addr, 0, 0);

            if (g_cfi_ctx->mode == CFI_MODE_ENFORCING)
                return -EACCES;

            return 0;
        }
    }

    /* Type-based CFI check */
    if (g_cfi_ctx->type_cfi_enabled && type_hash != 0) {
        if (target->type_hash != 0 && target->type_hash != type_hash) {
            cfi_record_violation(CFI_VIOL_TYPE_MISMATCH,
                                 source_addr, target_addr,
                                 type_hash, target->type_hash);

            if (g_cfi_ctx->mode == CFI_MODE_ENFORCING)
                return -EACCES;

            return 0;
        }
    }

    g_cfi_ctx->total_allowed++;

    if (src_mod)
        src_mod->check_count++;

    return 0;
}

/**
 * Set CFI mode
 *
 * @param mode  New CFI mode
 */
void cfi_set_mode(uint32_t mode)
{
    if (!g_cfi_ctx)
        return;

    g_cfi_ctx->mode = mode;
    pr_info("cfi: mode set to %s\n",
            mode == CFI_MODE_ENFORCING ? "enforcing" :
            mode == CFI_MODE_PERMISSIVE ? "permissive" : "disabled");
}

/**
 * Get CFI statistics
 */
void cfi_get_stats(uint64_t *total_checks, uint64_t *total_violations,
                    uint64_t *total_allowed, uint32_t *num_targets,
                    uint32_t *num_modules)
{
    if (!g_cfi_ctx)
        return;

    if (total_checks)       *total_checks = g_cfi_ctx->total_checks;
    if (total_violations)   *total_violations = g_cfi_ctx->total_violations;
    if (total_allowed)      *total_allowed = g_cfi_ctx->total_allowed;
    if (num_targets)        *num_targets = g_cfi_ctx->target_count;
    if (num_modules)        *num_modules = g_cfi_ctx->module_count;
}
