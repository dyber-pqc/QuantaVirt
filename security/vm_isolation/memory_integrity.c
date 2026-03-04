/* ===========================================================================
 * QuantaVirt Hypervisor - Memory Integrity Verification
 * File: security/vm_isolation/memory_integrity.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Memory integrity verification for VM isolation. Enforces page table
 * access controls through EPT/NPT (Extended/Nested Page Tables), detects
 * unauthorized memory modifications, and provides integrity measurement
 * of critical memory regions.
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

#define MINT_MAX_REGIONS        256
#define MINT_MAX_VMS            64
#define MINT_MAX_NAME_LEN       64
#define MINT_DIGEST_SIZE        SHA3_256_DIGEST_SIZE
#define MINT_PAGE_SIZE          4096

/* EPT/NPT permission flags */
#define MINT_PERM_READ          0x01
#define MINT_PERM_WRITE         0x02
#define MINT_PERM_EXECUTE       0x04
#define MINT_PERM_USER          0x08    /* User-mode access */
#define MINT_PERM_SUPER         0x10    /* Supervisor-mode only */

/* Common permission combinations */
#define MINT_PERM_RO            (MINT_PERM_READ)
#define MINT_PERM_RW            (MINT_PERM_READ | MINT_PERM_WRITE)
#define MINT_PERM_RX            (MINT_PERM_READ | MINT_PERM_EXECUTE)
#define MINT_PERM_RWX           (MINT_PERM_READ | MINT_PERM_WRITE | MINT_PERM_EXECUTE)
#define MINT_PERM_NONE          0

/* Region types */
#define MINT_REGION_CODE        0x01    /* Executable code */
#define MINT_REGION_DATA        0x02    /* Read-write data */
#define MINT_REGION_RODATA      0x03    /* Read-only data */
#define MINT_REGION_STACK       0x04    /* Stack pages */
#define MINT_REGION_MMIO        0x05    /* Memory-mapped I/O */
#define MINT_REGION_SHARED      0x06    /* Shared memory */
#define MINT_REGION_GUARD       0x07    /* Guard page (no access) */

/* Integrity check results */
#define MINT_CHECK_OK           0
#define MINT_CHECK_MODIFIED     1
#define MINT_CHECK_ACCESS_VIOL  2
#define MINT_CHECK_NOT_MAPPED   3

/* Violation types */
#define MINT_VIOL_WRITE_RO      0x01    /* Write to read-only */
#define MINT_VIOL_EXEC_NX       0x02    /* Execute non-executable */
#define MINT_VIOL_ACCESS_GUARD  0x03    /* Access guard page */
#define MINT_VIOL_CROSS_DOMAIN  0x04    /* Cross-domain access */
#define MINT_VIOL_INTEGRITY     0x05    /* Integrity measurement failed */

/* ===========================================================================
 * Data Types
 * ===========================================================================
 */

/**
 * Protected memory region
 */
typedef struct {
    uint32_t        region_id;
    bool            active;
    uint32_t        vm_id;
    uint32_t        region_type;
    char            name[MINT_MAX_NAME_LEN];
    uint64_t        base_gpa;           /* Base guest physical address */
    uint64_t        size;               /* Region size in bytes */
    uint32_t        permissions;        /* EPT/NPT permissions */
    bool            integrity_tracked;  /* Whether digest is maintained */
    uint8_t         digest[MINT_DIGEST_SIZE];
    uint64_t        last_verified;
    uint64_t        violation_count;
} mint_region_t;

/**
 * Per-VM integrity context
 */
typedef struct {
    uint32_t        vm_id;
    bool            active;
    uint32_t        region_count;
    uint64_t        total_violations;
    uint64_t        total_checks;
    bool            nx_enforced;        /* No-execute enforcement */
    bool            wp_enforced;        /* Write-protect enforcement */
} mint_vm_ctx_t;

/**
 * Integrity violation record
 */
typedef struct {
    uint32_t        vm_id;
    uint32_t        region_id;
    uint32_t        violation_type;
    uint64_t        faulting_gpa;
    uint32_t        attempted_access;   /* Access that caused violation */
    uint64_t        timestamp;
} mint_violation_t;

/**
 * Memory integrity context
 */
typedef struct {
    bool                initialized;
    mint_region_t       regions[MINT_MAX_REGIONS];
    uint32_t            region_count;
    uint32_t            next_region_id;
    mint_vm_ctx_t       vms[MINT_MAX_VMS];
    uint32_t            vm_count;
    mint_violation_t    last_violation;
    uint64_t            total_violations;
    uint64_t            total_checks;
    uint64_t            total_integrity_ok;
    uint64_t            total_integrity_fail;
    bool                global_nx;          /* Global NX enforcement */
    bool                global_wp;          /* Global WP enforcement */
} mint_ctx_t;

/* ===========================================================================
 * Module State
 * ===========================================================================
 */

static mint_ctx_t *g_mint_ctx = NULL;

/* ===========================================================================
 * Private Functions
 * ===========================================================================
 */

static uint64_t mint_get_timestamp(void)
{
    static uint64_t counter = 1000000;
    return counter++;
}

static mint_region_t *mint_find_region(uint32_t region_id)
{
    uint32_t i;

    if (!g_mint_ctx)
        return NULL;

    for (i = 0; i < g_mint_ctx->region_count; i++) {
        if (g_mint_ctx->regions[i].region_id == region_id &&
            g_mint_ctx->regions[i].active)
            return &g_mint_ctx->regions[i];
    }

    return NULL;
}

static mint_vm_ctx_t *mint_find_vm(uint32_t vm_id)
{
    uint32_t i;

    if (!g_mint_ctx)
        return NULL;

    for (i = 0; i < g_mint_ctx->vm_count; i++) {
        if (g_mint_ctx->vms[i].vm_id == vm_id &&
            g_mint_ctx->vms[i].active)
            return &g_mint_ctx->vms[i];
    }

    return NULL;
}

/**
 * Find the region containing a GPA for a specific VM
 */
static mint_region_t *mint_find_region_by_gpa(uint32_t vm_id, uint64_t gpa)
{
    uint32_t i;

    for (i = 0; i < g_mint_ctx->region_count; i++) {
        mint_region_t *r = &g_mint_ctx->regions[i];

        if (!r->active || r->vm_id != vm_id)
            continue;

        if (gpa >= r->base_gpa && gpa < r->base_gpa + r->size)
            return r;
    }

    return NULL;
}

/**
 * Record a violation
 */
static void mint_record_violation(uint32_t vm_id, uint32_t region_id,
                                   uint32_t violation_type,
                                   uint64_t faulting_gpa,
                                   uint32_t attempted_access)
{
    mint_violation_t *v = &g_mint_ctx->last_violation;
    mint_vm_ctx_t *vm;

    v->vm_id = vm_id;
    v->region_id = region_id;
    v->violation_type = violation_type;
    v->faulting_gpa = faulting_gpa;
    v->attempted_access = attempted_access;
    v->timestamp = mint_get_timestamp();

    g_mint_ctx->total_violations++;

    vm = mint_find_vm(vm_id);
    if (vm)
        vm->total_violations++;

    pr_warn("memory_integrity: violation vm=%u region=%u type=%u gpa=0x%llx\n",
            vm_id, region_id, violation_type,
            (unsigned long long)faulting_gpa);
}

/**
 * Get default permissions for a region type
 */
static uint32_t mint_default_perms(uint32_t region_type)
{
    switch (region_type) {
    case MINT_REGION_CODE:      return MINT_PERM_RX;
    case MINT_REGION_DATA:      return MINT_PERM_RW;
    case MINT_REGION_RODATA:    return MINT_PERM_RO;
    case MINT_REGION_STACK:     return MINT_PERM_RW;
    case MINT_REGION_MMIO:      return MINT_PERM_RW;
    case MINT_REGION_SHARED:    return MINT_PERM_RW;
    case MINT_REGION_GUARD:     return MINT_PERM_NONE;
    default:                    return MINT_PERM_RW;
    }
}

/* ===========================================================================
 * Initialization
 * ===========================================================================
 */

/**
 * Initialize the memory integrity subsystem
 *
 * @param enable_nx     Enable NX enforcement globally
 * @param enable_wp     Enable write-protection enforcement globally
 * @return              0 on success, negative on error
 */
int mint_init(bool enable_nx, bool enable_wp)
{
    if (g_mint_ctx) {
        pr_warn("memory_integrity: already initialized\n");
        return -EALREADY;
    }

    g_mint_ctx = kzalloc(sizeof(mint_ctx_t), 0);
    if (!g_mint_ctx) {
        pr_err("memory_integrity: failed to allocate context\n");
        return -ENOMEM;
    }

    g_mint_ctx->next_region_id = 1;
    g_mint_ctx->global_nx = enable_nx;
    g_mint_ctx->global_wp = enable_wp;
    g_mint_ctx->initialized = true;

    pr_info("memory_integrity: initialized (NX=%s, WP=%s)\n",
            enable_nx ? "on" : "off", enable_wp ? "on" : "off");
    return 0;
}

/**
 * Shutdown the memory integrity subsystem
 */
void mint_shutdown(void)
{
    if (!g_mint_ctx)
        return;

    kfree(g_mint_ctx);
    g_mint_ctx = NULL;

    pr_info("memory_integrity: shutdown complete\n");
}

/* ===========================================================================
 * VM Registration
 * ===========================================================================
 */

/**
 * Register a VM for memory integrity tracking
 *
 * @param vm_id     VM identifier
 * @return          0 on success, negative on error
 */
int mint_register_vm(uint32_t vm_id)
{
    mint_vm_ctx_t *vm;

    if (!g_mint_ctx || !g_mint_ctx->initialized)
        return -EINVAL;

    if (mint_find_vm(vm_id))
        return -EEXIST;

    if (g_mint_ctx->vm_count >= MINT_MAX_VMS)
        return -ENOSPC;

    vm = &g_mint_ctx->vms[g_mint_ctx->vm_count];
    crypto_secure_zero(vm, sizeof(mint_vm_ctx_t));

    vm->vm_id = vm_id;
    vm->active = true;
    vm->nx_enforced = g_mint_ctx->global_nx;
    vm->wp_enforced = g_mint_ctx->global_wp;

    g_mint_ctx->vm_count++;

    pr_info("memory_integrity: registered VM %u\n", vm_id);
    return 0;
}

/**
 * Unregister a VM
 *
 * @param vm_id     VM identifier
 * @return          0 on success, negative on error
 */
int mint_unregister_vm(uint32_t vm_id)
{
    mint_vm_ctx_t *vm;
    uint32_t i;

    vm = mint_find_vm(vm_id);
    if (!vm)
        return -ENOENT;

    /* Deactivate all regions for this VM */
    for (i = 0; i < g_mint_ctx->region_count; i++) {
        if (g_mint_ctx->regions[i].vm_id == vm_id)
            g_mint_ctx->regions[i].active = false;
    }

    vm->active = false;
    pr_info("memory_integrity: unregistered VM %u\n", vm_id);
    return 0;
}

/* ===========================================================================
 * Region Management
 * ===========================================================================
 */

/**
 * Add a protected memory region for a VM
 *
 * @param vm_id         VM identifier
 * @param name          Region name
 * @param region_type   Region type
 * @param base_gpa      Base guest physical address
 * @param size          Region size in bytes
 * @param permissions   Access permissions (0 for defaults based on type)
 * @param region_id     Output: assigned region ID
 * @return              0 on success, negative on error
 */
int mint_add_region(uint32_t vm_id, const char *name,
                     uint32_t region_type,
                     uint64_t base_gpa, uint64_t size,
                     uint32_t permissions, uint32_t *region_id)
{
    mint_region_t *region;
    mint_vm_ctx_t *vm;

    if (!g_mint_ctx || !g_mint_ctx->initialized)
        return -EINVAL;

    if (!name || !region_id || size == 0)
        return -EINVAL;

    vm = mint_find_vm(vm_id);
    if (!vm)
        return -ENOENT;

    if (g_mint_ctx->region_count >= MINT_MAX_REGIONS)
        return -ENOSPC;

    region = &g_mint_ctx->regions[g_mint_ctx->region_count];
    crypto_secure_zero(region, sizeof(mint_region_t));

    region->region_id = g_mint_ctx->next_region_id++;
    region->active = true;
    region->vm_id = vm_id;
    region->region_type = region_type;
    region->base_gpa = base_gpa;
    region->size = size;
    region->permissions = permissions ? permissions :
                          mint_default_perms(region_type);

    size_t name_len = strlen(name);
    if (name_len >= MINT_MAX_NAME_LEN)
        name_len = MINT_MAX_NAME_LEN - 1;
    memcpy(region->name, name, name_len);

    *region_id = region->region_id;
    g_mint_ctx->region_count++;
    vm->region_count++;

    pr_debug("memory_integrity: added region '%s' id=%u vm=%u "
             "gpa=0x%llx size=0x%llx perms=0x%x\n",
             name, region->region_id, vm_id,
             (unsigned long long)base_gpa,
             (unsigned long long)size, region->permissions);
    return 0;
}

/**
 * Remove a protected memory region
 *
 * @param region_id     Region ID to remove
 * @return              0 on success, negative on error
 */
int mint_remove_region(uint32_t region_id)
{
    mint_region_t *region;
    mint_vm_ctx_t *vm;

    region = mint_find_region(region_id);
    if (!region)
        return -ENOENT;

    vm = mint_find_vm(region->vm_id);
    if (vm && vm->region_count > 0)
        vm->region_count--;

    region->active = false;
    return 0;
}

/**
 * Update permissions for a region
 *
 * @param region_id     Region ID
 * @param permissions   New permissions
 * @return              0 on success, negative on error
 */
int mint_set_permissions(uint32_t region_id, uint32_t permissions)
{
    mint_region_t *region;

    region = mint_find_region(region_id);
    if (!region)
        return -ENOENT;

    region->permissions = permissions;

    pr_debug("memory_integrity: region %u perms updated to 0x%x\n",
             region_id, permissions);
    return 0;
}

/* ===========================================================================
 * Access Checking
 * ===========================================================================
 */

/**
 * Check if a memory access is permitted
 *
 * @param vm_id             VM identifier
 * @param gpa               Guest physical address being accessed
 * @param requested_access  Requested access type (MINT_PERM_* flags)
 * @return                  0 if allowed, -EACCES if denied
 */
int mint_check_access(uint32_t vm_id, uint64_t gpa,
                       uint32_t requested_access)
{
    mint_region_t *region;
    mint_vm_ctx_t *vm;

    if (!g_mint_ctx || !g_mint_ctx->initialized)
        return -EINVAL;

    g_mint_ctx->total_checks++;

    vm = mint_find_vm(vm_id);
    if (!vm)
        return -ENOENT;

    vm->total_checks++;

    region = mint_find_region_by_gpa(vm_id, gpa);
    if (!region) {
        mint_record_violation(vm_id, 0, MINT_VIOL_CROSS_DOMAIN,
                              gpa, requested_access);
        return -EACCES;
    }

    /* Check permissions */
    if ((requested_access & MINT_PERM_WRITE) &&
        !(region->permissions & MINT_PERM_WRITE)) {
        mint_record_violation(vm_id, region->region_id,
                              MINT_VIOL_WRITE_RO, gpa, requested_access);
        region->violation_count++;
        return -EACCES;
    }

    if ((requested_access & MINT_PERM_EXECUTE) &&
        !(region->permissions & MINT_PERM_EXECUTE)) {
        mint_record_violation(vm_id, region->region_id,
                              MINT_VIOL_EXEC_NX, gpa, requested_access);
        region->violation_count++;
        return -EACCES;
    }

    if ((requested_access & MINT_PERM_READ) &&
        !(region->permissions & MINT_PERM_READ)) {
        mint_record_violation(vm_id, region->region_id,
                              MINT_VIOL_ACCESS_GUARD, gpa, requested_access);
        region->violation_count++;
        return -EACCES;
    }

    return 0;
}

/* ===========================================================================
 * Integrity Measurement
 * ===========================================================================
 */

/**
 * Compute and store integrity measurement for a region
 *
 * @param region_id     Region ID
 * @param data          Region memory contents
 * @param data_len      Length of data
 * @return              0 on success, negative on error
 */
int mint_measure_region(uint32_t region_id,
                         const uint8_t *data, size_t data_len)
{
    mint_region_t *region;
    int ret;

    if (!data)
        return -EINVAL;

    region = mint_find_region(region_id);
    if (!region)
        return -ENOENT;

    crypto_sha3_256(data, data_len, region->digest);
    /* crypto_sha3_256 returns void - always succeeds */

    region->integrity_tracked = true;
    region->last_verified = mint_get_timestamp();

    return 0;
}

/**
 * Verify integrity of a memory region
 *
 * Compares current digest against stored measurement.
 *
 * @param region_id     Region ID
 * @param data          Current region memory contents
 * @param data_len      Length of data
 * @return              0 if integrity OK, -EINVAL if modified
 */
int mint_verify_region(uint32_t region_id,
                        const uint8_t *data, size_t data_len)
{
    mint_region_t *region;
    uint8_t current_digest[MINT_DIGEST_SIZE];
    int ret;

    if (!data)
        return -EINVAL;

    region = mint_find_region(region_id);
    if (!region)
        return -ENOENT;

    if (!region->integrity_tracked) {
        pr_warn("memory_integrity: region %u has no baseline measurement\n",
                region_id);
        return -EINVAL;
    }

    crypto_sha3_256(data, data_len, current_digest);
    /* crypto_sha3_256 returns void - always succeeds */

    g_mint_ctx->total_checks++;

    if (crypto_secure_compare(current_digest, region->digest,
                               MINT_DIGEST_SIZE) != 0) {
        mint_record_violation(region->vm_id, region_id,
                              MINT_VIOL_INTEGRITY,
                              region->base_gpa, 0);
        region->violation_count++;
        g_mint_ctx->total_integrity_fail++;

        pr_err("memory_integrity: integrity violation for region %u '%s'\n",
               region_id, region->name);
        return -EINVAL;
    }

    region->last_verified = mint_get_timestamp();
    g_mint_ctx->total_integrity_ok++;

    return 0;
}

/**
 * Get the last violation record
 *
 * @param vm_id             Output: VM ID
 * @param region_id         Output: region ID
 * @param violation_type    Output: violation type
 * @param faulting_gpa      Output: faulting GPA
 * @return                  0 on success, -ENOENT if no violations
 */
int mint_get_last_violation(uint32_t *vm_id, uint32_t *region_id,
                             uint32_t *violation_type,
                             uint64_t *faulting_gpa)
{
    if (!g_mint_ctx || g_mint_ctx->total_violations == 0)
        return -ENOENT;

    mint_violation_t *v = &g_mint_ctx->last_violation;

    if (vm_id)          *vm_id = v->vm_id;
    if (region_id)      *region_id = v->region_id;
    if (violation_type) *violation_type = v->violation_type;
    if (faulting_gpa)   *faulting_gpa = v->faulting_gpa;

    return 0;
}

/**
 * Get memory integrity statistics
 */
void mint_get_stats(uint64_t *total_checks, uint64_t *total_violations,
                     uint64_t *integrity_ok, uint64_t *integrity_fail,
                     uint32_t *num_regions)
{
    if (!g_mint_ctx)
        return;

    if (total_checks)       *total_checks = g_mint_ctx->total_checks;
    if (total_violations)   *total_violations = g_mint_ctx->total_violations;
    if (integrity_ok)       *integrity_ok = g_mint_ctx->total_integrity_ok;
    if (integrity_fail)     *integrity_fail = g_mint_ctx->total_integrity_fail;
    if (num_regions)        *num_regions = g_mint_ctx->region_count;
}
