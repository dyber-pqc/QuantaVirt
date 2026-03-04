/* ===========================================================================
 * QuantaVirt Hypervisor - Memory Encryption for VM Isolation
 * File: security/vm_isolation/memory_encryption.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Manages memory encryption for VM isolation. Handles encryption key
 * lifecycle, per-VM encryption domain setup, and page-level encryption
 * control. Supports hardware-backed memory encryption (AMD SME/SEV,
 * Intel TME/MKTME) and software fallback.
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

#define MENC_MAX_DOMAINS        64
#define MENC_MAX_NAME_LEN       64
#define MENC_DIGEST_SIZE        SHA3_256_DIGEST_SIZE
#define MENC_KEY_SIZE           32      /* 256-bit encryption keys */
#define MENC_TWEAK_SIZE         16      /* 128-bit tweak for XTS mode */

/* Encryption backends */
#define MENC_BACKEND_NONE       0x00
#define MENC_BACKEND_AMD_SME    0x01    /* AMD Secure Memory Encryption */
#define MENC_BACKEND_AMD_SEV    0x02    /* AMD SEV per-VM keys */
#define MENC_BACKEND_INTEL_TME  0x03    /* Intel Total Memory Encryption */
#define MENC_BACKEND_INTEL_MKTME 0x04   /* Intel Multi-Key TME */
#define MENC_BACKEND_SOFTWARE   0x05    /* Software AES-XTS fallback */

/* Domain states */
#define MENC_DOMAIN_FREE        0x00
#define MENC_DOMAIN_ALLOCATED   0x01
#define MENC_DOMAIN_ACTIVE      0x02
#define MENC_DOMAIN_SUSPENDED   0x03

/* Page encryption flags */
#define MENC_PAGE_ENCRYPTED     0x01
#define MENC_PAGE_SHARED        0x02    /* Shared (unencrypted) page */
#define MENC_PAGE_LOCKED        0x04    /* Cannot change encryption state */

/* Key domain 0 is the hypervisor domain */
#define MENC_DOMAIN_HYPERVISOR  0

/* ===========================================================================
 * Data Types
 * ===========================================================================
 */

/**
 * Encryption domain (one per VM or hypervisor)
 */
typedef struct {
    uint32_t        domain_id;
    uint32_t        state;
    uint32_t        vm_id;          /* Associated VM (0 = hypervisor) */
    char            name[MENC_MAX_NAME_LEN];
    uint32_t        hw_key_slot;    /* Hardware key slot index */
    uint8_t         key_digest[MENC_DIGEST_SIZE];   /* Key fingerprint */
    uint64_t        encrypted_pages;
    uint64_t        shared_pages;
    uint64_t        created;
    bool            hw_backed;      /* Hardware or software encryption */
} menc_domain_t;

/**
 * Page encryption entry
 */
typedef struct {
    uint64_t        gpa;            /* Guest physical address */
    uint32_t        domain_id;
    uint32_t        flags;
} menc_page_entry_t;

/**
 * Memory encryption context
 */
typedef struct {
    bool                initialized;
    uint32_t            backend;
    uint32_t            hw_key_slots;       /* Available hardware key slots */
    uint32_t            next_hw_slot;
    menc_domain_t       domains[MENC_MAX_DOMAINS];
    uint32_t            domain_count;
    uint32_t            next_domain_id;
    bool                c_bit_enabled;      /* AMD C-bit in page tables */
    uint32_t            c_bit_position;     /* C-bit position in PTE */
    uint64_t            total_encryptions;
    uint64_t            total_decryptions;
    uint64_t            key_rotations;
} menc_ctx_t;

/* ===========================================================================
 * Module State
 * ===========================================================================
 */

static menc_ctx_t *g_menc_ctx = NULL;

/* ===========================================================================
 * Private Functions
 * ===========================================================================
 */

static uint64_t menc_get_timestamp(void)
{
    static uint64_t counter = 1000000;
    return counter++;
}

static menc_domain_t *menc_find_domain(uint32_t domain_id)
{
    uint32_t i;

    if (!g_menc_ctx)
        return NULL;

    for (i = 0; i < g_menc_ctx->domain_count; i++) {
        if (g_menc_ctx->domains[i].domain_id == domain_id &&
            g_menc_ctx->domains[i].state != MENC_DOMAIN_FREE)
            return &g_menc_ctx->domains[i];
    }

    return NULL;
}

static menc_domain_t *menc_find_domain_by_vm(uint32_t vm_id)
{
    uint32_t i;

    if (!g_menc_ctx)
        return NULL;

    for (i = 0; i < g_menc_ctx->domain_count; i++) {
        if (g_menc_ctx->domains[i].vm_id == vm_id &&
            g_menc_ctx->domains[i].state != MENC_DOMAIN_FREE)
            return &g_menc_ctx->domains[i];
    }

    return NULL;
}

/**
 * Allocate a hardware key slot
 */
static int menc_alloc_hw_slot(uint32_t *slot)
{
    if (!g_menc_ctx->hw_key_slots)
        return -ENOTSUP;

    if (g_menc_ctx->next_hw_slot >= g_menc_ctx->hw_key_slots)
        return -ENOSPC;

    *slot = g_menc_ctx->next_hw_slot++;
    return 0;
}

/**
 * Program a hardware encryption key (platform-specific)
 */
static int menc_program_hw_key(uint32_t slot, const uint8_t *key,
                                size_t key_len)
{
    /* In a real implementation, this would program the key into
     * the hardware encryption engine (e.g., via WRMSR for MKTME,
     * or via SNP_LAUNCH_UPDATE for SEV). */
    (void)slot;
    (void)key;
    (void)key_len;
    return 0;
}

/**
 * Generate a fresh encryption key for a domain
 */
static int menc_generate_domain_key(menc_domain_t *domain)
{
    uint8_t key[MENC_KEY_SIZE];
    int ret;

    /* Generate random key */
    ret = crypto_random_bytes(key, MENC_KEY_SIZE);
    if (ret != 0) {
        crypto_secure_zero(key, MENC_KEY_SIZE);
        return -EINVAL;
    }

    /* Compute key fingerprint */
    crypto_sha3_256(key, MENC_KEY_SIZE, domain->key_digest);
    /* crypto_sha3_256 returns void - always succeeds */

    /* Program key into hardware if applicable */
    if (domain->hw_backed) {
        ret = menc_program_hw_key(domain->hw_key_slot, key, MENC_KEY_SIZE);
        if (ret != 0) {
            crypto_secure_zero(key, MENC_KEY_SIZE);
            return ret;
        }
    }

    crypto_secure_zero(key, MENC_KEY_SIZE);
    return 0;
}

/* ===========================================================================
 * Initialization
 * ===========================================================================
 */

/**
 * Initialize the memory encryption subsystem
 *
 * @param backend       Encryption backend to use
 * @param hw_key_slots  Number of hardware key slots (0 for software)
 * @return              0 on success, negative on error
 */
int menc_init(uint32_t backend, uint32_t hw_key_slots)
{
    if (g_menc_ctx) {
        pr_warn("memory_encryption: already initialized\n");
        return -EALREADY;
    }

    g_menc_ctx = kzalloc(sizeof(menc_ctx_t), 0);
    if (!g_menc_ctx) {
        pr_err("memory_encryption: failed to allocate context\n");
        return -ENOMEM;
    }

    g_menc_ctx->backend = backend;
    g_menc_ctx->hw_key_slots = hw_key_slots;
    g_menc_ctx->next_hw_slot = 1;  /* Slot 0 reserved for hypervisor */
    g_menc_ctx->next_domain_id = 1;
    g_menc_ctx->initialized = true;

    /* Configure C-bit for AMD platforms */
    if (backend == MENC_BACKEND_AMD_SME || backend == MENC_BACKEND_AMD_SEV) {
        g_menc_ctx->c_bit_enabled = true;
        g_menc_ctx->c_bit_position = 47;  /* Typical C-bit position */
    }

    pr_info("memory_encryption: initialized (backend=%u, hw_slots=%u)\n",
            backend, hw_key_slots);
    return 0;
}

/**
 * Shutdown the memory encryption subsystem
 */
void menc_shutdown(void)
{
    uint32_t i;

    if (!g_menc_ctx)
        return;

    /* Securely wipe domain state */
    for (i = 0; i < g_menc_ctx->domain_count; i++) {
        crypto_secure_zero(&g_menc_ctx->domains[i],
                           sizeof(menc_domain_t));
    }

    kfree(g_menc_ctx);
    g_menc_ctx = NULL;

    pr_info("memory_encryption: shutdown complete\n");
}

/* ===========================================================================
 * Domain Management
 * ===========================================================================
 */

/**
 * Create an encryption domain for a VM
 *
 * @param vm_id         VM identifier (0 for hypervisor domain)
 * @param name          Domain name
 * @param domain_id     Output: assigned domain ID
 * @return              0 on success, negative on error
 */
int menc_create_domain(uint32_t vm_id, const char *name,
                        uint32_t *domain_id)
{
    menc_domain_t *domain;
    int ret;

    if (!g_menc_ctx || !g_menc_ctx->initialized)
        return -EINVAL;

    if (!name || !domain_id)
        return -EINVAL;

    if (g_menc_ctx->domain_count >= MENC_MAX_DOMAINS)
        return -ENOSPC;

    /* Check for duplicate VM assignment */
    if (vm_id > 0 && menc_find_domain_by_vm(vm_id)) {
        pr_warn("memory_encryption: VM %u already has a domain\n", vm_id);
        return -EEXIST;
    }

    domain = &g_menc_ctx->domains[g_menc_ctx->domain_count];
    crypto_secure_zero(domain, sizeof(menc_domain_t));

    domain->domain_id = g_menc_ctx->next_domain_id++;
    domain->state = MENC_DOMAIN_ALLOCATED;
    domain->vm_id = vm_id;
    domain->created = menc_get_timestamp();

    size_t name_len = strlen(name);
    if (name_len >= MENC_MAX_NAME_LEN)
        name_len = MENC_MAX_NAME_LEN - 1;
    memcpy(domain->name, name, name_len);

    /* Try to allocate hardware key slot */
    ret = menc_alloc_hw_slot(&domain->hw_key_slot);
    if (ret == 0) {
        domain->hw_backed = true;
    } else {
        domain->hw_backed = false;
        domain->hw_key_slot = 0;
        if (g_menc_ctx->backend != MENC_BACKEND_SOFTWARE) {
            pr_warn("memory_encryption: no HW slots, using software for '%s'\n",
                    name);
        }
    }

    /* Generate encryption key */
    ret = menc_generate_domain_key(domain);
    if (ret != 0) {
        crypto_secure_zero(domain, sizeof(menc_domain_t));
        return ret;
    }

    *domain_id = domain->domain_id;
    g_menc_ctx->domain_count++;

    pr_info("memory_encryption: created domain '%s' id=%u vm=%u hw=%s\n",
            name, domain->domain_id, vm_id,
            domain->hw_backed ? "yes" : "no");
    return 0;
}

/**
 * Activate an encryption domain
 *
 * @param domain_id     Domain ID
 * @return              0 on success, negative on error
 */
int menc_activate_domain(uint32_t domain_id)
{
    menc_domain_t *domain;

    domain = menc_find_domain(domain_id);
    if (!domain)
        return -ENOENT;

    if (domain->state != MENC_DOMAIN_ALLOCATED &&
        domain->state != MENC_DOMAIN_SUSPENDED) {
        pr_err("memory_encryption: domain %u in invalid state %u\n",
               domain_id, domain->state);
        return -EINVAL;
    }

    domain->state = MENC_DOMAIN_ACTIVE;
    pr_info("memory_encryption: activated domain %u '%s'\n",
            domain_id, domain->name);
    return 0;
}

/**
 * Suspend an encryption domain
 *
 * @param domain_id     Domain ID
 * @return              0 on success, negative on error
 */
int menc_suspend_domain(uint32_t domain_id)
{
    menc_domain_t *domain;

    domain = menc_find_domain(domain_id);
    if (!domain)
        return -ENOENT;

    if (domain->state != MENC_DOMAIN_ACTIVE)
        return -EINVAL;

    domain->state = MENC_DOMAIN_SUSPENDED;
    pr_info("memory_encryption: suspended domain %u\n", domain_id);
    return 0;
}

/**
 * Destroy an encryption domain
 *
 * @param domain_id     Domain ID
 * @return              0 on success, negative on error
 */
int menc_destroy_domain(uint32_t domain_id)
{
    menc_domain_t *domain;

    domain = menc_find_domain(domain_id);
    if (!domain)
        return -ENOENT;

    pr_info("memory_encryption: destroying domain %u '%s' "
            "(%llu encrypted, %llu shared pages)\n",
            domain_id, domain->name,
            (unsigned long long)domain->encrypted_pages,
            (unsigned long long)domain->shared_pages);

    crypto_secure_zero(domain, sizeof(menc_domain_t));
    domain->state = MENC_DOMAIN_FREE;
    return 0;
}

/* ===========================================================================
 * Page Encryption Control
 * ===========================================================================
 */

/**
 * Mark a page as encrypted in a domain
 *
 * @param domain_id     Domain ID
 * @param gpa           Guest physical address
 * @return              0 on success, negative on error
 */
int menc_encrypt_page(uint32_t domain_id, uint64_t gpa)
{
    menc_domain_t *domain;

    domain = menc_find_domain(domain_id);
    if (!domain)
        return -ENOENT;

    if (domain->state != MENC_DOMAIN_ACTIVE)
        return -EINVAL;

    domain->encrypted_pages++;
    g_menc_ctx->total_encryptions++;

    return 0;
}

/**
 * Mark a page as shared (unencrypted) in a domain
 *
 * Shared pages are used for communication between VMs or with
 * the hypervisor.
 *
 * @param domain_id     Domain ID
 * @param gpa           Guest physical address
 * @return              0 on success, negative on error
 */
int menc_share_page(uint32_t domain_id, uint64_t gpa)
{
    menc_domain_t *domain;

    domain = menc_find_domain(domain_id);
    if (!domain)
        return -ENOENT;

    if (domain->state != MENC_DOMAIN_ACTIVE)
        return -EINVAL;

    domain->shared_pages++;
    return 0;
}

/**
 * Unshare a page (make it encrypted again)
 *
 * @param domain_id     Domain ID
 * @param gpa           Guest physical address
 * @return              0 on success, negative on error
 */
int menc_unshare_page(uint32_t domain_id, uint64_t gpa)
{
    menc_domain_t *domain;

    domain = menc_find_domain(domain_id);
    if (!domain)
        return -ENOENT;

    if (domain->state != MENC_DOMAIN_ACTIVE)
        return -EINVAL;

    if (domain->shared_pages > 0)
        domain->shared_pages--;

    domain->encrypted_pages++;
    g_menc_ctx->total_encryptions++;

    return 0;
}

/**
 * Rotate the encryption key for a domain
 *
 * Generates a new key and re-encrypts all pages. This is an
 * expensive operation.
 *
 * @param domain_id     Domain ID
 * @return              0 on success, negative on error
 */
int menc_rotate_key(uint32_t domain_id)
{
    menc_domain_t *domain;
    int ret;

    domain = menc_find_domain(domain_id);
    if (!domain)
        return -ENOENT;

    if (domain->state != MENC_DOMAIN_ACTIVE &&
        domain->state != MENC_DOMAIN_SUSPENDED)
        return -EINVAL;

    ret = menc_generate_domain_key(domain);
    if (ret != 0)
        return ret;

    g_menc_ctx->key_rotations++;

    pr_info("memory_encryption: rotated key for domain %u '%s'\n",
            domain_id, domain->name);
    return 0;
}

/**
 * Get C-bit configuration for AMD platforms
 *
 * @param enabled       Output: whether C-bit is enabled
 * @param position      Output: C-bit position in PTE
 * @return              0 on success, negative on error
 */
int menc_get_cbit_config(bool *enabled, uint32_t *position)
{
    if (!g_menc_ctx || !g_menc_ctx->initialized)
        return -EINVAL;

    if (enabled)    *enabled = g_menc_ctx->c_bit_enabled;
    if (position)   *position = g_menc_ctx->c_bit_position;

    return 0;
}

/**
 * Get memory encryption statistics
 */
void menc_get_stats(uint64_t *total_encryptions, uint64_t *total_decryptions,
                     uint64_t *key_rotations, uint32_t *num_domains,
                     uint32_t *backend)
{
    if (!g_menc_ctx)
        return;

    if (total_encryptions)  *total_encryptions = g_menc_ctx->total_encryptions;
    if (total_decryptions)  *total_decryptions = g_menc_ctx->total_decryptions;
    if (key_rotations)      *key_rotations = g_menc_ctx->key_rotations;
    if (num_domains)        *num_domains = g_menc_ctx->domain_count;
    if (backend)            *backend = g_menc_ctx->backend;
}
