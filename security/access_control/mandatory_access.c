/* ===========================================================================
 * QuantaVirt Hypervisor - Mandatory Access Control
 * File: security/access_control/mandatory_access.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Mandatory access control (MAC) for VMs and resources. Implements security
 * labels, label comparison (domination checking), and policy enforcement
 * using Bell-LaPadula (confidentiality) and Biba (integrity) models.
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

#define MAC_MAX_LABELS          256
#define MAC_MAX_CATEGORIES      64
#define MAC_MAX_BINDINGS        512
#define MAC_MAX_NAME_LEN        64
#define MAC_CATEGORY_WORDS      ((MAC_MAX_CATEGORIES + 63) / 64)

/* Security levels (ordered) */
#define MAC_LEVEL_UNCLASSIFIED  0
#define MAC_LEVEL_CONFIDENTIAL  1
#define MAC_LEVEL_SECRET        2
#define MAC_LEVEL_TOP_SECRET    3

/* Integrity levels (ordered, higher = more trusted) */
#define MAC_INTEGRITY_LOW       0
#define MAC_INTEGRITY_MEDIUM    1
#define MAC_INTEGRITY_HIGH      2
#define MAC_INTEGRITY_SYSTEM    3

/* Resource types */
#define MAC_RESOURCE_VM         0x01
#define MAC_RESOURCE_NETWORK    0x02
#define MAC_RESOURCE_STORAGE    0x04
#define MAC_RESOURCE_DEVICE     0x08
#define MAC_RESOURCE_MEMORY     0x10

/* Access modes */
#define MAC_ACCESS_READ         0x01
#define MAC_ACCESS_WRITE        0x02
#define MAC_ACCESS_EXECUTE      0x04
#define MAC_ACCESS_APPEND       0x08

/* ===========================================================================
 * Data Types
 * ===========================================================================
 */

/**
 * Category bitset
 */
typedef struct {
    uint64_t    bits[MAC_CATEGORY_WORDS];
} mac_categories_t;

/**
 * Security label (combines confidentiality and integrity)
 */
typedef struct {
    uint32_t            label_id;
    bool                active;
    uint32_t            secrecy_level;
    uint32_t            integrity_level;
    mac_categories_t    categories;
    char                name[MAC_MAX_NAME_LEN];
} mac_label_t;

/**
 * Resource-label binding
 */
typedef struct {
    uint32_t    binding_id;
    bool        active;
    uint32_t    resource_type;
    uint32_t    resource_id;
    uint32_t    label_id;
} mac_binding_t;

/**
 * MAC policy mode
 */
typedef enum {
    MAC_POLICY_BLP         = 0,  /* Bell-LaPadula (confidentiality) */
    MAC_POLICY_BIBA        = 1,  /* Biba (integrity) */
    MAC_POLICY_COMBINED    = 2,  /* Both BLP and Biba */
} mac_policy_mode_t;

/**
 * MAC context
 */
typedef struct {
    bool                initialized;
    mac_policy_mode_t   policy_mode;
    mac_label_t         labels[MAC_MAX_LABELS];
    uint32_t            label_count;
    uint32_t            next_label_id;
    mac_binding_t       bindings[MAC_MAX_BINDINGS];
    uint32_t            binding_count;
    uint32_t            next_binding_id;
    bool                enforce;
    uint64_t            checks_performed;
    uint64_t            checks_allowed;
    uint64_t            checks_denied;
} mac_ctx_t;

/* ===========================================================================
 * Module State
 * ===========================================================================
 */

static mac_ctx_t *g_mac_ctx = NULL;

/* ===========================================================================
 * Private Functions
 * ===========================================================================
 */

static mac_label_t *mac_find_label(uint32_t label_id)
{
    uint32_t i;

    if (!g_mac_ctx)
        return NULL;

    for (i = 0; i < g_mac_ctx->label_count; i++) {
        if (g_mac_ctx->labels[i].label_id == label_id &&
            g_mac_ctx->labels[i].active)
            return &g_mac_ctx->labels[i];
    }

    return NULL;
}

static mac_binding_t *mac_find_binding(uint32_t resource_type,
                                        uint32_t resource_id)
{
    uint32_t i;

    if (!g_mac_ctx)
        return NULL;

    for (i = 0; i < g_mac_ctx->binding_count; i++) {
        if (g_mac_ctx->bindings[i].resource_type == resource_type &&
            g_mac_ctx->bindings[i].resource_id == resource_id &&
            g_mac_ctx->bindings[i].active)
            return &g_mac_ctx->bindings[i];
    }

    return NULL;
}

/**
 * Check if categories A are a subset of categories B
 */
static bool mac_categories_subset(const mac_categories_t *a,
                                   const mac_categories_t *b)
{
    uint32_t i;

    for (i = 0; i < MAC_CATEGORY_WORDS; i++) {
        if ((a->bits[i] & b->bits[i]) != a->bits[i])
            return false;
    }

    return true;
}

/**
 * Bell-LaPadula: subject label dominates object label
 * (subject can READ object if subject_level >= object_level
 *  AND subject_categories >= object_categories)
 */
static bool mac_blp_dominates(const mac_label_t *subject,
                               const mac_label_t *object)
{
    if (subject->secrecy_level < object->secrecy_level)
        return false;

    return mac_categories_subset(&object->categories, &subject->categories);
}

/**
 * Biba: subject integrity dominates object integrity
 * (subject can WRITE to object if subject_integrity >= object_integrity)
 */
static bool mac_biba_dominates(const mac_label_t *subject,
                                const mac_label_t *object)
{
    if (subject->integrity_level < object->integrity_level)
        return false;

    return mac_categories_subset(&object->categories, &subject->categories);
}

/* ===========================================================================
 * Initialization
 * ===========================================================================
 */

/**
 * Initialize the MAC subsystem
 *
 * @param mode  Policy mode (BLP, Biba, or Combined)
 * @return      0 on success, negative on error
 */
int mac_init(mac_policy_mode_t mode)
{
    if (g_mac_ctx) {
        pr_warn("mac: already initialized\n");
        return -EALREADY;
    }

    g_mac_ctx = kzalloc(sizeof(mac_ctx_t), 0);
    if (!g_mac_ctx) {
        pr_err("mac: failed to allocate context\n");
        return -ENOMEM;
    }

    g_mac_ctx->policy_mode = mode;
    g_mac_ctx->next_label_id = 1;
    g_mac_ctx->next_binding_id = 1;
    g_mac_ctx->enforce = true;
    g_mac_ctx->initialized = true;

    pr_info("mac: initialized in %s mode\n",
            mode == MAC_POLICY_BLP ? "Bell-LaPadula" :
            mode == MAC_POLICY_BIBA ? "Biba" : "combined");
    return 0;
}

/**
 * Shutdown the MAC subsystem
 */
void mac_shutdown(void)
{
    if (!g_mac_ctx)
        return;

    kfree(g_mac_ctx);
    g_mac_ctx = NULL;

    pr_info("mac: shutdown complete\n");
}

/* ===========================================================================
 * Label Management
 * ===========================================================================
 */

/**
 * Create a security label
 *
 * @param name              Label name
 * @param secrecy_level     Secrecy level (0-3)
 * @param integrity_level   Integrity level (0-3)
 * @param label_id          Output: label ID
 * @return                  0 on success, negative on error
 */
int mac_create_label(const char *name, uint32_t secrecy_level,
                      uint32_t integrity_level, uint32_t *label_id)
{
    mac_label_t *label;

    if (!g_mac_ctx || !g_mac_ctx->initialized)
        return -EINVAL;

    if (!name || !label_id)
        return -EINVAL;

    if (secrecy_level > MAC_LEVEL_TOP_SECRET ||
        integrity_level > MAC_INTEGRITY_SYSTEM)
        return -EINVAL;

    if (g_mac_ctx->label_count >= MAC_MAX_LABELS)
        return -ENOSPC;

    label = &g_mac_ctx->labels[g_mac_ctx->label_count];
    crypto_secure_zero(label, sizeof(mac_label_t));

    label->label_id = g_mac_ctx->next_label_id++;
    label->active = true;
    label->secrecy_level = secrecy_level;
    label->integrity_level = integrity_level;

    size_t len = strlen(name);
    if (len >= MAC_MAX_NAME_LEN) len = MAC_MAX_NAME_LEN - 1;
    memcpy(label->name, name, len);

    *label_id = label->label_id;
    g_mac_ctx->label_count++;

    pr_info("mac: created label '%s' id=%u sec=%u int=%u\n",
            name, label->label_id, secrecy_level, integrity_level);
    return 0;
}

/**
 * Add a category to a label
 *
 * @param label_id      Label ID
 * @param category      Category number (0 to MAC_MAX_CATEGORIES-1)
 * @return              0 on success, negative on error
 */
int mac_label_add_category(uint32_t label_id, uint32_t category)
{
    mac_label_t *label;

    if (category >= MAC_MAX_CATEGORIES)
        return -EINVAL;

    label = mac_find_label(label_id);
    if (!label)
        return -ENOENT;

    label->categories.bits[category / 64] |= (1ULL << (category % 64));
    return 0;
}

/**
 * Delete a security label
 *
 * @param label_id  Label ID to delete
 * @return          0 on success, negative on error
 */
int mac_delete_label(uint32_t label_id)
{
    mac_label_t *label;

    label = mac_find_label(label_id);
    if (!label)
        return -ENOENT;

    label->active = false;
    return 0;
}

/* ===========================================================================
 * Resource Binding
 * ===========================================================================
 */

/**
 * Assign a security label to a resource
 *
 * @param resource_type     Resource type (VM, network, etc.)
 * @param resource_id       Resource identifier
 * @param label_id          Label to assign
 * @return                  0 on success, negative on error
 */
int mac_assign_label(uint32_t resource_type, uint32_t resource_id,
                      uint32_t label_id)
{
    mac_binding_t *binding;
    mac_label_t *label;

    if (!g_mac_ctx || !g_mac_ctx->initialized)
        return -EINVAL;

    label = mac_find_label(label_id);
    if (!label)
        return -ENOENT;

    /* Check for existing binding */
    binding = mac_find_binding(resource_type, resource_id);
    if (binding) {
        /* Update existing binding */
        binding->label_id = label_id;
        pr_info("mac: updated label %u on resource %u:%u\n",
                label_id, resource_type, resource_id);
        return 0;
    }

    if (g_mac_ctx->binding_count >= MAC_MAX_BINDINGS)
        return -ENOSPC;

    binding = &g_mac_ctx->bindings[g_mac_ctx->binding_count];
    crypto_secure_zero(binding, sizeof(mac_binding_t));

    binding->binding_id = g_mac_ctx->next_binding_id++;
    binding->active = true;
    binding->resource_type = resource_type;
    binding->resource_id = resource_id;
    binding->label_id = label_id;

    g_mac_ctx->binding_count++;

    pr_info("mac: assigned label %u to resource %u:%u\n",
            label_id, resource_type, resource_id);
    return 0;
}

/**
 * Get the security label assigned to a resource
 *
 * @param resource_type     Resource type
 * @param resource_id       Resource identifier
 * @param label_id          Output: label ID
 * @return                  0 on success, negative on error
 */
int mac_get_resource_label(uint32_t resource_type, uint32_t resource_id,
                            uint32_t *label_id)
{
    mac_binding_t *binding;

    if (!label_id)
        return -EINVAL;

    binding = mac_find_binding(resource_type, resource_id);
    if (!binding)
        return -ENOENT;

    *label_id = binding->label_id;
    return 0;
}

/* ===========================================================================
 * Access Control Checks
 * ===========================================================================
 */

/**
 * Check MAC access between two labeled resources
 *
 * Enforces Bell-LaPadula and/or Biba rules depending on policy mode.
 *
 * Bell-LaPadula (confidentiality):
 *   - Simple Security: subject reads object only if subject dominates object
 *   - Star Property: subject writes object only if object dominates subject
 *
 * Biba (integrity):
 *   - Simple Integrity: subject reads object only if object dominates subject
 *   - Star Integrity: subject writes object only if subject dominates object
 *
 * @param subject_label_id  Subject's security label
 * @param object_label_id   Object's security label
 * @param access_mode       Requested access (read/write/execute)
 * @return                  0 if allowed, -EACCES if denied
 */
int mac_check_access(uint32_t subject_label_id, uint32_t object_label_id,
                      uint32_t access_mode)
{
    mac_label_t *subject, *object;
    bool allowed = true;

    if (!g_mac_ctx || !g_mac_ctx->initialized)
        return -EINVAL;

    g_mac_ctx->checks_performed++;

    if (!g_mac_ctx->enforce) {
        g_mac_ctx->checks_allowed++;
        return 0;
    }

    subject = mac_find_label(subject_label_id);
    object = mac_find_label(object_label_id);

    if (!subject || !object) {
        g_mac_ctx->checks_denied++;
        return -EACCES;
    }

    switch (g_mac_ctx->policy_mode) {
    case MAC_POLICY_BLP:
        /* Bell-LaPadula: no read up, no write down */
        if (access_mode & MAC_ACCESS_READ) {
            /* Simple Security: subject must dominate object */
            if (!mac_blp_dominates(subject, object))
                allowed = false;
        }
        if (access_mode & MAC_ACCESS_WRITE) {
            /* Star Property: object must dominate subject */
            if (!mac_blp_dominates(object, subject))
                allowed = false;
        }
        break;

    case MAC_POLICY_BIBA:
        /* Biba: no read down (integrity), no write up */
        if (access_mode & MAC_ACCESS_READ) {
            /* Simple Integrity: object must dominate subject */
            if (!mac_biba_dominates(object, subject))
                allowed = false;
        }
        if (access_mode & MAC_ACCESS_WRITE) {
            /* Star Integrity: subject must dominate object */
            if (!mac_biba_dominates(subject, object))
                allowed = false;
        }
        break;

    case MAC_POLICY_COMBINED:
        /* Both BLP and Biba constraints */
        if (access_mode & MAC_ACCESS_READ) {
            if (!mac_blp_dominates(subject, object))
                allowed = false;
            if (!mac_biba_dominates(object, subject))
                allowed = false;
        }
        if (access_mode & MAC_ACCESS_WRITE) {
            if (!mac_blp_dominates(object, subject))
                allowed = false;
            if (!mac_biba_dominates(subject, object))
                allowed = false;
        }
        break;
    }

    if (allowed) {
        g_mac_ctx->checks_allowed++;
        return 0;
    }

    g_mac_ctx->checks_denied++;
    pr_warn("mac: access denied: subject=%u object=%u mode=0x%x\n",
            subject_label_id, object_label_id, access_mode);
    return -EACCES;
}

/**
 * Check if a VM can access a resource
 *
 * @param vm_id             VM identifier
 * @param resource_type     Resource type
 * @param resource_id       Resource identifier
 * @param access_mode       Requested access mode
 * @return                  0 if allowed, -EACCES if denied
 */
int mac_check_vm_resource(uint32_t vm_id, uint32_t resource_type,
                           uint32_t resource_id, uint32_t access_mode)
{
    uint32_t vm_label_id, resource_label_id;
    int ret;

    ret = mac_get_resource_label(MAC_RESOURCE_VM, vm_id, &vm_label_id);
    if (ret != 0)
        return -EACCES;

    ret = mac_get_resource_label(resource_type, resource_id,
                                 &resource_label_id);
    if (ret != 0)
        return -EACCES;

    return mac_check_access(vm_label_id, resource_label_id, access_mode);
}

/**
 * Compare two labels (domination check)
 *
 * @param label_a_id    First label
 * @param label_b_id    Second label
 * @return              1 if a dominates b, -1 if b dominates a, 0 if incomparable
 */
int mac_compare_labels(uint32_t label_a_id, uint32_t label_b_id)
{
    mac_label_t *a, *b;
    bool a_dom_b, b_dom_a;

    a = mac_find_label(label_a_id);
    b = mac_find_label(label_b_id);

    if (!a || !b)
        return 0;

    a_dom_b = mac_blp_dominates(a, b);
    b_dom_a = mac_blp_dominates(b, a);

    if (a_dom_b && !b_dom_a)
        return 1;
    if (b_dom_a && !a_dom_b)
        return -1;

    return 0;
}

/**
 * Set enforcement mode
 */
void mac_set_enforcement(bool enforce)
{
    if (!g_mac_ctx)
        return;

    g_mac_ctx->enforce = enforce;
    pr_info("mac: enforcement %s\n", enforce ? "enabled" : "disabled");
}

/**
 * Get MAC statistics
 */
void mac_get_stats(uint64_t *checks, uint64_t *allowed, uint64_t *denied,
                    uint32_t *num_labels, uint32_t *num_bindings)
{
    if (!g_mac_ctx)
        return;

    if (checks)      *checks = g_mac_ctx->checks_performed;
    if (allowed)     *allowed = g_mac_ctx->checks_allowed;
    if (denied)      *denied = g_mac_ctx->checks_denied;
    if (num_labels)  *num_labels = g_mac_ctx->label_count;
    if (num_bindings) *num_bindings = g_mac_ctx->binding_count;
}
