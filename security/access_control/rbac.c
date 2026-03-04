/* ===========================================================================
 * QuantaVirt Hypervisor - Role-Based Access Control
 * File: security/access_control/rbac.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Role-based access control for VM operations. Defines roles (admin,
 * operator, viewer, auditor), manages permission matrices, and enforces
 * access decisions on VM lifecycle operations.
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

#define RBAC_MAX_ROLES          32
#define RBAC_MAX_USERS          256
#define RBAC_MAX_PERMISSIONS    64
#define RBAC_MAX_NAME_LEN       64
#define RBAC_MAX_ROLES_PER_USER 8

/* Built-in role IDs */
#define RBAC_ROLE_ADMIN         1
#define RBAC_ROLE_OPERATOR      2
#define RBAC_ROLE_VIEWER        3
#define RBAC_ROLE_AUDITOR       4

/* Permission identifiers */
#define RBAC_PERM_VM_CREATE             0x0001
#define RBAC_PERM_VM_DELETE             0x0002
#define RBAC_PERM_VM_START              0x0004
#define RBAC_PERM_VM_STOP               0x0008
#define RBAC_PERM_VM_PAUSE              0x0010
#define RBAC_PERM_VM_RESUME             0x0020
#define RBAC_PERM_VM_MIGRATE            0x0040
#define RBAC_PERM_VM_SNAPSHOT           0x0080
#define RBAC_PERM_VM_CONSOLE            0x0100
#define RBAC_PERM_VM_CONFIG             0x0200
#define RBAC_PERM_VM_MONITOR            0x0400
#define RBAC_PERM_VM_LIST               0x0800
#define RBAC_PERM_NET_MANAGE            0x1000
#define RBAC_PERM_STORAGE_MANAGE        0x2000
#define RBAC_PERM_HOST_CONFIG           0x4000
#define RBAC_PERM_SECURITY_MANAGE       0x8000
#define RBAC_PERM_AUDIT_READ            0x10000
#define RBAC_PERM_AUDIT_MANAGE          0x20000
#define RBAC_PERM_KEY_MANAGE            0x40000
#define RBAC_PERM_ATTESTATION           0x80000

/* Default permission sets */
#define RBAC_PERMS_ADMIN        0xFFFFF     /* All permissions */
#define RBAC_PERMS_OPERATOR     (RBAC_PERM_VM_CREATE | RBAC_PERM_VM_DELETE | \
                                 RBAC_PERM_VM_START | RBAC_PERM_VM_STOP | \
                                 RBAC_PERM_VM_PAUSE | RBAC_PERM_VM_RESUME | \
                                 RBAC_PERM_VM_MIGRATE | RBAC_PERM_VM_SNAPSHOT | \
                                 RBAC_PERM_VM_CONSOLE | RBAC_PERM_VM_CONFIG | \
                                 RBAC_PERM_VM_MONITOR | RBAC_PERM_VM_LIST | \
                                 RBAC_PERM_NET_MANAGE | RBAC_PERM_STORAGE_MANAGE)
#define RBAC_PERMS_VIEWER       (RBAC_PERM_VM_MONITOR | RBAC_PERM_VM_LIST)
#define RBAC_PERMS_AUDITOR      (RBAC_PERM_VM_LIST | RBAC_PERM_VM_MONITOR | \
                                 RBAC_PERM_AUDIT_READ)

/* ===========================================================================
 * Data Types
 * ===========================================================================
 */

/**
 * RBAC role definition
 */
typedef struct {
    uint32_t    role_id;
    bool        active;
    bool        builtin;
    char        name[RBAC_MAX_NAME_LEN];
    char        description[RBAC_MAX_NAME_LEN];
    uint64_t    permissions;
    uint32_t    priority;
    uint64_t    created;
} rbac_role_t;

/**
 * RBAC user
 */
typedef struct {
    uint32_t    user_id;
    bool        active;
    char        name[RBAC_MAX_NAME_LEN];
    uint32_t    roles[RBAC_MAX_ROLES_PER_USER];
    uint32_t    role_count;
    uint64_t    created;
    uint64_t    last_access;
    uint32_t    access_count;
    uint32_t    denied_count;
} rbac_user_t;

/**
 * RBAC context
 */
typedef struct {
    bool            initialized;
    rbac_role_t     roles[RBAC_MAX_ROLES];
    uint32_t        role_count;
    uint32_t        next_role_id;
    rbac_user_t     users[RBAC_MAX_USERS];
    uint32_t        user_count;
    uint32_t        next_user_id;
    uint64_t        checks_performed;
    uint64_t        checks_allowed;
    uint64_t        checks_denied;
    bool            enforce;
} rbac_ctx_t;

/* ===========================================================================
 * Module State
 * ===========================================================================
 */

static rbac_ctx_t *g_rbac_ctx = NULL;

/* ===========================================================================
 * Private Functions
 * ===========================================================================
 */

static rbac_role_t *rbac_find_role(uint32_t role_id)
{
    uint32_t i;

    if (!g_rbac_ctx)
        return NULL;

    for (i = 0; i < g_rbac_ctx->role_count; i++) {
        if (g_rbac_ctx->roles[i].role_id == role_id &&
            g_rbac_ctx->roles[i].active)
            return &g_rbac_ctx->roles[i];
    }

    return NULL;
}

static rbac_user_t *rbac_find_user(uint32_t user_id)
{
    uint32_t i;

    if (!g_rbac_ctx)
        return NULL;

    for (i = 0; i < g_rbac_ctx->user_count; i++) {
        if (g_rbac_ctx->users[i].user_id == user_id &&
            g_rbac_ctx->users[i].active)
            return &g_rbac_ctx->users[i];
    }

    return NULL;
}

static uint64_t rbac_get_timestamp(void)
{
    static uint64_t counter = 1000000;
    return counter++;
}

static int rbac_create_builtin_role(uint32_t role_id, const char *name,
                                     const char *desc, uint64_t perms)
{
    rbac_role_t *role;

    if (g_rbac_ctx->role_count >= RBAC_MAX_ROLES)
        return -ENOSPC;

    role = &g_rbac_ctx->roles[g_rbac_ctx->role_count];
    crypto_secure_zero(role, sizeof(rbac_role_t));

    role->role_id = role_id;
    role->active = true;
    role->builtin = true;
    role->permissions = perms;
    role->created = rbac_get_timestamp();

    size_t len = strlen(name);
    if (len >= RBAC_MAX_NAME_LEN) len = RBAC_MAX_NAME_LEN - 1;
    memcpy(role->name, name, len);

    if (desc) {
        len = strlen(desc);
        if (len >= RBAC_MAX_NAME_LEN) len = RBAC_MAX_NAME_LEN - 1;
        memcpy(role->description, desc, len);
    }

    g_rbac_ctx->role_count++;
    return 0;
}

/* ===========================================================================
 * Initialization
 * ===========================================================================
 */

/**
 * Initialize the RBAC subsystem
 *
 * @return 0 on success, negative on error
 */
int rbac_init(void)
{
    if (g_rbac_ctx) {
        pr_warn("rbac: already initialized\n");
        return -EALREADY;
    }

    g_rbac_ctx = kzalloc(sizeof(rbac_ctx_t), 0);
    if (!g_rbac_ctx) {
        pr_err("rbac: failed to allocate context\n");
        return -ENOMEM;
    }

    g_rbac_ctx->next_role_id = 100;
    g_rbac_ctx->next_user_id = 1;
    g_rbac_ctx->enforce = true;

    /* Create built-in roles */
    rbac_create_builtin_role(RBAC_ROLE_ADMIN, "admin",
                              "Full system administrator", RBAC_PERMS_ADMIN);
    rbac_create_builtin_role(RBAC_ROLE_OPERATOR, "operator",
                              "VM and resource operator", RBAC_PERMS_OPERATOR);
    rbac_create_builtin_role(RBAC_ROLE_VIEWER, "viewer",
                              "Read-only monitoring", RBAC_PERMS_VIEWER);
    rbac_create_builtin_role(RBAC_ROLE_AUDITOR, "auditor",
                              "Security audit access", RBAC_PERMS_AUDITOR);

    g_rbac_ctx->initialized = true;
    pr_info("rbac: initialized with %u built-in roles\n",
            g_rbac_ctx->role_count);
    return 0;
}

/**
 * Shutdown the RBAC subsystem
 */
void rbac_shutdown(void)
{
    if (!g_rbac_ctx)
        return;

    kfree(g_rbac_ctx);
    g_rbac_ctx = NULL;

    pr_info("rbac: shutdown complete\n");
}

/* ===========================================================================
 * Role Management
 * ===========================================================================
 */

/**
 * Create a custom role
 *
 * @param name          Role name
 * @param description   Role description
 * @param permissions   Permission bitmask
 * @param role_id       Output: role ID
 * @return              0 on success, negative on error
 */
int rbac_create_role(const char *name, const char *description,
                      uint64_t permissions, uint32_t *role_id)
{
    rbac_role_t *role;

    if (!g_rbac_ctx || !g_rbac_ctx->initialized)
        return -EINVAL;

    if (!name || !role_id)
        return -EINVAL;

    if (g_rbac_ctx->role_count >= RBAC_MAX_ROLES)
        return -ENOSPC;

    role = &g_rbac_ctx->roles[g_rbac_ctx->role_count];
    crypto_secure_zero(role, sizeof(rbac_role_t));

    role->role_id = g_rbac_ctx->next_role_id++;
    role->active = true;
    role->builtin = false;
    role->permissions = permissions;
    role->created = rbac_get_timestamp();

    size_t len = strlen(name);
    if (len >= RBAC_MAX_NAME_LEN) len = RBAC_MAX_NAME_LEN - 1;
    memcpy(role->name, name, len);

    if (description) {
        len = strlen(description);
        if (len >= RBAC_MAX_NAME_LEN) len = RBAC_MAX_NAME_LEN - 1;
        memcpy(role->description, description, len);
    }

    *role_id = role->role_id;
    g_rbac_ctx->role_count++;

    pr_info("rbac: created role '%s' id=%u perms=0x%llx\n",
            name, role->role_id, (unsigned long long)permissions);
    return 0;
}

/**
 * Delete a custom role
 *
 * @param role_id   Role ID to delete
 * @return          0 on success, negative on error
 */
int rbac_delete_role(uint32_t role_id)
{
    rbac_role_t *role;

    role = rbac_find_role(role_id);
    if (!role)
        return -ENOENT;

    if (role->builtin) {
        pr_err("rbac: cannot delete built-in role %u\n", role_id);
        return -EPERM;
    }

    role->active = false;
    pr_info("rbac: deleted role id=%u\n", role_id);
    return 0;
}

/**
 * Modify role permissions
 *
 * @param role_id       Role ID
 * @param permissions   New permission bitmask
 * @return              0 on success, negative on error
 */
int rbac_modify_role_permissions(uint32_t role_id, uint64_t permissions)
{
    rbac_role_t *role;

    role = rbac_find_role(role_id);
    if (!role)
        return -ENOENT;

    role->permissions = permissions;
    pr_info("rbac: role %u permissions updated to 0x%llx\n",
            role_id, (unsigned long long)permissions);
    return 0;
}

/* ===========================================================================
 * User Management
 * ===========================================================================
 */

/**
 * Create a user
 *
 * @param name      User name
 * @param user_id   Output: user ID
 * @return          0 on success, negative on error
 */
int rbac_create_user(const char *name, uint32_t *user_id)
{
    rbac_user_t *user;

    if (!g_rbac_ctx || !g_rbac_ctx->initialized)
        return -EINVAL;

    if (!name || !user_id)
        return -EINVAL;

    if (g_rbac_ctx->user_count >= RBAC_MAX_USERS)
        return -ENOSPC;

    user = &g_rbac_ctx->users[g_rbac_ctx->user_count];
    crypto_secure_zero(user, sizeof(rbac_user_t));

    user->user_id = g_rbac_ctx->next_user_id++;
    user->active = true;
    user->created = rbac_get_timestamp();

    size_t len = strlen(name);
    if (len >= RBAC_MAX_NAME_LEN) len = RBAC_MAX_NAME_LEN - 1;
    memcpy(user->name, name, len);

    *user_id = user->user_id;
    g_rbac_ctx->user_count++;

    pr_info("rbac: created user '%s' id=%u\n", name, user->user_id);
    return 0;
}

/**
 * Assign a role to a user
 *
 * @param user_id   User ID
 * @param role_id   Role ID to assign
 * @return          0 on success, negative on error
 */
int rbac_assign_role(uint32_t user_id, uint32_t role_id)
{
    rbac_user_t *user;
    rbac_role_t *role;
    uint32_t i;

    user = rbac_find_user(user_id);
    if (!user)
        return -ENOENT;

    role = rbac_find_role(role_id);
    if (!role)
        return -ENOENT;

    /* Check if already assigned */
    for (i = 0; i < user->role_count; i++) {
        if (user->roles[i] == role_id)
            return -EEXIST;
    }

    if (user->role_count >= RBAC_MAX_ROLES_PER_USER) {
        pr_err("rbac: user %u has too many roles\n", user_id);
        return -ENOSPC;
    }

    user->roles[user->role_count++] = role_id;
    pr_info("rbac: assigned role %u to user %u\n", role_id, user_id);
    return 0;
}

/**
 * Revoke a role from a user
 *
 * @param user_id   User ID
 * @param role_id   Role ID to revoke
 * @return          0 on success, negative on error
 */
int rbac_revoke_role(uint32_t user_id, uint32_t role_id)
{
    rbac_user_t *user;
    uint32_t i;

    user = rbac_find_user(user_id);
    if (!user)
        return -ENOENT;

    for (i = 0; i < user->role_count; i++) {
        if (user->roles[i] == role_id) {
            /* Shift remaining roles down */
            for (; i < user->role_count - 1; i++)
                user->roles[i] = user->roles[i + 1];
            user->role_count--;
            pr_info("rbac: revoked role %u from user %u\n", role_id, user_id);
            return 0;
        }
    }

    return -ENOENT;
}

/* ===========================================================================
 * Permission Checking
 * ===========================================================================
 */

/**
 * Check if a user has a specific permission
 *
 * @param user_id       User ID
 * @param permission    Permission to check
 * @return              0 if allowed, -EACCES if denied
 */
int rbac_check_permission(uint32_t user_id, uint64_t permission)
{
    rbac_user_t *user;
    rbac_role_t *role;
    uint64_t effective_perms = 0;
    uint32_t i;

    if (!g_rbac_ctx || !g_rbac_ctx->initialized)
        return -EINVAL;

    g_rbac_ctx->checks_performed++;

    /* If enforcement is disabled, allow everything */
    if (!g_rbac_ctx->enforce) {
        g_rbac_ctx->checks_allowed++;
        return 0;
    }

    user = rbac_find_user(user_id);
    if (!user) {
        g_rbac_ctx->checks_denied++;
        return -EACCES;
    }

    user->last_access = rbac_get_timestamp();
    user->access_count++;

    /* Compute effective permissions from all assigned roles */
    for (i = 0; i < user->role_count; i++) {
        role = rbac_find_role(user->roles[i]);
        if (role)
            effective_perms |= role->permissions;
    }

    if ((effective_perms & permission) == permission) {
        g_rbac_ctx->checks_allowed++;
        return 0;
    }

    user->denied_count++;
    g_rbac_ctx->checks_denied++;

    pr_warn("rbac: user %u denied permission 0x%llx\n",
            user_id, (unsigned long long)permission);
    return -EACCES;
}

/**
 * Get effective permissions for a user
 *
 * @param user_id       User ID
 * @param permissions   Output: effective permissions
 * @return              0 on success, negative on error
 */
int rbac_get_effective_permissions(uint32_t user_id, uint64_t *permissions)
{
    rbac_user_t *user;
    rbac_role_t *role;
    uint64_t effective = 0;
    uint32_t i;

    if (!permissions)
        return -EINVAL;

    user = rbac_find_user(user_id);
    if (!user)
        return -ENOENT;

    for (i = 0; i < user->role_count; i++) {
        role = rbac_find_role(user->roles[i]);
        if (role)
            effective |= role->permissions;
    }

    *permissions = effective;
    return 0;
}

/**
 * Set enforcement mode
 *
 * @param enforce   true to enforce, false for permissive mode
 */
void rbac_set_enforcement(bool enforce)
{
    if (!g_rbac_ctx)
        return;

    g_rbac_ctx->enforce = enforce;
    pr_info("rbac: enforcement %s\n", enforce ? "enabled" : "disabled");
}

/**
 * Get RBAC statistics
 */
void rbac_get_stats(uint64_t *checks, uint64_t *allowed, uint64_t *denied,
                     uint32_t *num_roles, uint32_t *num_users)
{
    if (!g_rbac_ctx)
        return;

    if (checks)     *checks = g_rbac_ctx->checks_performed;
    if (allowed)    *allowed = g_rbac_ctx->checks_allowed;
    if (denied)     *denied = g_rbac_ctx->checks_denied;
    if (num_roles)  *num_roles = g_rbac_ctx->role_count;
    if (num_users)  *num_users = g_rbac_ctx->user_count;
}
