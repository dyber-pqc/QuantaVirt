/* ===========================================================================
 * QuantaVirt Hypervisor - Security Policy Engine
 * File: security/access_control/policy_engine.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Unified security policy engine that coordinates RBAC, MAC, and custom
 * policy rules. Evaluates access decisions against multiple policy layers
 * and provides a single enforcement point.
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

#define POLICY_MAX_RULES        128
#define POLICY_MAX_NAME_LEN     64
#define POLICY_MAX_CONDITIONS   8
#define POLICY_DIGEST_SIZE      SHA3_256_DIGEST_SIZE

/* Policy decision */
#define POLICY_ALLOW            0
#define POLICY_DENY             1
#define POLICY_AUDIT            2

/* Rule match types */
#define POLICY_MATCH_ANY        0
#define POLICY_MATCH_ALL        1

/* Condition operators */
#define POLICY_OP_EQUALS        0
#define POLICY_OP_NOT_EQUALS    1
#define POLICY_OP_GREATER       2
#define POLICY_OP_LESS          3
#define POLICY_OP_CONTAINS      4
#define POLICY_OP_IN_RANGE      5

/* Condition field types */
#define POLICY_FIELD_USER_ID        0x01
#define POLICY_FIELD_ROLE_ID        0x02
#define POLICY_FIELD_VM_ID          0x03
#define POLICY_FIELD_ACTION         0x04
#define POLICY_FIELD_RESOURCE_TYPE  0x05
#define POLICY_FIELD_TIME           0x06
#define POLICY_FIELD_SOURCE_IP      0x07
#define POLICY_FIELD_SEC_LEVEL      0x08

/* ===========================================================================
 * Data Types
 * ===========================================================================
 */

/**
 * Policy condition
 */
typedef struct {
    uint32_t    field;
    uint32_t    op;
    uint64_t    value;
    uint64_t    value2;     /* For range checks */
    bool        active;
} policy_condition_t;

/**
 * Policy rule
 */
typedef struct {
    uint32_t            rule_id;
    bool                active;
    uint32_t            priority;
    char                name[POLICY_MAX_NAME_LEN];
    uint32_t            decision;
    uint32_t            match_type;
    policy_condition_t  conditions[POLICY_MAX_CONDITIONS];
    uint32_t            condition_count;
    uint64_t            hit_count;
    uint64_t            created;
} policy_rule_t;

/**
 * Policy evaluation request
 */
typedef struct {
    uint32_t    user_id;
    uint32_t    role_id;
    uint32_t    vm_id;
    uint32_t    action;
    uint32_t    resource_type;
    uint32_t    resource_id;
    uint64_t    timestamp;
    uint32_t    source_ip;
    uint32_t    sec_level;
} policy_request_t;

/**
 * Policy evaluation result
 */
typedef struct {
    uint32_t    decision;
    uint32_t    matched_rule_id;
    bool        audited;
    char        reason[POLICY_MAX_NAME_LEN];
} policy_result_t;

/**
 * Policy engine context
 */
typedef struct {
    bool                initialized;
    policy_rule_t       rules[POLICY_MAX_RULES];
    uint32_t            rule_count;
    uint32_t            next_rule_id;
    uint32_t            default_decision;
    bool                enforce;
    uint64_t            evaluations;
    uint64_t            allowed;
    uint64_t            denied;
    uint64_t            audited;
} policy_engine_ctx_t;

/* ===========================================================================
 * Module State
 * ===========================================================================
 */

static policy_engine_ctx_t *g_policy_ctx = NULL;

/* ===========================================================================
 * Private Functions
 * ===========================================================================
 */

static policy_rule_t *policy_find_rule(uint32_t rule_id)
{
    uint32_t i;

    if (!g_policy_ctx)
        return NULL;

    for (i = 0; i < g_policy_ctx->rule_count; i++) {
        if (g_policy_ctx->rules[i].rule_id == rule_id &&
            g_policy_ctx->rules[i].active)
            return &g_policy_ctx->rules[i];
    }

    return NULL;
}

static uint64_t policy_get_timestamp(void)
{
    static uint64_t counter = 1000000;
    return counter++;
}

/**
 * Get the field value from a request based on field type
 */
static uint64_t policy_get_field_value(const policy_request_t *req,
                                        uint32_t field)
{
    switch (field) {
    case POLICY_FIELD_USER_ID:       return req->user_id;
    case POLICY_FIELD_ROLE_ID:       return req->role_id;
    case POLICY_FIELD_VM_ID:         return req->vm_id;
    case POLICY_FIELD_ACTION:        return req->action;
    case POLICY_FIELD_RESOURCE_TYPE: return req->resource_type;
    case POLICY_FIELD_TIME:          return req->timestamp;
    case POLICY_FIELD_SOURCE_IP:     return req->source_ip;
    case POLICY_FIELD_SEC_LEVEL:     return req->sec_level;
    default:                         return 0;
    }
}

/**
 * Evaluate a single condition
 */
static bool policy_eval_condition(const policy_condition_t *cond,
                                   const policy_request_t *req)
{
    uint64_t field_val;

    if (!cond->active)
        return true;

    field_val = policy_get_field_value(req, cond->field);

    switch (cond->op) {
    case POLICY_OP_EQUALS:
        return field_val == cond->value;
    case POLICY_OP_NOT_EQUALS:
        return field_val != cond->value;
    case POLICY_OP_GREATER:
        return field_val > cond->value;
    case POLICY_OP_LESS:
        return field_val < cond->value;
    case POLICY_OP_IN_RANGE:
        return field_val >= cond->value && field_val <= cond->value2;
    default:
        return false;
    }
}

/**
 * Evaluate a rule against a request
 */
static bool policy_eval_rule(const policy_rule_t *rule,
                              const policy_request_t *req)
{
    uint32_t i;
    bool match;

    if (rule->condition_count == 0)
        return true;

    if (rule->match_type == POLICY_MATCH_ALL) {
        for (i = 0; i < rule->condition_count; i++) {
            if (!policy_eval_condition(&rule->conditions[i], req))
                return false;
        }
        return true;
    } else {
        /* MATCH_ANY */
        for (i = 0; i < rule->condition_count; i++) {
            if (policy_eval_condition(&rule->conditions[i], req))
                return true;
        }
        return false;
    }
}

/* ===========================================================================
 * Initialization
 * ===========================================================================
 */

/**
 * Initialize the policy engine
 *
 * @param default_decision  Default decision when no rules match
 * @return                  0 on success, negative on error
 */
int policy_engine_init(uint32_t default_decision)
{
    if (g_policy_ctx) {
        pr_warn("policy_engine: already initialized\n");
        return -EALREADY;
    }

    g_policy_ctx = kzalloc(sizeof(policy_engine_ctx_t), 0);
    if (!g_policy_ctx) {
        pr_err("policy_engine: failed to allocate context\n");
        return -ENOMEM;
    }

    g_policy_ctx->default_decision = default_decision;
    g_policy_ctx->next_rule_id = 1;
    g_policy_ctx->enforce = true;
    g_policy_ctx->initialized = true;

    pr_info("policy_engine: initialized (default=%s)\n",
            default_decision == POLICY_ALLOW ? "allow" : "deny");
    return 0;
}

/**
 * Shutdown the policy engine
 */
void policy_engine_shutdown(void)
{
    if (!g_policy_ctx)
        return;

    kfree(g_policy_ctx);
    g_policy_ctx = NULL;

    pr_info("policy_engine: shutdown complete\n");
}

/* ===========================================================================
 * Rule Management
 * ===========================================================================
 */

/**
 * Add a policy rule
 *
 * @param name          Rule name
 * @param priority      Priority (lower = higher priority)
 * @param decision      Decision (ALLOW/DENY/AUDIT)
 * @param match_type    Match type (ANY/ALL conditions)
 * @param rule_id       Output: rule ID
 * @return              0 on success, negative on error
 */
int policy_engine_add_rule(const char *name, uint32_t priority,
                            uint32_t decision, uint32_t match_type,
                            uint32_t *rule_id)
{
    policy_rule_t *rule;

    if (!g_policy_ctx || !g_policy_ctx->initialized)
        return -EINVAL;

    if (!name || !rule_id)
        return -EINVAL;

    if (g_policy_ctx->rule_count >= POLICY_MAX_RULES)
        return -ENOSPC;

    rule = &g_policy_ctx->rules[g_policy_ctx->rule_count];
    crypto_secure_zero(rule, sizeof(policy_rule_t));

    rule->rule_id = g_policy_ctx->next_rule_id++;
    rule->active = true;
    rule->priority = priority;
    rule->decision = decision;
    rule->match_type = match_type;
    rule->created = policy_get_timestamp();

    size_t len = strlen(name);
    if (len >= POLICY_MAX_NAME_LEN) len = POLICY_MAX_NAME_LEN - 1;
    memcpy(rule->name, name, len);

    *rule_id = rule->rule_id;
    g_policy_ctx->rule_count++;

    pr_info("policy_engine: added rule '%s' id=%u priority=%u decision=%s\n",
            name, rule->rule_id, priority,
            decision == POLICY_ALLOW ? "allow" :
            decision == POLICY_DENY ? "deny" : "audit");
    return 0;
}

/**
 * Add a condition to a policy rule
 *
 * @param rule_id   Rule ID
 * @param field     Condition field
 * @param op        Comparison operator
 * @param value     Value to compare
 * @param value2    Second value (for range)
 * @return          0 on success, negative on error
 */
int policy_engine_add_condition(uint32_t rule_id, uint32_t field,
                                 uint32_t op, uint64_t value, uint64_t value2)
{
    policy_rule_t *rule;
    policy_condition_t *cond;

    rule = policy_find_rule(rule_id);
    if (!rule)
        return -ENOENT;

    if (rule->condition_count >= POLICY_MAX_CONDITIONS)
        return -ENOSPC;

    cond = &rule->conditions[rule->condition_count];
    cond->field = field;
    cond->op = op;
    cond->value = value;
    cond->value2 = value2;
    cond->active = true;

    rule->condition_count++;
    return 0;
}

/**
 * Remove a policy rule
 *
 * @param rule_id   Rule ID to remove
 * @return          0 on success, negative on error
 */
int policy_engine_remove_rule(uint32_t rule_id)
{
    policy_rule_t *rule;

    rule = policy_find_rule(rule_id);
    if (!rule)
        return -ENOENT;

    rule->active = false;
    pr_info("policy_engine: removed rule id=%u\n", rule_id);
    return 0;
}

/* ===========================================================================
 * Policy Evaluation
 * ===========================================================================
 */

/**
 * Evaluate a policy request
 *
 * Rules are evaluated in priority order. First matching rule determines
 * the decision. If no rules match, the default decision applies.
 *
 * @param request   Policy evaluation request
 * @param result    Output: evaluation result
 * @return          0 on success, negative on error
 */
int policy_engine_evaluate(const policy_request_t *request,
                            policy_result_t *result)
{
    policy_rule_t *best_match = NULL;
    uint32_t best_priority = 0xFFFFFFFF;
    uint32_t i;

    if (!g_policy_ctx || !g_policy_ctx->initialized)
        return -EINVAL;

    if (!request || !result)
        return -EINVAL;

    crypto_secure_zero(result, sizeof(policy_result_t));
    g_policy_ctx->evaluations++;

    if (!g_policy_ctx->enforce) {
        result->decision = POLICY_ALLOW;
        g_policy_ctx->allowed++;
        return 0;
    }

    /* Find the highest-priority matching rule */
    for (i = 0; i < g_policy_ctx->rule_count; i++) {
        policy_rule_t *rule = &g_policy_ctx->rules[i];

        if (!rule->active)
            continue;

        if (rule->priority >= best_priority)
            continue;

        if (policy_eval_rule(rule, request)) {
            best_match = rule;
            best_priority = rule->priority;
        }
    }

    if (best_match) {
        result->decision = best_match->decision;
        result->matched_rule_id = best_match->rule_id;
        memcpy(result->reason, best_match->name, POLICY_MAX_NAME_LEN);
        best_match->hit_count++;

        if (best_match->decision == POLICY_AUDIT) {
            result->audited = true;
            g_policy_ctx->audited++;
            /* Audit decisions are treated as allow */
            result->decision = POLICY_ALLOW;
        }
    } else {
        result->decision = g_policy_ctx->default_decision;
        result->matched_rule_id = 0;
        snprintf(result->reason, POLICY_MAX_NAME_LEN, "default policy");
    }

    if (result->decision == POLICY_ALLOW) {
        g_policy_ctx->allowed++;
    } else {
        g_policy_ctx->denied++;
        pr_debug("policy_engine: denied: user=%u action=%u resource=%u:%u\n",
                 request->user_id, request->action,
                 request->resource_type, request->resource_id);
    }

    return 0;
}

/**
 * Quick permission check (convenience wrapper)
 *
 * @param user_id       User ID
 * @param action        Action
 * @param resource_type Resource type
 * @param resource_id   Resource ID
 * @return              0 if allowed, -EACCES if denied
 */
int policy_engine_check(uint32_t user_id, uint32_t action,
                         uint32_t resource_type, uint32_t resource_id)
{
    policy_request_t req;
    policy_result_t result;
    int ret;

    crypto_secure_zero(&req, sizeof(req));
    req.user_id = user_id;
    req.action = action;
    req.resource_type = resource_type;
    req.resource_id = resource_id;
    req.timestamp = policy_get_timestamp();

    ret = policy_engine_evaluate(&req, &result);
    if (ret != 0)
        return ret;

    return result.decision == POLICY_ALLOW ? 0 : -EACCES;
}

/**
 * Set enforcement mode
 */
void policy_engine_set_enforcement(bool enforce)
{
    if (!g_policy_ctx)
        return;

    g_policy_ctx->enforce = enforce;
    pr_info("policy_engine: enforcement %s\n",
            enforce ? "enabled" : "disabled");
}

/**
 * Get policy engine statistics
 */
void policy_engine_get_stats(uint64_t *evaluations, uint64_t *allowed,
                              uint64_t *denied, uint64_t *audited,
                              uint32_t *num_rules)
{
    if (!g_policy_ctx)
        return;

    if (evaluations) *evaluations = g_policy_ctx->evaluations;
    if (allowed)     *allowed = g_policy_ctx->allowed;
    if (denied)      *denied = g_policy_ctx->denied;
    if (audited)     *audited = g_policy_ctx->audited;
    if (num_rules)   *num_rules = g_policy_ctx->rule_count;
}
