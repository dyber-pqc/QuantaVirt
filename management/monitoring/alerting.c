/* ===========================================================================
 * QuantaVirt Hypervisor - Alert Rule Engine
 * File: management/monitoring/alerting.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include <stdint.h>
#include <stddef.h>
#include <pthread.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define ALERT_MAX_RULES             128
#define ALERT_MAX_ACTIVE            256
#define ALERT_MAX_HISTORY           1024
#define ALERT_NAME_MAX              128
#define ALERT_METRIC_MAX            128
#define ALERT_LABELS_MAX            256
#define ALERT_MESSAGE_MAX           512
#define ALERT_WEBHOOK_URL_MAX       512
#define ALERT_MAX_WEBHOOKS          8
#define ALERT_EVAL_INTERVAL         10  /* seconds */
#define ALERT_DEDUP_WINDOW          300 /* 5 minutes */

/* ===========================================================================
 * Types
 * ===========================================================================
 */

typedef enum {
    ALERT_STATE_INACTIVE = 0,
    ALERT_STATE_PENDING,
    ALERT_STATE_FIRING,
    ALERT_STATE_RESOLVED
} alert_state_t;

typedef enum {
    ALERT_SEVERITY_INFO = 0,
    ALERT_SEVERITY_WARNING,
    ALERT_SEVERITY_CRITICAL
} alert_severity_t;

typedef enum {
    ALERT_OP_GT = 0,    /* greater than */
    ALERT_OP_GTE,       /* greater or equal */
    ALERT_OP_LT,        /* less than */
    ALERT_OP_LTE,       /* less or equal */
    ALERT_OP_EQ,        /* equal */
    ALERT_OP_NEQ        /* not equal */
} alert_operator_t;

typedef double (*alert_metric_fn)(const char *metric_name,
                                  const char *labels);

typedef struct {
    char                name[ALERT_NAME_MAX];
    char                metric_name[ALERT_METRIC_MAX];
    char                labels[ALERT_LABELS_MAX];
    alert_operator_t    op;
    double              threshold;
    int                 for_duration;   /* seconds before firing */
    alert_severity_t    severity;
    char                message_template[ALERT_MESSAGE_MAX];
    int                 enabled;
    int                 id;
} alert_rule_t;

typedef struct {
    int                 rule_id;
    char                rule_name[ALERT_NAME_MAX];
    alert_state_t       state;
    alert_severity_t    severity;
    double              current_value;
    double              threshold;
    char                message[ALERT_MESSAGE_MAX];
    time_t              pending_since;
    time_t              firing_since;
    time_t              resolved_at;
    time_t              last_notified;
    int                 notification_count;
    uint64_t            fingerprint;    /* For deduplication */
} alert_instance_t;

typedef struct {
    char                rule_name[ALERT_NAME_MAX];
    alert_state_t       state;
    alert_severity_t    severity;
    double              value;
    char                message[ALERT_MESSAGE_MAX];
    time_t              timestamp;
} alert_history_entry_t;

typedef struct {
    char    url[ALERT_WEBHOOK_URL_MAX];
    int     active;
} alert_webhook_t;

typedef struct {
    int                     initialized;
    alert_rule_t            rules[ALERT_MAX_RULES];
    int                     rule_count;
    int                     next_rule_id;
    alert_instance_t        active[ALERT_MAX_ACTIVE];
    int                     active_count;
    alert_history_entry_t   history[ALERT_MAX_HISTORY];
    int                     history_count;
    int                     history_head;
    alert_webhook_t         webhooks[ALERT_MAX_WEBHOOKS];
    int                     webhook_count;
    alert_metric_fn         metric_getter;
    int                     eval_interval;
    pthread_mutex_t         lock;
    pthread_t               eval_thread;
    int                     running;
    uint64_t                evaluations;
    uint64_t                alerts_fired;
    uint64_t                alerts_resolved;
    uint64_t                notifications_sent;
} alerting_ctx_t;

/* ===========================================================================
 * Global State
 * ===========================================================================
 */

static alerting_ctx_t *g_alerting = NULL;

static const char *alert_state_names[] = {
    "inactive", "pending", "firing", "resolved"
};

static const char *alert_severity_names[] = {
    "info", "warning", "critical"
};

static const char *alert_op_symbols[] = {
    ">", ">=", "<", "<=", "==", "!="
};

/* ===========================================================================
 * Internal Helpers
 * ===========================================================================
 */

static uint64_t alert_compute_fingerprint(const char *rule_name,
                                          const char *labels)
{
    uint64_t hash = 5381;
    const char *p;

    for (p = rule_name; *p; p++) {
        hash = ((hash << 5) + hash) + (unsigned char)*p;
    }
    if (labels) {
        for (p = labels; *p; p++) {
            hash = ((hash << 5) + hash) + (unsigned char)*p;
        }
    }
    return hash;
}

static alert_instance_t *alert_find_active(alerting_ctx_t *ctx,
                                           uint64_t fingerprint)
{
    int i;

    for (i = 0; i < ctx->active_count; i++) {
        if (ctx->active[i].fingerprint == fingerprint) {
            return &ctx->active[i];
        }
    }
    return NULL;
}

static alert_instance_t *alert_create_instance(alerting_ctx_t *ctx)
{
    if (ctx->active_count >= ALERT_MAX_ACTIVE) {
        return NULL;
    }

    alert_instance_t *inst = &ctx->active[ctx->active_count];
    memset(inst, 0, sizeof(alert_instance_t));
    ctx->active_count++;
    return inst;
}

static void alert_add_history(alerting_ctx_t *ctx, const alert_instance_t *inst)
{
    alert_history_entry_t *entry;

    entry = &ctx->history[ctx->history_head];
    memset(entry, 0, sizeof(alert_history_entry_t));

    strncpy(entry->rule_name, inst->rule_name, ALERT_NAME_MAX - 1);
    entry->state = inst->state;
    entry->severity = inst->severity;
    entry->value = inst->current_value;
    strncpy(entry->message, inst->message, ALERT_MESSAGE_MAX - 1);
    entry->timestamp = time(NULL);

    ctx->history_head = (ctx->history_head + 1) % ALERT_MAX_HISTORY;
    if (ctx->history_count < ALERT_MAX_HISTORY) {
        ctx->history_count++;
    }
}

static int alert_check_condition(alert_operator_t op, double value,
                                 double threshold)
{
    switch (op) {
    case ALERT_OP_GT:  return value > threshold;
    case ALERT_OP_GTE: return value >= threshold;
    case ALERT_OP_LT:  return value < threshold;
    case ALERT_OP_LTE: return value <= threshold;
    case ALERT_OP_EQ:  return value == threshold;
    case ALERT_OP_NEQ: return value != threshold;
    default:           return 0;
    }
}

static void alert_format_message(char *buf, int buf_size,
                                 const char *tmpl, const char *rule_name,
                                 double value, double threshold)
{
    if (tmpl && tmpl[0]) {
        snprintf(buf, buf_size, "%s (value=%.2f, threshold=%.2f)",
                 tmpl, value, threshold);
    } else {
        snprintf(buf, buf_size,
                 "Alert '%s': value %.2f exceeded threshold %.2f",
                 rule_name, value, threshold);
    }
}

static int alert_send_webhook(const char *url, const alert_instance_t *inst)
{
    /* Placeholder for webhook notification.
     * A real implementation would use libcurl or a socket-based HTTP client. */
    printf("[ALERTING] Webhook notification: url=%s, alert=%s, state=%s, "
           "value=%.2f\n",
           url, inst->rule_name,
           alert_state_names[inst->state],
           inst->current_value);
    return 0;
}

static void alert_dispatch_notifications(alerting_ctx_t *ctx,
                                         alert_instance_t *inst)
{
    int i;
    time_t now = time(NULL);

    /* Deduplication: don't notify if we notified recently */
    if (inst->last_notified > 0 &&
        (now - inst->last_notified) < ALERT_DEDUP_WINDOW) {
        return;
    }

    for (i = 0; i < ctx->webhook_count; i++) {
        if (ctx->webhooks[i].active) {
            alert_send_webhook(ctx->webhooks[i].url, inst);
            ctx->notifications_sent++;
        }
    }

    inst->last_notified = now;
    inst->notification_count++;
}

static void alert_evaluate_rule(alerting_ctx_t *ctx, alert_rule_t *rule)
{
    double value;
    int condition_met;
    uint64_t fingerprint;
    alert_instance_t *inst;
    time_t now = time(NULL);

    if (!ctx->metric_getter) {
        return;
    }

    /* Get current metric value */
    value = ctx->metric_getter(rule->metric_name, rule->labels);

    /* Check condition */
    condition_met = alert_check_condition(rule->op, value, rule->threshold);

    fingerprint = alert_compute_fingerprint(rule->name, rule->labels);
    inst = alert_find_active(ctx, fingerprint);

    if (condition_met) {
        if (!inst) {
            /* New alert instance */
            inst = alert_create_instance(ctx);
            if (!inst) {
                return;
            }
            inst->rule_id = rule->id;
            strncpy(inst->rule_name, rule->name, ALERT_NAME_MAX - 1);
            inst->severity = rule->severity;
            inst->threshold = rule->threshold;
            inst->fingerprint = fingerprint;

            if (rule->for_duration > 0) {
                inst->state = ALERT_STATE_PENDING;
                inst->pending_since = now;
            } else {
                inst->state = ALERT_STATE_FIRING;
                inst->firing_since = now;
                ctx->alerts_fired++;
            }
        }

        inst->current_value = value;
        alert_format_message(inst->message, ALERT_MESSAGE_MAX,
                             rule->message_template, rule->name,
                             value, rule->threshold);

        /* Check pending -> firing transition */
        if (inst->state == ALERT_STATE_PENDING &&
            (now - inst->pending_since) >= rule->for_duration) {
            inst->state = ALERT_STATE_FIRING;
            inst->firing_since = now;
            ctx->alerts_fired++;
            alert_add_history(ctx, inst);
        }

        /* Send notification for firing alerts */
        if (inst->state == ALERT_STATE_FIRING) {
            alert_dispatch_notifications(ctx, inst);
        }
    } else {
        /* Condition not met */
        if (inst && (inst->state == ALERT_STATE_PENDING ||
                     inst->state == ALERT_STATE_FIRING)) {
            inst->state = ALERT_STATE_RESOLVED;
            inst->resolved_at = now;
            inst->current_value = value;
            ctx->alerts_resolved++;
            alert_add_history(ctx, inst);
            alert_dispatch_notifications(ctx, inst);
        }
    }
}

static void *alert_eval_thread(void *arg)
{
    alerting_ctx_t *ctx = (alerting_ctx_t *)arg;
    int i;

    printf("[ALERTING] Evaluation thread started (interval=%ds)\n",
           ctx->eval_interval);

    while (ctx->running) {
        struct timespec ts;
        ts.tv_sec = ctx->eval_interval;
        ts.tv_nsec = 0;
        nanosleep(&ts, NULL);

        if (!ctx->running) {
            break;
        }

        pthread_mutex_lock(&ctx->lock);

        for (i = 0; i < ctx->rule_count; i++) {
            if (ctx->rules[i].enabled) {
                alert_evaluate_rule(ctx, &ctx->rules[i]);
            }
        }

        ctx->evaluations++;

        /* Clean up resolved alerts older than dedup window */
        for (i = 0; i < ctx->active_count; i++) {
            alert_instance_t *inst = &ctx->active[i];
            if (inst->state == ALERT_STATE_RESOLVED &&
                inst->resolved_at > 0 &&
                (time(NULL) - inst->resolved_at) > ALERT_DEDUP_WINDOW) {
                /* Remove by swapping with last */
                if (i < ctx->active_count - 1) {
                    memcpy(inst, &ctx->active[ctx->active_count - 1],
                           sizeof(alert_instance_t));
                }
                ctx->active_count--;
                i--; /* Re-check this index */
            }
        }

        pthread_mutex_unlock(&ctx->lock);
    }

    printf("[ALERTING] Evaluation thread stopped\n");
    return NULL;
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

int alerting_init(alert_metric_fn metric_getter, int eval_interval)
{
    if (g_alerting) {
        return -EINVAL;
    }

    g_alerting = calloc(1, sizeof(alerting_ctx_t));
    if (!g_alerting) {
        return -ENOMEM;
    }

    g_alerting->metric_getter = metric_getter;
    g_alerting->eval_interval = eval_interval > 0
                                ? eval_interval
                                : ALERT_EVAL_INTERVAL;
    g_alerting->next_rule_id = 1;

    if (pthread_mutex_init(&g_alerting->lock, NULL) != 0) {
        free(g_alerting);
        g_alerting = NULL;
        return -ENOMEM;
    }

    g_alerting->initialized = 1;

    printf("[ALERTING] Alert engine initialized\n");
    return 0;
}

int alerting_start(void)
{
    if (!g_alerting || !g_alerting->initialized) {
        return -EINVAL;
    }
    if (g_alerting->running) {
        return 0;
    }

    g_alerting->running = 1;

    if (pthread_create(&g_alerting->eval_thread, NULL,
                       alert_eval_thread, g_alerting) != 0) {
        g_alerting->running = 0;
        return -errno;
    }

    return 0;
}

void alerting_stop(void)
{
    if (!g_alerting || !g_alerting->running) {
        return;
    }

    g_alerting->running = 0;
    pthread_join(g_alerting->eval_thread, NULL);
}

void alerting_shutdown(void)
{
    if (!g_alerting) {
        return;
    }

    alerting_stop();
    pthread_mutex_destroy(&g_alerting->lock);

    printf("[ALERTING] Alert engine shut down (fired=%lu, resolved=%lu, "
           "notifications=%lu)\n",
           (unsigned long)g_alerting->alerts_fired,
           (unsigned long)g_alerting->alerts_resolved,
           (unsigned long)g_alerting->notifications_sent);

    free(g_alerting);
    g_alerting = NULL;
}

int alerting_add_rule(const char *name, const char *metric_name,
                      const char *labels, alert_operator_t op,
                      double threshold, int for_duration,
                      alert_severity_t severity,
                      const char *message_template)
{
    alert_rule_t *rule;

    if (!g_alerting || !name || !metric_name) {
        return -EINVAL;
    }

    pthread_mutex_lock(&g_alerting->lock);

    if (g_alerting->rule_count >= ALERT_MAX_RULES) {
        pthread_mutex_unlock(&g_alerting->lock);
        return -ENOMEM;
    }

    rule = &g_alerting->rules[g_alerting->rule_count];
    memset(rule, 0, sizeof(alert_rule_t));
    rule->id = g_alerting->next_rule_id++;
    strncpy(rule->name, name, ALERT_NAME_MAX - 1);
    strncpy(rule->metric_name, metric_name, ALERT_METRIC_MAX - 1);
    if (labels) {
        strncpy(rule->labels, labels, ALERT_LABELS_MAX - 1);
    }
    rule->op = op;
    rule->threshold = threshold;
    rule->for_duration = for_duration;
    rule->severity = severity;
    if (message_template) {
        strncpy(rule->message_template, message_template,
                ALERT_MESSAGE_MAX - 1);
    }
    rule->enabled = 1;

    g_alerting->rule_count++;

    pthread_mutex_unlock(&g_alerting->lock);

    printf("[ALERTING] Added rule '%s': %s %s %.2f (severity=%s)\n",
           name, metric_name, alert_op_symbols[op], threshold,
           alert_severity_names[severity]);
    return rule->id;
}

int alerting_remove_rule(int rule_id)
{
    int i;

    if (!g_alerting) {
        return -EINVAL;
    }

    pthread_mutex_lock(&g_alerting->lock);

    for (i = 0; i < g_alerting->rule_count; i++) {
        if (g_alerting->rules[i].id == rule_id) {
            g_alerting->rules[i].enabled = 0;
            pthread_mutex_unlock(&g_alerting->lock);
            return 0;
        }
    }

    pthread_mutex_unlock(&g_alerting->lock);
    return -ENOENT;
}

int alerting_enable_rule(int rule_id, int enabled)
{
    int i;

    if (!g_alerting) {
        return -EINVAL;
    }

    pthread_mutex_lock(&g_alerting->lock);

    for (i = 0; i < g_alerting->rule_count; i++) {
        if (g_alerting->rules[i].id == rule_id) {
            g_alerting->rules[i].enabled = enabled;
            pthread_mutex_unlock(&g_alerting->lock);
            return 0;
        }
    }

    pthread_mutex_unlock(&g_alerting->lock);
    return -ENOENT;
}

int alerting_add_webhook(const char *url)
{
    if (!g_alerting || !url) {
        return -EINVAL;
    }

    pthread_mutex_lock(&g_alerting->lock);

    if (g_alerting->webhook_count >= ALERT_MAX_WEBHOOKS) {
        pthread_mutex_unlock(&g_alerting->lock);
        return -ENOMEM;
    }

    strncpy(g_alerting->webhooks[g_alerting->webhook_count].url,
            url, ALERT_WEBHOOK_URL_MAX - 1);
    g_alerting->webhooks[g_alerting->webhook_count].active = 1;
    g_alerting->webhook_count++;

    pthread_mutex_unlock(&g_alerting->lock);

    printf("[ALERTING] Added webhook endpoint: %s\n", url);
    return 0;
}

int alerting_get_active(alert_instance_t *out, int max_count, int *out_count)
{
    int count;

    if (!g_alerting || !out || !out_count) {
        return -EINVAL;
    }

    pthread_mutex_lock(&g_alerting->lock);

    count = g_alerting->active_count;
    if (count > max_count) {
        count = max_count;
    }
    memcpy(out, g_alerting->active, count * sizeof(alert_instance_t));
    *out_count = count;

    pthread_mutex_unlock(&g_alerting->lock);
    return 0;
}

int alerting_get_history(alert_history_entry_t *out, int max_count,
                         int *out_count)
{
    int count, i, idx;

    if (!g_alerting || !out || !out_count) {
        return -EINVAL;
    }

    pthread_mutex_lock(&g_alerting->lock);

    count = g_alerting->history_count;
    if (count > max_count) {
        count = max_count;
    }

    /* Read from most recent backwards */
    for (i = 0; i < count; i++) {
        idx = (g_alerting->history_head - 1 - i + ALERT_MAX_HISTORY)
              % ALERT_MAX_HISTORY;
        memcpy(&out[i], &g_alerting->history[idx],
               sizeof(alert_history_entry_t));
    }

    *out_count = count;

    pthread_mutex_unlock(&g_alerting->lock);
    return 0;
}

void alerting_get_stats(uint64_t *evaluations, uint64_t *fired,
                        uint64_t *resolved, uint64_t *notifications)
{
    if (!g_alerting) {
        if (evaluations) *evaluations = 0;
        if (fired) *fired = 0;
        if (resolved) *resolved = 0;
        if (notifications) *notifications = 0;
        return;
    }

    if (evaluations) *evaluations = g_alerting->evaluations;
    if (fired) *fired = g_alerting->alerts_fired;
    if (resolved) *resolved = g_alerting->alerts_resolved;
    if (notifications) *notifications = g_alerting->notifications_sent;
}
