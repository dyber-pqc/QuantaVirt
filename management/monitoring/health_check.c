/* ===========================================================================
 * QuantaVirt Hypervisor - Health Check System
 * File: management/monitoring/health_check.c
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

#define HEALTH_MAX_COMPONENTS       32
#define HEALTH_COMPONENT_NAME_MAX   64
#define HEALTH_MESSAGE_MAX          256
#define HEALTH_CHECK_INTERVAL       5       /* seconds */

/* ===========================================================================
 * Types
 * ===========================================================================
 */

typedef enum {
    HEALTH_STATUS_UP = 0,
    HEALTH_STATUS_DEGRADED,
    HEALTH_STATUS_DOWN,
    HEALTH_STATUS_UNKNOWN
} health_status_t;

typedef int (*health_check_fn)(void *ctx, char *message, int msg_size);

typedef struct {
    char                name[HEALTH_COMPONENT_NAME_MAX];
    health_status_t     status;
    char                message[HEALTH_MESSAGE_MAX];
    health_check_fn     check_fn;
    void               *check_ctx;
    time_t              last_check;
    int                 check_count;
    int                 failure_count;
    int                 consecutive_failures;
    int                 critical;   /* If down, marks overall health as down */
    int                 active;
} health_component_t;

typedef struct {
    int                     initialized;
    health_component_t      components[HEALTH_MAX_COMPONENTS];
    int                     component_count;
    health_status_t         overall_status;
    int                     check_interval;
    pthread_mutex_t         lock;
    pthread_t               check_thread;
    int                     running;
    time_t                  start_time;
    int                     is_ready;       /* readiness probe */
    int                     is_live;        /* liveness probe */
} health_check_ctx_t;

/* ===========================================================================
 * Global State
 * ===========================================================================
 */

static health_check_ctx_t *g_health = NULL;

/* ===========================================================================
 * Status Strings
 * ===========================================================================
 */

static const char *health_status_names[] = {
    "UP", "DEGRADED", "DOWN", "UNKNOWN"
};

/* ===========================================================================
 * Internal Helpers
 * ===========================================================================
 */

static void health_check_component(health_component_t *comp)
{
    int ret;
    char message[HEALTH_MESSAGE_MAX];

    if (!comp->active || !comp->check_fn) {
        return;
    }

    message[0] = '\0';
    ret = comp->check_fn(comp->check_ctx, message, sizeof(message));
    comp->last_check = time(NULL);
    comp->check_count++;

    if (ret == 0) {
        comp->status = HEALTH_STATUS_UP;
        comp->consecutive_failures = 0;
        if (message[0]) {
            strncpy(comp->message, message, HEALTH_MESSAGE_MAX - 1);
        } else {
            strncpy(comp->message, "OK", HEALTH_MESSAGE_MAX - 1);
        }
    } else if (ret > 0) {
        comp->status = HEALTH_STATUS_DEGRADED;
        comp->failure_count++;
        comp->consecutive_failures++;
        if (message[0]) {
            strncpy(comp->message, message, HEALTH_MESSAGE_MAX - 1);
        }
    } else {
        comp->status = HEALTH_STATUS_DOWN;
        comp->failure_count++;
        comp->consecutive_failures++;
        if (message[0]) {
            strncpy(comp->message, message, HEALTH_MESSAGE_MAX - 1);
        } else {
            snprintf(comp->message, HEALTH_MESSAGE_MAX,
                     "check failed with code %d", ret);
        }
    }

    /* Mark down after 3 consecutive failures even if check returns degraded */
    if (comp->consecutive_failures >= 3 &&
        comp->status == HEALTH_STATUS_DEGRADED) {
        comp->status = HEALTH_STATUS_DOWN;
    }
}

static void health_update_overall(health_check_ctx_t *hc)
{
    int i;
    int has_degraded = 0;
    int has_down = 0;

    for (i = 0; i < hc->component_count; i++) {
        health_component_t *comp = &hc->components[i];
        if (!comp->active) {
            continue;
        }

        switch (comp->status) {
        case HEALTH_STATUS_DOWN:
            has_down = 1;
            if (comp->critical) {
                hc->overall_status = HEALTH_STATUS_DOWN;
                hc->is_live = 0;
                return;
            }
            break;
        case HEALTH_STATUS_DEGRADED:
            has_degraded = 1;
            break;
        default:
            break;
        }
    }

    if (has_down) {
        hc->overall_status = HEALTH_STATUS_DEGRADED;
    } else if (has_degraded) {
        hc->overall_status = HEALTH_STATUS_DEGRADED;
    } else {
        hc->overall_status = HEALTH_STATUS_UP;
    }

    hc->is_live = (hc->overall_status != HEALTH_STATUS_DOWN);
}

static void *health_check_thread(void *arg)
{
    health_check_ctx_t *hc = (health_check_ctx_t *)arg;
    int i;

    printf("[HEALTH] Health check thread started (interval=%ds)\n",
           hc->check_interval);

    while (hc->running) {
        struct timespec ts;
        ts.tv_sec = hc->check_interval;
        ts.tv_nsec = 0;
        nanosleep(&ts, NULL);

        if (!hc->running) {
            break;
        }

        pthread_mutex_lock(&hc->lock);

        for (i = 0; i < hc->component_count; i++) {
            health_check_component(&hc->components[i]);
        }

        health_update_overall(hc);

        pthread_mutex_unlock(&hc->lock);
    }

    printf("[HEALTH] Health check thread stopped\n");
    return NULL;
}

/* Forward declarations */
int health_check_register(const char *name, health_check_fn check_fn,
                          void *ctx, int critical);
void health_check_stop(void);

/* ===========================================================================
 * Built-in Health Checks
 * ===========================================================================
 */

static int health_check_hypervisor_core(void *ctx, char *message, int msg_size)
{
    (void)ctx;
    /* Placeholder: would check hypervisor core subsystem status */
    strncpy(message, "hypervisor core operational", msg_size - 1);
    return 0;
}

static int health_check_pqc_subsystem(void *ctx, char *message, int msg_size)
{
    (void)ctx;
    /* Placeholder: would check PQC crypto subsystem */
    strncpy(message, "PQC subsystem initialized", msg_size - 1);
    return 0;
}

static int health_check_quac100(void *ctx, char *message, int msg_size)
{
    (void)ctx;
    /* Placeholder: would check QUAC100 hardware accelerator status */
    strncpy(message, "QUAC100 not present (software fallback active)",
            msg_size - 1);
    return 0;  /* Not critical if not present */
}

static int health_check_storage(void *ctx, char *message, int msg_size)
{
    (void)ctx;
    /* Placeholder: would check storage backend health */
    strncpy(message, "storage subsystem operational", msg_size - 1);
    return 0;
}

static int health_check_network(void *ctx, char *message, int msg_size)
{
    (void)ctx;
    /* Placeholder: would check network subsystem */
    strncpy(message, "network subsystem operational", msg_size - 1);
    return 0;
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

int health_check_init(int check_interval)
{
    if (g_health) {
        return -EINVAL;
    }

    g_health = calloc(1, sizeof(health_check_ctx_t));
    if (!g_health) {
        return -ENOMEM;
    }

    g_health->check_interval = check_interval > 0
                               ? check_interval
                               : HEALTH_CHECK_INTERVAL;
    g_health->start_time = time(NULL);
    g_health->overall_status = HEALTH_STATUS_UNKNOWN;
    g_health->is_live = 1;
    g_health->is_ready = 0;

    if (pthread_mutex_init(&g_health->lock, NULL) != 0) {
        free(g_health);
        g_health = NULL;
        return -ENOMEM;
    }

    /* Register built-in health checks */
    health_check_register("hypervisor_core", health_check_hypervisor_core,
                          NULL, 1);
    health_check_register("pqc_subsystem", health_check_pqc_subsystem,
                          NULL, 1);
    health_check_register("quac100", health_check_quac100, NULL, 0);
    health_check_register("storage", health_check_storage, NULL, 1);
    health_check_register("network", health_check_network, NULL, 0);

    g_health->initialized = 1;

    printf("[HEALTH] Health check system initialized (%d components)\n",
           g_health->component_count);
    return 0;
}

int health_check_start(void)
{
    if (!g_health || !g_health->initialized) {
        return -EINVAL;
    }
    if (g_health->running) {
        return 0;
    }

    g_health->running = 1;

    if (pthread_create(&g_health->check_thread, NULL,
                       health_check_thread, g_health) != 0) {
        g_health->running = 0;
        return -errno;
    }

    /* Mark as ready after starting checks */
    g_health->is_ready = 1;

    return 0;
}

void health_check_stop(void)
{
    if (!g_health || !g_health->running) {
        return;
    }

    g_health->running = 0;
    pthread_join(g_health->check_thread, NULL);
    g_health->is_ready = 0;
}

void health_check_shutdown(void)
{
    if (!g_health) {
        return;
    }

    health_check_stop();
    pthread_mutex_destroy(&g_health->lock);

    printf("[HEALTH] Health check system shut down\n");

    free(g_health);
    g_health = NULL;
}

int health_check_register(const char *name, health_check_fn check_fn,
                          void *ctx, int critical)
{
    health_component_t *comp;

    if (!g_health || !name || !check_fn) {
        return -EINVAL;
    }

    pthread_mutex_lock(&g_health->lock);

    if (g_health->component_count >= HEALTH_MAX_COMPONENTS) {
        pthread_mutex_unlock(&g_health->lock);
        return -ENOMEM;
    }

    comp = &g_health->components[g_health->component_count];
    memset(comp, 0, sizeof(health_component_t));
    strncpy(comp->name, name, HEALTH_COMPONENT_NAME_MAX - 1);
    comp->check_fn = check_fn;
    comp->check_ctx = ctx;
    comp->critical = critical;
    comp->status = HEALTH_STATUS_UNKNOWN;
    strncpy(comp->message, "not yet checked", HEALTH_MESSAGE_MAX - 1);
    comp->active = 1;

    g_health->component_count++;

    pthread_mutex_unlock(&g_health->lock);
    return 0;
}

int health_check_unregister(const char *name)
{
    int i;

    if (!g_health || !name) {
        return -EINVAL;
    }

    pthread_mutex_lock(&g_health->lock);

    for (i = 0; i < g_health->component_count; i++) {
        if (strcmp(g_health->components[i].name, name) == 0) {
            g_health->components[i].active = 0;
            pthread_mutex_unlock(&g_health->lock);
            return 0;
        }
    }

    pthread_mutex_unlock(&g_health->lock);
    return -ENOENT;
}

health_status_t health_check_get_status(void)
{
    if (!g_health) {
        return HEALTH_STATUS_UNKNOWN;
    }
    return g_health->overall_status;
}

int health_check_is_live(void)
{
    if (!g_health) {
        return 0;
    }
    return g_health->is_live;
}

int health_check_is_ready(void)
{
    if (!g_health) {
        return 0;
    }
    return g_health->is_ready;
}

/* ===========================================================================
 * JSON Response Formatting
 * ===========================================================================
 */

char *health_check_render_json(int *out_len)
{
    char *buf;
    int len = 0;
    int capacity = 4096;
    int i;

    if (!g_health) {
        return NULL;
    }

    buf = calloc(1, capacity);
    if (!buf) {
        return NULL;
    }

    pthread_mutex_lock(&g_health->lock);

    len += snprintf(buf + len, capacity - len,
                    "{\n"
                    "  \"status\": \"%s\",\n"
                    "  \"uptime\": %ld,\n"
                    "  \"components\": [\n",
                    health_status_names[g_health->overall_status],
                    (long)(time(NULL) - g_health->start_time));

    for (i = 0; i < g_health->component_count; i++) {
        health_component_t *comp = &g_health->components[i];
        if (!comp->active) {
            continue;
        }

        if (i > 0 && len > 0 && buf[len - 1] != '\n') {
            /* Check if we need a comma */
        }

        len += snprintf(buf + len, capacity - len,
                        "    {\n"
                        "      \"name\": \"%s\",\n"
                        "      \"status\": \"%s\",\n"
                        "      \"message\": \"%s\",\n"
                        "      \"critical\": %s,\n"
                        "      \"checks\": %d,\n"
                        "      \"failures\": %d,\n"
                        "      \"last_check\": %ld\n"
                        "    }%s\n",
                        comp->name,
                        health_status_names[comp->status],
                        comp->message,
                        comp->critical ? "true" : "false",
                        comp->check_count,
                        comp->failure_count,
                        (long)comp->last_check,
                        (i < g_health->component_count - 1) ? "," : "");
    }

    len += snprintf(buf + len, capacity - len,
                    "  ]\n"
                    "}\n");

    pthread_mutex_unlock(&g_health->lock);

    if (out_len) {
        *out_len = len;
    }

    return buf;
}

int health_handle_request(const char *path, char **response_body,
                          int *response_len, int *http_status)
{
    if (!g_health) {
        return -EINVAL;
    }

    if (strcmp(path, "/health") == 0 || strcmp(path, "/api/v1/health") == 0) {
        *response_body = health_check_render_json(response_len);
        if (!*response_body) {
            *http_status = 500;
            return -ENOMEM;
        }
        *http_status = (g_health->overall_status == HEALTH_STATUS_UP) ? 200
                     : (g_health->overall_status == HEALTH_STATUS_DEGRADED)
                       ? 200 : 503;
        return 0;
    }

    if (strcmp(path, "/health/live") == 0 ||
        strcmp(path, "/healthz") == 0) {
        if (g_health->is_live) {
            *response_body = strdup("{\"status\": \"UP\"}\n");
            *http_status = 200;
        } else {
            *response_body = strdup("{\"status\": \"DOWN\"}\n");
            *http_status = 503;
        }
        *response_len = (int)strlen(*response_body);
        return 0;
    }

    if (strcmp(path, "/health/ready") == 0 ||
        strcmp(path, "/readyz") == 0) {
        if (g_health->is_ready) {
            *response_body = strdup("{\"status\": \"READY\"}\n");
            *http_status = 200;
        } else {
            *response_body = strdup("{\"status\": \"NOT_READY\"}\n");
            *http_status = 503;
        }
        *response_len = (int)strlen(*response_body);
        return 0;
    }

    *http_status = 404;
    return -ENOENT;
}
