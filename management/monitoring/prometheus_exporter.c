/* ===========================================================================
 * QuantaVirt Hypervisor - Prometheus Metrics Exporter
 * File: management/monitoring/prometheus_exporter.c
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
#include <stdarg.h>
#include <pthread.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define PROM_BUFFER_INIT_SIZE       (64 * 1024)
#define PROM_BUFFER_MAX_SIZE        (4 * 1024 * 1024)
#define PROM_MAX_METRIC_LINE        1024
#define PROM_HISTOGRAM_BUCKETS      12

#define METRICS_NAME_MAX            128
#define METRICS_LABEL_MAX           256
#define METRICS_HELP_MAX            256
#define METRICS_MAX_METRICS         512

/* Metric types (must match metrics_collector.c) */
#define METRIC_COUNTER      0
#define METRIC_GAUGE        1
#define METRIC_HISTOGRAM    2

/* ===========================================================================
 * Types
 * ===========================================================================
 */

typedef struct {
    double  boundaries[PROM_HISTOGRAM_BUCKETS];
    int64_t counts[PROM_HISTOGRAM_BUCKETS + 1];
    double  sum;
    int64_t count;
} histogram_data_t;

typedef struct {
    char            name[METRICS_NAME_MAX];
    char            help[METRICS_HELP_MAX];
    char            labels[METRICS_LABEL_MAX];
    int             type;
    union {
        double          gauge_val;
        int64_t         counter_val;
        histogram_data_t histogram;
    };
    time_t          last_updated;
} metric_t;

typedef struct {
    char   *buf;
    int     len;
    int     capacity;
} prom_buffer_t;

typedef struct {
    int                 initialized;
    pthread_mutex_t     lock;
    uint64_t            requests_served;
    uint64_t            errors;
} prometheus_exporter_t;

/* ===========================================================================
 * Global State
 * ===========================================================================
 */

static prometheus_exporter_t *g_exporter = NULL;

/* External metrics collector interface */
extern int metrics_collector_get_all(metric_t *out, int max_count,
                                     int *out_count);
extern int metrics_collector_get_metric_count(void);

/* ===========================================================================
 * Buffer Helpers
 * ===========================================================================
 */

static int prom_buffer_init(prom_buffer_t *buf)
{
    memset(buf, 0, sizeof(prom_buffer_t));
    buf->capacity = PROM_BUFFER_INIT_SIZE;
    buf->buf = calloc(1, buf->capacity);
    if (!buf->buf) {
        return -ENOMEM;
    }
    return 0;
}

static void prom_buffer_free(prom_buffer_t *buf)
{
    free(buf->buf);
    memset(buf, 0, sizeof(prom_buffer_t));
}

static int prom_buffer_ensure(prom_buffer_t *buf, int needed)
{
    if (buf->len + needed >= buf->capacity) {
        int new_cap = buf->capacity * 2;
        char *new_buf;

        while (new_cap < buf->len + needed + 1) {
            new_cap *= 2;
        }
        if (new_cap > PROM_BUFFER_MAX_SIZE) {
            return -ENOMEM;
        }
        new_buf = realloc(buf->buf, new_cap);
        if (!new_buf) {
            return -ENOMEM;
        }
        buf->buf = new_buf;
        buf->capacity = new_cap;
    }
    return 0;
}

static int prom_buffer_append(prom_buffer_t *buf, const char *str)
{
    int len = (int)strlen(str);
    if (prom_buffer_ensure(buf, len) < 0) {
        return -ENOMEM;
    }
    memcpy(buf->buf + buf->len, str, len);
    buf->len += len;
    buf->buf[buf->len] = '\0';
    return 0;
}

static int prom_buffer_appendf(prom_buffer_t *buf, const char *fmt, ...)
{
    va_list args;
    char line[PROM_MAX_METRIC_LINE];
    int len;

    va_start(args, fmt);
    len = vsnprintf(line, sizeof(line), fmt, args);
    va_end(args);

    if (len <= 0) {
        return -EINVAL;
    }

    return prom_buffer_append(buf, line);
}

/* ===========================================================================
 * Metric Type Strings
 * ===========================================================================
 */

static const char *prom_type_string(int type)
{
    switch (type) {
    case METRIC_COUNTER:   return "counter";
    case METRIC_GAUGE:     return "gauge";
    case METRIC_HISTOGRAM: return "histogram";
    default:               return "untyped";
    }
}

/* ===========================================================================
 * Metric Formatting
 * ===========================================================================
 */

static int prom_format_metric_header(prom_buffer_t *buf, const metric_t *m,
                                     const char *seen_names[], int *seen_count)
{
    int i;

    /* Check if we already emitted the HELP/TYPE for this metric name */
    for (i = 0; i < *seen_count; i++) {
        if (strcmp(seen_names[i], m->name) == 0) {
            return 0; /* Already emitted */
        }
    }

    if (*seen_count < METRICS_MAX_METRICS) {
        seen_names[*seen_count] = m->name;
        (*seen_count)++;
    }

    /* HELP line */
    if (m->help[0]) {
        prom_buffer_appendf(buf, "# HELP %s %s\n", m->name, m->help);
    }

    /* TYPE line */
    prom_buffer_appendf(buf, "# TYPE %s %s\n", m->name,
                        prom_type_string(m->type));

    return 0;
}

static int prom_format_counter(prom_buffer_t *buf, const metric_t *m)
{
    if (m->labels[0]) {
        prom_buffer_appendf(buf, "%s{%s} %ld\n",
                            m->name, m->labels, (long)m->counter_val);
    } else {
        prom_buffer_appendf(buf, "%s %ld\n",
                            m->name, (long)m->counter_val);
    }
    return 0;
}

static int prom_format_gauge(prom_buffer_t *buf, const metric_t *m)
{
    if (m->gauge_val == (int64_t)m->gauge_val) {
        if (m->labels[0]) {
            prom_buffer_appendf(buf, "%s{%s} %ld\n",
                                m->name, m->labels, (long)m->gauge_val);
        } else {
            prom_buffer_appendf(buf, "%s %ld\n",
                                m->name, (long)m->gauge_val);
        }
    } else {
        if (m->labels[0]) {
            prom_buffer_appendf(buf, "%s{%s} %.6f\n",
                                m->name, m->labels, m->gauge_val);
        } else {
            prom_buffer_appendf(buf, "%s %.6f\n", m->name, m->gauge_val);
        }
    }
    return 0;
}

static int prom_format_histogram(prom_buffer_t *buf, const metric_t *m)
{
    int i;
    int64_t cumulative = 0;
    const histogram_data_t *h = &m->histogram;

    for (i = 0; i < PROM_HISTOGRAM_BUCKETS; i++) {
        cumulative += h->counts[i];
        if (m->labels[0]) {
            prom_buffer_appendf(buf,
                                "%s_bucket{%s,le=\"%.3f\"} %ld\n",
                                m->name, m->labels,
                                h->boundaries[i], (long)cumulative);
        } else {
            prom_buffer_appendf(buf,
                                "%s_bucket{le=\"%.3f\"} %ld\n",
                                m->name,
                                h->boundaries[i], (long)cumulative);
        }
    }

    /* +Inf bucket */
    cumulative += h->counts[PROM_HISTOGRAM_BUCKETS];
    if (m->labels[0]) {
        prom_buffer_appendf(buf, "%s_bucket{%s,le=\"+Inf\"} %ld\n",
                            m->name, m->labels, (long)cumulative);
        prom_buffer_appendf(buf, "%s_sum{%s} %.6f\n",
                            m->name, m->labels, h->sum);
        prom_buffer_appendf(buf, "%s_count{%s} %ld\n",
                            m->name, m->labels, (long)h->count);
    } else {
        prom_buffer_appendf(buf, "%s_bucket{le=\"+Inf\"} %ld\n",
                            m->name, (long)cumulative);
        prom_buffer_appendf(buf, "%s_sum %.6f\n", m->name, h->sum);
        prom_buffer_appendf(buf, "%s_count %ld\n", m->name, (long)h->count);
    }

    return 0;
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

int prometheus_exporter_init(void)
{
    if (g_exporter) {
        return -EINVAL;
    }

    g_exporter = calloc(1, sizeof(prometheus_exporter_t));
    if (!g_exporter) {
        return -ENOMEM;
    }

    if (pthread_mutex_init(&g_exporter->lock, NULL) != 0) {
        free(g_exporter);
        g_exporter = NULL;
        return -ENOMEM;
    }

    g_exporter->initialized = 1;

    printf("[PROMETHEUS] Prometheus exporter initialized\n");
    return 0;
}

void prometheus_exporter_shutdown(void)
{
    if (!g_exporter) {
        return;
    }

    pthread_mutex_destroy(&g_exporter->lock);

    printf("[PROMETHEUS] Exporter shut down (served=%lu requests)\n",
           (unsigned long)g_exporter->requests_served);

    free(g_exporter);
    g_exporter = NULL;
}

char *prometheus_exporter_render(int *out_len)
{
    prom_buffer_t buf;
    metric_t *metrics = NULL;
    int metric_count = 0;
    const char *seen_names[METRICS_MAX_METRICS];
    int seen_count = 0;
    int i, ret;

    if (!g_exporter || !g_exporter->initialized) {
        return NULL;
    }

    if (prom_buffer_init(&buf) < 0) {
        return NULL;
    }

    /* Get all metrics from collector */
    metrics = calloc(METRICS_MAX_METRICS, sizeof(metric_t));
    if (!metrics) {
        prom_buffer_free(&buf);
        return NULL;
    }

    ret = metrics_collector_get_all(metrics, METRICS_MAX_METRICS,
                                    &metric_count);
    if (ret < 0) {
        free(metrics);
        prom_buffer_free(&buf);
        return NULL;
    }

    /* Format each metric */
    for (i = 0; i < metric_count; i++) {
        metric_t *m = &metrics[i];

        prom_format_metric_header(&buf, m, seen_names, &seen_count);

        switch (m->type) {
        case METRIC_COUNTER:
            prom_format_counter(&buf, m);
            break;
        case METRIC_GAUGE:
            prom_format_gauge(&buf, m);
            break;
        case METRIC_HISTOGRAM:
            prom_format_histogram(&buf, m);
            break;
        }
    }

    free(metrics);

    pthread_mutex_lock(&g_exporter->lock);
    g_exporter->requests_served++;
    pthread_mutex_unlock(&g_exporter->lock);

    if (out_len) {
        *out_len = buf.len;
    }

    return buf.buf;
}

int prometheus_handle_metrics_request(const char *method, const char *path,
                                      char **response_body,
                                      int *response_len,
                                      const char **content_type)
{
    (void)method;
    (void)path;

    if (!g_exporter) {
        return -EINVAL;
    }

    *response_body = prometheus_exporter_render(response_len);
    if (!*response_body) {
        return -ENOMEM;
    }

    *content_type = "text/plain; version=0.0.4; charset=utf-8";
    return 0;
}
