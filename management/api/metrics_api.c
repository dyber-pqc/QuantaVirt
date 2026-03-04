/* ===========================================================================
 * QuantaVirt Hypervisor - Metrics Endpoint API
 * File: management/api/metrics_api.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stddef.h>
#include <errno.h>
#include <time.h>
#include <pthread.h>
#include <stdarg.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define METRICS_API_BUFFER_INIT     (64 * 1024)
#define METRICS_API_BUFFER_MAX      (4 * 1024 * 1024)
#define METRICS_API_LINE_MAX        1024
#define METRICS_API_MAX_FILTERS     32
#define METRICS_API_FILTER_MAX      128

#define METRICS_NAME_MAX            128
#define METRICS_LABEL_MAX           256
#define METRICS_HELP_MAX            256
#define METRICS_MAX_METRICS         512
#define METRICS_HISTOGRAM_BUCKETS   12

/* Metric types (must match metrics_collector.c) */
#define METRIC_COUNTER      0
#define METRIC_GAUGE        1
#define METRIC_HISTOGRAM    2

/* ===========================================================================
 * Types (mirroring metrics_collector.c for data access)
 * ===========================================================================
 */

typedef struct {
    double  boundaries[METRICS_HISTOGRAM_BUCKETS];
    int64_t counts[METRICS_HISTOGRAM_BUCKETS + 1];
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
} metrics_api_buffer_t;

typedef struct {
    int                 initialized;
    pthread_mutex_t     lock;
    uint64_t            requests_total;
    uint64_t            requests_prometheus;
    uint64_t            requests_json;
    uint64_t            errors;
    time_t              start_time;
} metrics_api_ctx_t;

/* JSON types from json_config.c */
typedef struct json_value json_value_t;

extern json_value_t *json_create_object(void);
extern json_value_t *json_create_array(void);
extern int           json_object_set_string(json_value_t *obj, const char *key,
                                            const char *val);
extern int           json_object_set_int(json_value_t *obj, const char *key,
                                         int val);
extern int           json_object_set_bool(json_value_t *obj, const char *key,
                                          int val);
extern int           json_object_set_number(json_value_t *obj, const char *key,
                                            double val);
extern int           json_object_set(json_value_t *obj, const char *key,
                                     json_value_t *val);
extern int           json_array_append(json_value_t *arr, json_value_t *val);
extern char         *json_serialize(const json_value_t *v, int pretty);
extern void          json_value_free(json_value_t *v);

/* External metrics collector interface */
extern int metrics_collector_get_all(metric_t *out, int max_count,
                                     int *out_count);
extern int metrics_collector_get_metric_count(void);

/* ===========================================================================
 * Global State
 * ===========================================================================
 */

static metrics_api_ctx_t *g_metrics_api = NULL;

static const char *metric_type_names[] = {
    "counter", "gauge", "histogram"
};

/* ===========================================================================
 * Buffer Helpers
 * ===========================================================================
 */

static int metrics_api_buf_init(metrics_api_buffer_t *buf)
{
    memset(buf, 0, sizeof(metrics_api_buffer_t));
    buf->capacity = METRICS_API_BUFFER_INIT;
    buf->buf = calloc(1, buf->capacity);
    if (!buf->buf) {
        return -ENOMEM;
    }
    return 0;
}

static void metrics_api_buf_free(metrics_api_buffer_t *buf)
{
    free(buf->buf);
    memset(buf, 0, sizeof(metrics_api_buffer_t));
}

static int metrics_api_buf_ensure(metrics_api_buffer_t *buf, int needed)
{
    if (buf->len + needed >= buf->capacity) {
        int new_cap = buf->capacity * 2;
        char *new_buf;

        while (new_cap < buf->len + needed + 1) {
            new_cap *= 2;
        }
        if (new_cap > METRICS_API_BUFFER_MAX) {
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

static int metrics_api_buf_append(metrics_api_buffer_t *buf, const char *str)
{
    int len = (int)strlen(str);
    if (metrics_api_buf_ensure(buf, len) < 0) {
        return -ENOMEM;
    }
    memcpy(buf->buf + buf->len, str, len);
    buf->len += len;
    buf->buf[buf->len] = '\0';
    return 0;
}

static int metrics_api_buf_appendf(metrics_api_buffer_t *buf,
                                    const char *fmt, ...)
{
    va_list args;
    char line[METRICS_API_LINE_MAX];
    int len;

    va_start(args, fmt);
    len = vsnprintf(line, sizeof(line), fmt, args);
    va_end(args);

    if (len <= 0) {
        return -EINVAL;
    }

    return metrics_api_buf_append(buf, line);
}

/* ===========================================================================
 * Internal: Prometheus Text Format Rendering
 * ===========================================================================
 */

static int metrics_api_render_prometheus(metric_t *metrics, int count,
                                          char **output, int *output_len)
{
    metrics_api_buffer_t buf;
    const char *seen_names[METRICS_MAX_METRICS];
    int seen_count = 0;
    int i, j;

    if (metrics_api_buf_init(&buf) < 0) {
        return -ENOMEM;
    }

    for (i = 0; i < count; i++) {
        metric_t *m = &metrics[i];
        int already_seen = 0;

        /* Deduplicate HELP/TYPE headers by metric name */
        for (j = 0; j < seen_count; j++) {
            if (strcmp(seen_names[j], m->name) == 0) {
                already_seen = 1;
                break;
            }
        }

        if (!already_seen && seen_count < METRICS_MAX_METRICS) {
            seen_names[seen_count++] = m->name;

            if (m->help[0]) {
                metrics_api_buf_appendf(&buf, "# HELP %s %s\n",
                                        m->name, m->help);
            }
            metrics_api_buf_appendf(&buf, "# TYPE %s %s\n",
                                    m->name, metric_type_names[m->type]);
        }

        /* Format the metric value */
        switch (m->type) {
        case METRIC_COUNTER:
            if (m->labels[0]) {
                metrics_api_buf_appendf(&buf, "%s{%s} %ld\n",
                                        m->name, m->labels,
                                        (long)m->counter_val);
            } else {
                metrics_api_buf_appendf(&buf, "%s %ld\n",
                                        m->name, (long)m->counter_val);
            }
            break;

        case METRIC_GAUGE:
            if (m->gauge_val == (int64_t)m->gauge_val) {
                if (m->labels[0]) {
                    metrics_api_buf_appendf(&buf, "%s{%s} %ld\n",
                                            m->name, m->labels,
                                            (long)m->gauge_val);
                } else {
                    metrics_api_buf_appendf(&buf, "%s %ld\n",
                                            m->name, (long)m->gauge_val);
                }
            } else {
                if (m->labels[0]) {
                    metrics_api_buf_appendf(&buf, "%s{%s} %.6f\n",
                                            m->name, m->labels,
                                            m->gauge_val);
                } else {
                    metrics_api_buf_appendf(&buf, "%s %.6f\n",
                                            m->name, m->gauge_val);
                }
            }
            break;

        case METRIC_HISTOGRAM: {
            int64_t cumulative = 0;
            const histogram_data_t *h = &m->histogram;

            for (j = 0; j < METRICS_HISTOGRAM_BUCKETS; j++) {
                cumulative += h->counts[j];
                if (m->labels[0]) {
                    metrics_api_buf_appendf(
                        &buf, "%s_bucket{%s,le=\"%.3f\"} %ld\n",
                        m->name, m->labels,
                        h->boundaries[j], (long)cumulative);
                } else {
                    metrics_api_buf_appendf(
                        &buf, "%s_bucket{le=\"%.3f\"} %ld\n",
                        m->name, h->boundaries[j], (long)cumulative);
                }
            }

            /* +Inf bucket */
            cumulative += h->counts[METRICS_HISTOGRAM_BUCKETS];
            if (m->labels[0]) {
                metrics_api_buf_appendf(
                    &buf, "%s_bucket{%s,le=\"+Inf\"} %ld\n",
                    m->name, m->labels, (long)cumulative);
                metrics_api_buf_appendf(&buf, "%s_sum{%s} %.6f\n",
                                        m->name, m->labels, h->sum);
                metrics_api_buf_appendf(&buf, "%s_count{%s} %ld\n",
                                        m->name, m->labels,
                                        (long)h->count);
            } else {
                metrics_api_buf_appendf(
                    &buf, "%s_bucket{le=\"+Inf\"} %ld\n",
                    m->name, (long)cumulative);
                metrics_api_buf_appendf(&buf, "%s_sum %.6f\n",
                                        m->name, h->sum);
                metrics_api_buf_appendf(&buf, "%s_count %ld\n",
                                        m->name, (long)h->count);
            }
            break;
        }
        }
    }

    *output = buf.buf;
    if (output_len) {
        *output_len = buf.len;
    }

    /* Don't free buf.buf - caller owns it now */
    return 0;
}

/* ===========================================================================
 * Internal: JSON Format Rendering
 * ===========================================================================
 */

static json_value_t *metric_to_json(const metric_t *m)
{
    json_value_t *obj = json_create_object();
    if (!obj) {
        return NULL;
    }

    json_object_set_string(obj, "name", m->name);
    json_object_set_string(obj, "type", metric_type_names[m->type]);

    if (m->help[0]) {
        json_object_set_string(obj, "help", m->help);
    }
    if (m->labels[0]) {
        json_object_set_string(obj, "labels", m->labels);
    }

    switch (m->type) {
    case METRIC_COUNTER:
        json_object_set_number(obj, "value", (double)m->counter_val);
        break;
    case METRIC_GAUGE:
        json_object_set_number(obj, "value", m->gauge_val);
        break;
    case METRIC_HISTOGRAM: {
        json_value_t *hist = json_create_object();
        json_value_t *buckets = json_create_array();
        int i;

        for (i = 0; i < METRICS_HISTOGRAM_BUCKETS; i++) {
            json_value_t *b = json_create_object();
            json_object_set_number(b, "le", m->histogram.boundaries[i]);
            json_object_set_number(b, "count",
                                   (double)m->histogram.counts[i]);
            json_array_append(buckets, b);
        }

        json_object_set(hist, "buckets", buckets);
        json_object_set_number(hist, "sum", m->histogram.sum);
        json_object_set_number(hist, "count", (double)m->histogram.count);
        json_object_set(obj, "histogram", hist);
        break;
    }
    }

    json_object_set_number(obj, "last_updated", (double)m->last_updated);

    return obj;
}

/* ===========================================================================
 * Internal: Metric Filtering
 * ===========================================================================
 */

static int metrics_api_matches_prefix(const char *name, const char *prefix)
{
    return strncmp(name, prefix, strlen(prefix)) == 0;
}

static int metrics_api_matches_filter(const metric_t *m,
                                       const char *name_filter,
                                       const char *type_filter,
                                       const char *label_filter)
{
    /* Name prefix filter */
    if (name_filter && name_filter[0]) {
        if (!metrics_api_matches_prefix(m->name, name_filter)) {
            return 0;
        }
    }

    /* Type filter */
    if (type_filter && type_filter[0]) {
        if (strcmp(metric_type_names[m->type], type_filter) != 0) {
            return 0;
        }
    }

    /* Label substring filter */
    if (label_filter && label_filter[0]) {
        if (!strstr(m->labels, label_filter)) {
            return 0;
        }
    }

    return 1;
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

int metrics_api_init(void)
{
    if (g_metrics_api) {
        return -EINVAL;
    }

    g_metrics_api = calloc(1, sizeof(metrics_api_ctx_t));
    if (!g_metrics_api) {
        return -ENOMEM;
    }

    if (pthread_mutex_init(&g_metrics_api->lock, NULL) != 0) {
        free(g_metrics_api);
        g_metrics_api = NULL;
        return -ENOMEM;
    }

    g_metrics_api->start_time = time(NULL);
    g_metrics_api->initialized = 1;

    printf("[METRICS_API] Metrics API initialized\n");
    return 0;
}

void metrics_api_shutdown(void)
{
    if (!g_metrics_api) {
        return;
    }

    pthread_mutex_destroy(&g_metrics_api->lock);

    printf("[METRICS_API] Metrics API shut down (total=%lu, prom=%lu, "
           "json=%lu, errors=%lu)\n",
           (unsigned long)g_metrics_api->requests_total,
           (unsigned long)g_metrics_api->requests_prometheus,
           (unsigned long)g_metrics_api->requests_json,
           (unsigned long)g_metrics_api->errors);

    free(g_metrics_api);
    g_metrics_api = NULL;
}

int metrics_api_get_prometheus(const char *name_filter,
                                char **response_body,
                                int *response_len,
                                const char **content_type)
{
    metric_t *all_metrics = NULL;
    metric_t *filtered = NULL;
    int total_count = 0;
    int filtered_count = 0;
    int i, ret;

    if (!g_metrics_api || !response_body) {
        return -EINVAL;
    }

    /* Fetch all metrics from collector */
    all_metrics = calloc(METRICS_MAX_METRICS, sizeof(metric_t));
    if (!all_metrics) {
        return -ENOMEM;
    }

    ret = metrics_collector_get_all(all_metrics, METRICS_MAX_METRICS,
                                    &total_count);
    if (ret < 0) {
        free(all_metrics);
        g_metrics_api->errors++;
        return ret;
    }

    /* Apply name prefix filter if provided */
    if (name_filter && name_filter[0]) {
        filtered = calloc(METRICS_MAX_METRICS, sizeof(metric_t));
        if (!filtered) {
            free(all_metrics);
            return -ENOMEM;
        }

        for (i = 0; i < total_count; i++) {
            if (metrics_api_matches_prefix(all_metrics[i].name,
                                            name_filter)) {
                memcpy(&filtered[filtered_count], &all_metrics[i],
                       sizeof(metric_t));
                filtered_count++;
            }
        }

        ret = metrics_api_render_prometheus(filtered, filtered_count,
                                             response_body, response_len);
        free(filtered);
    } else {
        ret = metrics_api_render_prometheus(all_metrics, total_count,
                                             response_body, response_len);
    }

    free(all_metrics);

    if (ret < 0) {
        g_metrics_api->errors++;
        return ret;
    }

    if (content_type) {
        *content_type = "text/plain; version=0.0.4; charset=utf-8";
    }

    pthread_mutex_lock(&g_metrics_api->lock);
    g_metrics_api->requests_total++;
    g_metrics_api->requests_prometheus++;
    pthread_mutex_unlock(&g_metrics_api->lock);

    return 0;
}

int metrics_api_get_json(const char *name_filter, const char *type_filter,
                          const char *label_filter, char **response)
{
    metric_t *all_metrics = NULL;
    int total_count = 0;
    int matched = 0;
    int i, ret;
    json_value_t *root;
    json_value_t *arr;

    if (!g_metrics_api || !response) {
        return -EINVAL;
    }

    all_metrics = calloc(METRICS_MAX_METRICS, sizeof(metric_t));
    if (!all_metrics) {
        return -ENOMEM;
    }

    ret = metrics_collector_get_all(all_metrics, METRICS_MAX_METRICS,
                                    &total_count);
    if (ret < 0) {
        free(all_metrics);
        g_metrics_api->errors++;
        return ret;
    }

    root = json_create_object();
    arr = json_create_array();

    for (i = 0; i < total_count; i++) {
        if (!metrics_api_matches_filter(&all_metrics[i], name_filter,
                                         type_filter, label_filter)) {
            continue;
        }

        json_array_append(arr, metric_to_json(&all_metrics[i]));
        matched++;
    }

    free(all_metrics);

    json_object_set(root, "metrics", arr);
    json_object_set_int(root, "total", matched);
    json_object_set_number(root, "timestamp", (double)time(NULL));

    *response = json_serialize(root, 1);
    json_value_free(root);

    pthread_mutex_lock(&g_metrics_api->lock);
    g_metrics_api->requests_total++;
    g_metrics_api->requests_json++;
    pthread_mutex_unlock(&g_metrics_api->lock);

    return 0;
}

int metrics_api_get_vm_metrics(uint32_t vm_id, char **response)
{
    metric_t *all_metrics = NULL;
    int total_count = 0;
    int matched = 0;
    int i, ret;
    json_value_t *root;
    json_value_t *arr;
    char vm_label[64];

    if (!g_metrics_api || !response) {
        return -EINVAL;
    }

    snprintf(vm_label, sizeof(vm_label), "vm_id=\"%u\"", vm_id);

    all_metrics = calloc(METRICS_MAX_METRICS, sizeof(metric_t));
    if (!all_metrics) {
        return -ENOMEM;
    }

    ret = metrics_collector_get_all(all_metrics, METRICS_MAX_METRICS,
                                    &total_count);
    if (ret < 0) {
        free(all_metrics);
        g_metrics_api->errors++;
        return ret;
    }

    root = json_create_object();
    arr = json_create_array();

    for (i = 0; i < total_count; i++) {
        if (!strstr(all_metrics[i].labels, vm_label)) {
            continue;
        }

        json_array_append(arr, metric_to_json(&all_metrics[i]));
        matched++;
    }

    free(all_metrics);

    if (matched == 0) {
        json_value_free(root);
        /* Still valid - VM might exist but have no metrics yet */
        root = json_create_object();
        arr = json_create_array();
        json_object_set(root, "metrics", arr);
        json_object_set_int(root, "vm_id", (int)vm_id);
        json_object_set_int(root, "total", 0);
        json_object_set_string(root, "message", "no metrics available");
        *response = json_serialize(root, 1);
        json_value_free(root);
    } else {
        json_object_set(root, "metrics", arr);
        json_object_set_int(root, "vm_id", (int)vm_id);
        json_object_set_int(root, "total", matched);
        *response = json_serialize(root, 1);
        json_value_free(root);
    }

    pthread_mutex_lock(&g_metrics_api->lock);
    g_metrics_api->requests_total++;
    g_metrics_api->requests_json++;
    pthread_mutex_unlock(&g_metrics_api->lock);

    return 0;
}

int metrics_api_get_summary(char **response)
{
    metric_t *all_metrics = NULL;
    int total_count = 0;
    int i, ret;
    int counter_count = 0;
    int gauge_count = 0;
    int histogram_count = 0;
    json_value_t *root;
    json_value_t *type_counts;

    if (!g_metrics_api || !response) {
        return -EINVAL;
    }

    all_metrics = calloc(METRICS_MAX_METRICS, sizeof(metric_t));
    if (!all_metrics) {
        return -ENOMEM;
    }

    ret = metrics_collector_get_all(all_metrics, METRICS_MAX_METRICS,
                                    &total_count);
    if (ret < 0) {
        free(all_metrics);
        return ret;
    }

    /* Count by type */
    for (i = 0; i < total_count; i++) {
        switch (all_metrics[i].type) {
        case METRIC_COUNTER:   counter_count++;   break;
        case METRIC_GAUGE:     gauge_count++;     break;
        case METRIC_HISTOGRAM: histogram_count++; break;
        }
    }

    free(all_metrics);

    root = json_create_object();
    json_object_set_int(root, "total_metrics", total_count);

    type_counts = json_create_object();
    json_object_set_int(type_counts, "counter", counter_count);
    json_object_set_int(type_counts, "gauge", gauge_count);
    json_object_set_int(type_counts, "histogram", histogram_count);
    json_object_set(root, "by_type", type_counts);

    /* API stats */
    pthread_mutex_lock(&g_metrics_api->lock);
    json_object_set_number(root, "api_requests_total",
                           (double)g_metrics_api->requests_total);
    json_object_set_number(root, "api_requests_prometheus",
                           (double)g_metrics_api->requests_prometheus);
    json_object_set_number(root, "api_requests_json",
                           (double)g_metrics_api->requests_json);
    json_object_set_number(root, "api_errors",
                           (double)g_metrics_api->errors);
    json_object_set_number(root, "uptime_seconds",
                           (double)(time(NULL) - g_metrics_api->start_time));
    pthread_mutex_unlock(&g_metrics_api->lock);

    *response = json_serialize(root, 1);
    json_value_free(root);

    return 0;
}

int metrics_api_handle_request(const char *method, const char *path,
                                const char *query_string,
                                char **response_body,
                                int *response_len,
                                const char **content_type)
{
    (void)method;

    if (!g_metrics_api) {
        return -EINVAL;
    }

    /* Route: /metrics or /metrics/prometheus - Prometheus text format */
    if (strcmp(path, "/metrics") == 0 ||
        strcmp(path, "/metrics/prometheus") == 0) {
        const char *name_filter = NULL;

        /* Parse query string for ?name=prefix filter */
        if (query_string) {
            static char filter_buf[METRICS_API_FILTER_MAX];
            const char *p = strstr(query_string, "name=");
            if (p) {
                p += 5;
                int len = 0;
                while (p[len] && p[len] != '&' &&
                       len < METRICS_API_FILTER_MAX - 1) {
                    filter_buf[len] = p[len];
                    len++;
                }
                filter_buf[len] = '\0';
                name_filter = filter_buf;
            }
        }

        return metrics_api_get_prometheus(name_filter, response_body,
                                           response_len, content_type);
    }

    /* Route: /metrics/json - JSON format with optional filters */
    if (strcmp(path, "/metrics/json") == 0) {
        const char *name_filter = NULL;
        const char *type_filter = NULL;
        const char *label_filter = NULL;

        /* In production, would parse query_string for name, type, label
         * parameters. For now, pass through as unfiltered. */
        (void)query_string;

        if (metrics_api_get_json(name_filter, type_filter, label_filter,
                                  response_body) < 0) {
            return -ENOMEM;
        }
        if (response_len) {
            *response_len = (int)strlen(*response_body);
        }
        if (content_type) {
            *content_type = "application/json";
        }
        return 0;
    }

    /* Route: /metrics/summary - Summary of all metrics */
    if (strcmp(path, "/metrics/summary") == 0) {
        if (metrics_api_get_summary(response_body) < 0) {
            return -ENOMEM;
        }
        if (response_len) {
            *response_len = (int)strlen(*response_body);
        }
        if (content_type) {
            *content_type = "application/json";
        }
        return 0;
    }

    /* Route: /metrics/vm/<id> - Per-VM metrics */
    if (strncmp(path, "/metrics/vm/", 12) == 0) {
        uint32_t vm_id = (uint32_t)atoi(path + 12);
        if (vm_id == 0) {
            *response_body = strdup("{\"error\": \"invalid_vm_id\"}\n");
            if (response_len) {
                *response_len = (int)strlen(*response_body);
            }
            if (content_type) {
                *content_type = "application/json";
            }
            return -EINVAL;
        }

        if (metrics_api_get_vm_metrics(vm_id, response_body) < 0) {
            return -ENOMEM;
        }
        if (response_len) {
            *response_len = (int)strlen(*response_body);
        }
        if (content_type) {
            *content_type = "application/json";
        }
        return 0;
    }

    /* Unknown route */
    *response_body = strdup("{\"error\": \"not_found\", "
                            "\"routes\": [\"/metrics\", "
                            "\"/metrics/prometheus\", "
                            "\"/metrics/json\", "
                            "\"/metrics/summary\", "
                            "\"/metrics/vm/<id>\"]}\n");
    if (response_len) {
        *response_len = (int)strlen(*response_body);
    }
    if (content_type) {
        *content_type = "application/json";
    }
    return -ENOENT;
}
