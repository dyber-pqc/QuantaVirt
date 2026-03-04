/* ===========================================================================
 * QuantaVirt Hypervisor - System Metrics Collection
 * File: management/monitoring/metrics_collector.c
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

#define METRICS_MAX_VMS             256
#define METRICS_MAX_METRICS         512
#define METRICS_NAME_MAX            128
#define METRICS_LABEL_MAX           256
#define METRICS_HELP_MAX            256
#define METRICS_HISTOGRAM_BUCKETS   12
#define METRICS_COLLECTION_INTERVAL 10  /* seconds */

/* ===========================================================================
 * Types
 * ===========================================================================
 */

typedef enum {
    METRIC_COUNTER = 0,
    METRIC_GAUGE,
    METRIC_HISTOGRAM
} metric_type_t;

typedef struct {
    double  boundaries[METRICS_HISTOGRAM_BUCKETS];
    int64_t counts[METRICS_HISTOGRAM_BUCKETS + 1]; /* +1 for +Inf */
    double  sum;
    int64_t count;
} histogram_data_t;

typedef struct {
    char            name[METRICS_NAME_MAX];
    char            help[METRICS_HELP_MAX];
    char            labels[METRICS_LABEL_MAX];
    metric_type_t   type;
    union {
        double          gauge_val;
        int64_t         counter_val;
        histogram_data_t histogram;
    };
    time_t          last_updated;
} metric_t;

typedef struct {
    double      cpu_percent;
    double      cpu_user;
    double      cpu_system;
    uint64_t    memory_used_bytes;
    uint64_t    memory_total_bytes;
    double      memory_percent;
    uint64_t    disk_read_bytes;
    uint64_t    disk_write_bytes;
    uint64_t    disk_read_ops;
    uint64_t    disk_write_ops;
    uint64_t    net_rx_bytes;
    uint64_t    net_tx_bytes;
    uint64_t    net_rx_packets;
    uint64_t    net_tx_packets;
    uint64_t    net_rx_dropped;
    uint64_t    net_tx_dropped;
    int         vcpu_count;
    int         state;          /* 0=stopped, 1=running, 2=paused */
    time_t      uptime;
} vm_stats_t;

typedef struct {
    uint32_t    vm_id;
    char        vm_name[64];
    vm_stats_t  stats;
    int         active;
} vm_metrics_entry_t;

typedef struct {
    int                 initialized;
    metric_t            metrics[METRICS_MAX_METRICS];
    int                 metric_count;
    vm_metrics_entry_t  vms[METRICS_MAX_VMS];
    int                 vm_count;
    int                 collection_interval;
    pthread_mutex_t     lock;
    pthread_t           collector_thread;
    int                 running;
    time_t              start_time;
    uint64_t            collections;

    /* System-wide metrics */
    double              system_cpu_percent;
    uint64_t            system_memory_used;
    uint64_t            system_memory_total;
    uint64_t            total_vms_running;
    uint64_t            total_vcpus;
} metrics_collector_t;

/* ===========================================================================
 * Global State
 * ===========================================================================
 */

static metrics_collector_t *g_collector = NULL;

/* Default histogram bucket boundaries for latency (in seconds) */
static const double default_latency_buckets[METRICS_HISTOGRAM_BUCKETS] = {
    0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0
};

/* ===========================================================================
 * Internal Helpers
 * ===========================================================================
 */

static metric_t *metrics_find(metrics_collector_t *mc, const char *name,
                              const char *labels)
{
    int i;

    for (i = 0; i < mc->metric_count; i++) {
        if (strcmp(mc->metrics[i].name, name) == 0 &&
            strcmp(mc->metrics[i].labels, labels ? labels : "") == 0) {
            return &mc->metrics[i];
        }
    }
    return NULL;
}

static metric_t *metrics_register(metrics_collector_t *mc, const char *name,
                                  const char *help, const char *labels,
                                  metric_type_t type)
{
    metric_t *m;

    if (mc->metric_count >= METRICS_MAX_METRICS) {
        return NULL;
    }

    m = &mc->metrics[mc->metric_count];
    memset(m, 0, sizeof(metric_t));
    strncpy(m->name, name, METRICS_NAME_MAX - 1);
    if (help) {
        strncpy(m->help, help, METRICS_HELP_MAX - 1);
    }
    if (labels) {
        strncpy(m->labels, labels, METRICS_LABEL_MAX - 1);
    }
    m->type = type;
    m->last_updated = time(NULL);

    if (type == METRIC_HISTOGRAM) {
        memcpy(m->histogram.boundaries, default_latency_buckets,
               sizeof(default_latency_buckets));
    }

    mc->metric_count++;
    return m;
}

static metric_t *metrics_get_or_create(metrics_collector_t *mc,
                                       const char *name, const char *help,
                                       const char *labels, metric_type_t type)
{
    metric_t *m = metrics_find(mc, name, labels);
    if (m) {
        return m;
    }
    return metrics_register(mc, name, help, labels, type);
}

static void metrics_collect_vm(metrics_collector_t *mc,
                               vm_metrics_entry_t *entry)
{
    char labels[METRICS_LABEL_MAX];
    metric_t *m;

    snprintf(labels, sizeof(labels), "vm_id=\"%u\",vm_name=\"%s\"",
             entry->vm_id, entry->vm_name);

    /* CPU metrics */
    m = metrics_get_or_create(mc, "quantavirt_vm_cpu_percent",
                              "VM CPU utilization percentage",
                              labels, METRIC_GAUGE);
    if (m) {
        m->gauge_val = entry->stats.cpu_percent;
        m->last_updated = time(NULL);
    }

    m = metrics_get_or_create(mc, "quantavirt_vm_cpu_user_seconds_total",
                              "VM CPU time in user mode",
                              labels, METRIC_COUNTER);
    if (m) {
        m->counter_val = (int64_t)(entry->stats.cpu_user * 1000);
        m->last_updated = time(NULL);
    }

    /* Memory metrics */
    m = metrics_get_or_create(mc, "quantavirt_vm_memory_used_bytes",
                              "VM memory usage in bytes",
                              labels, METRIC_GAUGE);
    if (m) {
        m->gauge_val = (double)entry->stats.memory_used_bytes;
        m->last_updated = time(NULL);
    }

    m = metrics_get_or_create(mc, "quantavirt_vm_memory_total_bytes",
                              "VM total memory in bytes",
                              labels, METRIC_GAUGE);
    if (m) {
        m->gauge_val = (double)entry->stats.memory_total_bytes;
        m->last_updated = time(NULL);
    }

    /* Disk I/O metrics */
    m = metrics_get_or_create(mc, "quantavirt_vm_disk_read_bytes_total",
                              "VM disk read bytes",
                              labels, METRIC_COUNTER);
    if (m) {
        m->counter_val = (int64_t)entry->stats.disk_read_bytes;
        m->last_updated = time(NULL);
    }

    m = metrics_get_or_create(mc, "quantavirt_vm_disk_write_bytes_total",
                              "VM disk write bytes",
                              labels, METRIC_COUNTER);
    if (m) {
        m->counter_val = (int64_t)entry->stats.disk_write_bytes;
        m->last_updated = time(NULL);
    }

    m = metrics_get_or_create(mc, "quantavirt_vm_disk_read_ops_total",
                              "VM disk read operations",
                              labels, METRIC_COUNTER);
    if (m) {
        m->counter_val = (int64_t)entry->stats.disk_read_ops;
        m->last_updated = time(NULL);
    }

    m = metrics_get_or_create(mc, "quantavirt_vm_disk_write_ops_total",
                              "VM disk write operations",
                              labels, METRIC_COUNTER);
    if (m) {
        m->counter_val = (int64_t)entry->stats.disk_write_ops;
        m->last_updated = time(NULL);
    }

    /* Network metrics */
    m = metrics_get_or_create(mc, "quantavirt_vm_network_rx_bytes_total",
                              "VM network received bytes",
                              labels, METRIC_COUNTER);
    if (m) {
        m->counter_val = (int64_t)entry->stats.net_rx_bytes;
        m->last_updated = time(NULL);
    }

    m = metrics_get_or_create(mc, "quantavirt_vm_network_tx_bytes_total",
                              "VM network transmitted bytes",
                              labels, METRIC_COUNTER);
    if (m) {
        m->counter_val = (int64_t)entry->stats.net_tx_bytes;
        m->last_updated = time(NULL);
    }

    m = metrics_get_or_create(mc, "quantavirt_vm_network_rx_packets_total",
                              "VM network received packets",
                              labels, METRIC_COUNTER);
    if (m) {
        m->counter_val = (int64_t)entry->stats.net_rx_packets;
        m->last_updated = time(NULL);
    }

    m = metrics_get_or_create(mc, "quantavirt_vm_network_tx_packets_total",
                              "VM network transmitted packets",
                              labels, METRIC_COUNTER);
    if (m) {
        m->counter_val = (int64_t)entry->stats.net_tx_packets;
        m->last_updated = time(NULL);
    }

    /* VM state */
    m = metrics_get_or_create(mc, "quantavirt_vm_state",
                              "VM state (0=stopped, 1=running, 2=paused)",
                              labels, METRIC_GAUGE);
    if (m) {
        m->gauge_val = (double)entry->stats.state;
        m->last_updated = time(NULL);
    }

    m = metrics_get_or_create(mc, "quantavirt_vm_uptime_seconds",
                              "VM uptime in seconds",
                              labels, METRIC_GAUGE);
    if (m) {
        m->gauge_val = (double)entry->stats.uptime;
        m->last_updated = time(NULL);
    }
}

static void metrics_collect_system(metrics_collector_t *mc)
{
    metric_t *m;

    m = metrics_get_or_create(mc, "quantavirt_system_cpu_percent",
                              "System CPU utilization", "", METRIC_GAUGE);
    if (m) {
        m->gauge_val = mc->system_cpu_percent;
        m->last_updated = time(NULL);
    }

    m = metrics_get_or_create(mc, "quantavirt_system_memory_used_bytes",
                              "System memory used", "", METRIC_GAUGE);
    if (m) {
        m->gauge_val = (double)mc->system_memory_used;
        m->last_updated = time(NULL);
    }

    m = metrics_get_or_create(mc, "quantavirt_system_memory_total_bytes",
                              "System total memory", "", METRIC_GAUGE);
    if (m) {
        m->gauge_val = (double)mc->system_memory_total;
        m->last_updated = time(NULL);
    }

    m = metrics_get_or_create(mc, "quantavirt_vms_running",
                              "Number of running VMs", "", METRIC_GAUGE);
    if (m) {
        m->gauge_val = (double)mc->total_vms_running;
        m->last_updated = time(NULL);
    }

    m = metrics_get_or_create(mc, "quantavirt_vcpus_total",
                              "Total allocated vCPUs", "", METRIC_GAUGE);
    if (m) {
        m->gauge_val = (double)mc->total_vcpus;
        m->last_updated = time(NULL);
    }

    m = metrics_get_or_create(mc, "quantavirt_uptime_seconds",
                              "Hypervisor uptime in seconds", "",
                              METRIC_GAUGE);
    if (m) {
        m->gauge_val = (double)(time(NULL) - mc->start_time);
        m->last_updated = time(NULL);
    }

    m = metrics_get_or_create(mc, "quantavirt_collections_total",
                              "Total metric collections performed", "",
                              METRIC_COUNTER);
    if (m) {
        m->counter_val = (int64_t)mc->collections;
        m->last_updated = time(NULL);
    }
}

static void *metrics_collector_thread(void *arg)
{
    metrics_collector_t *mc = (metrics_collector_t *)arg;
    int i;

    printf("[METRICS] Collection thread started (interval=%ds)\n",
           mc->collection_interval);

    while (mc->running) {
        struct timespec ts;
        ts.tv_sec = mc->collection_interval;
        ts.tv_nsec = 0;
        nanosleep(&ts, NULL);

        if (!mc->running) {
            break;
        }

        pthread_mutex_lock(&mc->lock);

        /* Collect per-VM metrics */
        mc->total_vms_running = 0;
        mc->total_vcpus = 0;

        for (i = 0; i < mc->vm_count; i++) {
            if (!mc->vms[i].active) {
                continue;
            }
            metrics_collect_vm(mc, &mc->vms[i]);
            if (mc->vms[i].stats.state == 1) {
                mc->total_vms_running++;
                mc->total_vcpus += mc->vms[i].stats.vcpu_count;
            }
        }

        /* Collect system-wide metrics */
        metrics_collect_system(mc);

        mc->collections++;

        pthread_mutex_unlock(&mc->lock);
    }

    printf("[METRICS] Collection thread stopped\n");
    return NULL;
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

int metrics_collector_init(int collection_interval)
{
    if (g_collector) {
        return -EINVAL;
    }

    g_collector = calloc(1, sizeof(metrics_collector_t));
    if (!g_collector) {
        return -ENOMEM;
    }

    g_collector->collection_interval = collection_interval > 0
                                       ? collection_interval
                                       : METRICS_COLLECTION_INTERVAL;
    g_collector->start_time = time(NULL);

    if (pthread_mutex_init(&g_collector->lock, NULL) != 0) {
        free(g_collector);
        g_collector = NULL;
        return -ENOMEM;
    }

    g_collector->initialized = 1;

    printf("[METRICS] Metrics collector initialized (interval=%ds)\n",
           g_collector->collection_interval);
    return 0;
}

int metrics_collector_start(void)
{
    if (!g_collector || !g_collector->initialized) {
        return -EINVAL;
    }
    if (g_collector->running) {
        return 0;
    }

    g_collector->running = 1;

    if (pthread_create(&g_collector->collector_thread, NULL,
                       metrics_collector_thread, g_collector) != 0) {
        g_collector->running = 0;
        return -errno;
    }

    return 0;
}

void metrics_collector_stop(void)
{
    if (!g_collector || !g_collector->running) {
        return;
    }

    g_collector->running = 0;
    pthread_join(g_collector->collector_thread, NULL);
}

void metrics_collector_shutdown(void)
{
    if (!g_collector) {
        return;
    }

    metrics_collector_stop();
    pthread_mutex_destroy(&g_collector->lock);

    printf("[METRICS] Metrics collector shut down (collections=%lu)\n",
           (unsigned long)g_collector->collections);

    free(g_collector);
    g_collector = NULL;
}

int metrics_collector_register_vm(uint32_t vm_id, const char *name)
{
    int i;

    if (!g_collector) {
        return -EINVAL;
    }

    pthread_mutex_lock(&g_collector->lock);

    /* Check for existing */
    for (i = 0; i < g_collector->vm_count; i++) {
        if (g_collector->vms[i].vm_id == vm_id) {
            g_collector->vms[i].active = 1;
            strncpy(g_collector->vms[i].vm_name, name ? name : "",
                    sizeof(g_collector->vms[i].vm_name) - 1);
            pthread_mutex_unlock(&g_collector->lock);
            return 0;
        }
    }

    if (g_collector->vm_count >= METRICS_MAX_VMS) {
        pthread_mutex_unlock(&g_collector->lock);
        return -ENOMEM;
    }

    i = g_collector->vm_count;
    memset(&g_collector->vms[i], 0, sizeof(vm_metrics_entry_t));
    g_collector->vms[i].vm_id = vm_id;
    strncpy(g_collector->vms[i].vm_name, name ? name : "",
            sizeof(g_collector->vms[i].vm_name) - 1);
    g_collector->vms[i].active = 1;
    g_collector->vm_count++;

    pthread_mutex_unlock(&g_collector->lock);
    return 0;
}

int metrics_collector_unregister_vm(uint32_t vm_id)
{
    int i;

    if (!g_collector) {
        return -EINVAL;
    }

    pthread_mutex_lock(&g_collector->lock);

    for (i = 0; i < g_collector->vm_count; i++) {
        if (g_collector->vms[i].vm_id == vm_id) {
            g_collector->vms[i].active = 0;
            pthread_mutex_unlock(&g_collector->lock);
            return 0;
        }
    }

    pthread_mutex_unlock(&g_collector->lock);
    return -ENOENT;
}

int metrics_collector_update_vm(uint32_t vm_id, const vm_stats_t *stats)
{
    int i;

    if (!g_collector || !stats) {
        return -EINVAL;
    }

    pthread_mutex_lock(&g_collector->lock);

    for (i = 0; i < g_collector->vm_count; i++) {
        if (g_collector->vms[i].vm_id == vm_id && g_collector->vms[i].active) {
            memcpy(&g_collector->vms[i].stats, stats, sizeof(vm_stats_t));
            pthread_mutex_unlock(&g_collector->lock);
            return 0;
        }
    }

    pthread_mutex_unlock(&g_collector->lock);
    return -ENOENT;
}

void metrics_collector_set_gauge(const char *name, const char *help,
                                 const char *labels, double value)
{
    metric_t *m;

    if (!g_collector) {
        return;
    }

    pthread_mutex_lock(&g_collector->lock);
    m = metrics_get_or_create(g_collector, name, help, labels, METRIC_GAUGE);
    if (m) {
        m->gauge_val = value;
        m->last_updated = time(NULL);
    }
    pthread_mutex_unlock(&g_collector->lock);
}

void metrics_collector_inc_counter(const char *name, const char *help,
                                   const char *labels, int64_t delta)
{
    metric_t *m;

    if (!g_collector) {
        return;
    }

    pthread_mutex_lock(&g_collector->lock);
    m = metrics_get_or_create(g_collector, name, help, labels, METRIC_COUNTER);
    if (m) {
        m->counter_val += delta;
        m->last_updated = time(NULL);
    }
    pthread_mutex_unlock(&g_collector->lock);
}

void metrics_collector_observe_histogram(const char *name, const char *help,
                                         const char *labels, double value)
{
    metric_t *m;
    int i;

    if (!g_collector) {
        return;
    }

    pthread_mutex_lock(&g_collector->lock);
    m = metrics_get_or_create(g_collector, name, help, labels,
                              METRIC_HISTOGRAM);
    if (m) {
        for (i = 0; i < METRICS_HISTOGRAM_BUCKETS; i++) {
            if (value <= m->histogram.boundaries[i]) {
                m->histogram.counts[i]++;
            }
        }
        m->histogram.counts[METRICS_HISTOGRAM_BUCKETS]++; /* +Inf */
        m->histogram.sum += value;
        m->histogram.count++;
        m->last_updated = time(NULL);
    }
    pthread_mutex_unlock(&g_collector->lock);
}

int metrics_collector_get_all(metric_t *out, int max_count, int *out_count)
{
    int count;

    if (!g_collector || !out || !out_count) {
        return -EINVAL;
    }

    pthread_mutex_lock(&g_collector->lock);

    count = g_collector->metric_count;
    if (count > max_count) {
        count = max_count;
    }

    memcpy(out, g_collector->metrics, count * sizeof(metric_t));
    *out_count = count;

    pthread_mutex_unlock(&g_collector->lock);
    return 0;
}

int metrics_collector_get_metric_count(void)
{
    if (!g_collector) {
        return 0;
    }
    return g_collector->metric_count;
}
