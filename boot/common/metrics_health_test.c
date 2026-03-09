/* ===========================================================================
 * QuantaVirt Hypervisor - Health/Metrics Boot Test
 * File: boot/common/metrics_health_test.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Boot-environment tests for the metrics collector, health check, and
 * Prometheus exporter subsystems.  Exercises init, data recording, query,
 * JSON/Prometheus rendering, and shutdown — all synchronously (no threads).
 * ===========================================================================
 */

#include <boot/print.h>
#include <boot/metrics_test.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <time.h>

/* ===========================================================================
 * Type Definitions (must match metrics_collector.c / prometheus_exporter.c)
 * These types are file-local in the source modules, so we replicate the
 * layout here for get_all() interop.
 * ===========================================================================
 */

#define METRICS_MAX_METRICS         512
#define METRICS_NAME_MAX            128
#define METRICS_HELP_MAX            256
#define METRICS_LABEL_MAX           256
#define METRICS_HISTOGRAM_BUCKETS   12

typedef enum {
    METRIC_COUNTER = 0,
    METRIC_GAUGE,
    METRIC_HISTOGRAM
} metric_type_t;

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
    metric_type_t   type;
    union {
        double           gauge_val;
        int64_t          counter_val;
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
    int         state;
    time_t      uptime;
} vm_stats_t;

/* Health status enum (must match health_check.c) */
typedef enum {
    HEALTH_STATUS_UP = 0,
    HEALTH_STATUS_DEGRADED,
    HEALTH_STATUS_DOWN,
    HEALTH_STATUS_UNKNOWN
} health_status_t;

typedef int (*health_check_fn)(void *ctx, char *message, int msg_size);

/* ===========================================================================
 * Extern Declarations for Module Public APIs
 * (No public headers exist — these modules use file-local types)
 * ===========================================================================
 */

/* --- Metrics Collector --- */
extern int  metrics_collector_init(int collection_interval);
extern void metrics_collector_shutdown(void);
extern void metrics_collector_set_gauge(const char *name, const char *help,
                                        const char *labels, double value);
extern void metrics_collector_inc_counter(const char *name, const char *help,
                                          const char *labels, int64_t delta);
extern void metrics_collector_observe_histogram(const char *name,
                                                const char *help,
                                                const char *labels,
                                                double value);
extern int  metrics_collector_get_all(metric_t *out, int max_count,
                                      int *out_count);
extern int  metrics_collector_get_metric_count(void);
extern int  metrics_collector_register_vm(uint32_t vm_id, const char *name);
extern int  metrics_collector_unregister_vm(uint32_t vm_id);
extern int  metrics_collector_update_vm(uint32_t vm_id,
                                        const vm_stats_t *stats);

/* --- Prometheus Exporter --- */
extern int   prometheus_exporter_init(void);
extern void  prometheus_exporter_shutdown(void);
extern char *prometheus_exporter_render(int *out_len);

/* --- Health Check --- */
extern int              health_check_init(int check_interval);
extern void             health_check_shutdown(void);
extern int              health_check_register(const char *name,
                                              health_check_fn check_fn,
                                              void *ctx, int critical);
extern int              health_check_unregister(const char *name);
extern health_status_t  health_check_get_status(void);
extern int              health_check_is_live(void);
extern int              health_check_is_ready(void);
extern char            *health_check_render_json(int *out_len);

/* ===========================================================================
 * Test Helpers
 * ===========================================================================
 */

static int g_tests_passed;
static int g_tests_failed;

#define TEST_PASS(name) do {                                \
    kprintf("  [PASS] %s\n", (name));                       \
    g_tests_passed++;                                       \
} while (0)

#define TEST_FAIL(name, reason) do {                        \
    kprintf("  [FAIL] %s: %s\n", (name), (reason));        \
    g_tests_failed++;                                       \
} while (0)

#define TEST_CHECK(name, cond, reason) do {                 \
    if (cond) { TEST_PASS(name); }                          \
    else      { TEST_FAIL(name, reason); }                  \
} while (0)

extern void kfree(void *ptr);

/* Simple substring search — boot environment provides strstr via stubs */
extern char *strstr(const char *haystack, const char *needle);

/* ===========================================================================
 * Custom Health Check Callbacks (for testing)
 * ===========================================================================
 */

static int healthy_check(void *ctx, char *message, int msg_size)
{
    (void)ctx;
    strncpy(message, "test component OK", (size_t)(msg_size - 1));
    return 0;  /* 0 = UP */
}

static int degraded_check(void *ctx, char *message, int msg_size)
{
    (void)ctx;
    strncpy(message, "running slow", (size_t)(msg_size - 1));
    return 1;  /* >0 = DEGRADED */
}

static int failing_check(void *ctx, char *message, int msg_size)
{
    (void)ctx;
    strncpy(message, "component offline", (size_t)(msg_size - 1));
    return -1;  /* <0 = DOWN */
}

/* ===========================================================================
 * Test: Metrics Collector
 * ===========================================================================
 */

static void test_metrics_collector(void)
{
    int ret, count;
    metric_t buf[16];  /* small buffer for get_all */

    kprintf("\n--- Metrics Collector Tests ---\n");

    /* Test 1: Init */
    ret = metrics_collector_init(10);
    TEST_CHECK("metrics_init", ret == 0, "init returned non-zero");

    /* Test 2: Set gauge */
    metrics_collector_set_gauge("test_cpu_usage", "CPU usage percent",
                                "", 75.5);
    count = metrics_collector_get_metric_count();
    TEST_CHECK("set_gauge", count == 1, "expected metric_count == 1");

    /* Test 3: Increment counter */
    metrics_collector_inc_counter("test_requests_total",
                                  "Total HTTP requests", "", 1);
    metrics_collector_inc_counter("test_requests_total",
                                  "Total HTTP requests", "", 4);
    count = metrics_collector_get_metric_count();
    TEST_CHECK("inc_counter", count == 2, "expected metric_count == 2");

    /* Test 4: Observe histogram */
    metrics_collector_observe_histogram("test_latency_seconds",
                                        "Request latency", "", 0.042);
    metrics_collector_observe_histogram("test_latency_seconds",
                                        "Request latency", "", 0.150);
    count = metrics_collector_get_metric_count();
    TEST_CHECK("observe_histogram", count == 3, "expected metric_count == 3");

    /* Test 5: Get all metrics and verify values */
    {
        int out_count = 0;
        int gauge_ok = 0, counter_ok = 0, histo_ok = 0;

        memset(buf, 0, sizeof(buf));
        ret = metrics_collector_get_all(buf, 16, &out_count);
        if (ret != 0 || out_count != 3) {
            TEST_FAIL("get_all", "ret!=0 or count!=3");
        } else {
            int i;
            for (i = 0; i < out_count; i++) {
                if (strcmp(buf[i].name, "test_cpu_usage") == 0) {
                    /* Gauge should be 75.5 */
                    if (buf[i].type == METRIC_GAUGE &&
                        buf[i].gauge_val > 75.0 && buf[i].gauge_val < 76.0) {
                        gauge_ok = 1;
                    }
                } else if (strcmp(buf[i].name, "test_requests_total") == 0) {
                    /* Counter should be 1+4 = 5 */
                    if (buf[i].type == METRIC_COUNTER &&
                        buf[i].counter_val == 5) {
                        counter_ok = 1;
                    }
                } else if (strcmp(buf[i].name, "test_latency_seconds") == 0) {
                    /* Histogram: 2 observations, sum ~= 0.192 */
                    if (buf[i].type == METRIC_HISTOGRAM &&
                        buf[i].histogram.count == 2) {
                        histo_ok = 1;
                    }
                }
            }
            TEST_CHECK("get_all_gauge", gauge_ok,
                        "gauge value mismatch");
            TEST_CHECK("get_all_counter", counter_ok,
                        "counter value mismatch");
            TEST_CHECK("get_all_histogram", histo_ok,
                        "histogram count mismatch");
        }
    }

    /* Test 6: Register and update VM */
    ret = metrics_collector_register_vm(1, "test-vm-1");
    TEST_CHECK("register_vm", ret == 0, "register_vm returned non-zero");

    {
        vm_stats_t stats;
        memset(&stats, 0, sizeof(stats));
        stats.cpu_percent = 42.0;
        stats.memory_used_bytes = 512 * 1024 * 1024ULL;
        stats.memory_total_bytes = 1024 * 1024 * 1024ULL;
        stats.state = 1;  /* running */
        stats.vcpu_count = 2;
        ret = metrics_collector_update_vm(1, &stats);
        TEST_CHECK("update_vm", ret == 0, "update_vm returned non-zero");
    }

    /* Test 7: Unregister VM */
    ret = metrics_collector_unregister_vm(1);
    TEST_CHECK("unregister_vm", ret == 0, "unregister_vm returned non-zero");

    /* Test 8: Labeled metrics */
    metrics_collector_set_gauge("test_disk_usage",
                                "Disk usage percent",
                                "device=\"sda\"", 65.0);
    metrics_collector_set_gauge("test_disk_usage",
                                "Disk usage percent",
                                "device=\"sdb\"", 30.0);
    count = metrics_collector_get_metric_count();
    /* Should be 3 (original) + 2 (labeled) = 5 */
    TEST_CHECK("labeled_metrics", count == 5,
               "expected 5 metrics with labels");

    kprintf("  Metrics collector: %d metrics registered\n", count);
}

/* ===========================================================================
 * Test: Prometheus Exporter
 * ===========================================================================
 */

static void test_prometheus_exporter(void)
{
    int ret;

    kprintf("\n--- Prometheus Exporter Tests ---\n");

    /* Test 1: Init */
    ret = prometheus_exporter_init();
    TEST_CHECK("prom_init", ret == 0, "init returned non-zero");

    /* Test 2: Render (metrics collector is still alive with data) */
    {
        int out_len = 0;
        char *output = prometheus_exporter_render(&out_len);

        if (!output || out_len == 0) {
            TEST_FAIL("prom_render", "render returned NULL or zero length");
        } else {
            int has_type = (strstr(output, "# TYPE") != NULL);
            int has_help = (strstr(output, "# HELP") != NULL);
            int has_gauge = (strstr(output, "test_cpu_usage") != NULL);
            int has_counter = (strstr(output, "test_requests_total") != NULL);
            int has_histogram = (strstr(output, "test_latency_seconds") != NULL);
            int has_bucket = (strstr(output, "_bucket") != NULL);
            int has_sum = (strstr(output, "_sum") != NULL);
            int has_count = (strstr(output, "_count") != NULL);
            int has_labels = (strstr(output, "device=\"sda\"") != NULL);

            TEST_CHECK("prom_has_TYPE", has_type,
                        "missing # TYPE header");
            TEST_CHECK("prom_has_HELP", has_help,
                        "missing # HELP header");
            TEST_CHECK("prom_has_gauge", has_gauge,
                        "missing gauge metric");
            TEST_CHECK("prom_has_counter", has_counter,
                        "missing counter metric");
            TEST_CHECK("prom_has_histogram", has_histogram,
                        "missing histogram metric");
            TEST_CHECK("prom_has_bucket", has_bucket,
                        "missing histogram _bucket");
            TEST_CHECK("prom_has_sum", has_sum,
                        "missing histogram _sum");
            TEST_CHECK("prom_has_count", has_count,
                        "missing histogram _count");
            TEST_CHECK("prom_has_labels", has_labels,
                        "missing labeled metric");

            kprintf("  Prometheus output: %d bytes\n", out_len);
            kfree(output);
        }
    }

    /* Test 3: Shutdown */
    prometheus_exporter_shutdown();
    TEST_PASS("prom_shutdown");
}

/* ===========================================================================
 * Test: Health Check
 * ===========================================================================
 */

static void test_health_check(void)
{
    int ret;

    kprintf("\n--- Health Check Tests ---\n");

    /* Test 1: Init (registers 5 built-in checks automatically) */
    ret = health_check_init(5);
    TEST_CHECK("health_init", ret == 0, "init returned non-zero");

    /* Test 2: Initial status should be UNKNOWN (no checks have run) */
    {
        health_status_t status = health_check_get_status();
        TEST_CHECK("health_initial_status",
                    status == HEALTH_STATUS_UNKNOWN,
                    "expected UNKNOWN before any checks run");
    }

    /* Test 3: Liveness probe (should be live by default) */
    TEST_CHECK("health_is_live",
               health_check_is_live() == 1,
               "expected is_live=1");

    /* Test 4: Readiness probe (should NOT be ready — start() not called) */
    TEST_CHECK("health_not_ready",
               health_check_is_ready() == 0,
               "expected is_ready=0 before start()");

    /* Test 5: Register custom healthy check */
    ret = health_check_register("test_healthy", healthy_check, NULL, 0);
    TEST_CHECK("health_register_ok", ret == 0,
               "register returned non-zero");

    /* Test 6: Register degraded check */
    ret = health_check_register("test_degraded", degraded_check, NULL, 0);
    TEST_CHECK("health_register_degraded", ret == 0,
               "register degraded returned non-zero");

    /* Test 7: Register failing critical check */
    ret = health_check_register("test_failing", failing_check, NULL, 1);
    TEST_CHECK("health_register_failing", ret == 0,
               "register failing returned non-zero");

    /* Test 8: Render JSON */
    {
        int json_len = 0;
        char *json = health_check_render_json(&json_len);

        if (!json || json_len == 0) {
            TEST_FAIL("health_render_json", "render returned NULL");
        } else {
            int has_status = (strstr(json, "\"status\"") != NULL);
            int has_components = (strstr(json, "\"components\"") != NULL);
            int has_builtin = (strstr(json, "hypervisor_core") != NULL);
            int has_pqc = (strstr(json, "pqc_subsystem") != NULL);
            int has_custom = (strstr(json, "test_healthy") != NULL);
            int has_critical = (strstr(json, "\"critical\"") != NULL);

            TEST_CHECK("json_has_status", has_status,
                        "missing status field");
            TEST_CHECK("json_has_components", has_components,
                        "missing components array");
            TEST_CHECK("json_has_builtin", has_builtin,
                        "missing built-in check");
            TEST_CHECK("json_has_pqc", has_pqc,
                        "missing PQC subsystem check");
            TEST_CHECK("json_has_custom", has_custom,
                        "missing custom test check");
            TEST_CHECK("json_has_critical", has_critical,
                        "missing critical field");

            kprintf("  Health JSON: %d bytes\n", json_len);
            kfree(json);
        }
    }

    /* Test 9: Unregister custom checks */
    ret = health_check_unregister("test_healthy");
    TEST_CHECK("health_unregister", ret == 0,
               "unregister returned non-zero");

    ret = health_check_unregister("nonexistent");
    TEST_CHECK("health_unregister_missing", ret != 0,
               "unregister of nonexistent should fail");

    /* Test 10: Shutdown */
    health_check_shutdown();
    TEST_PASS("health_shutdown");

    /* Test 11: After shutdown, functions should return safe defaults */
    {
        health_status_t status = health_check_get_status();
        TEST_CHECK("health_after_shutdown",
                    status == HEALTH_STATUS_UNKNOWN,
                    "expected UNKNOWN after shutdown");
    }
}

/* ===========================================================================
 * Main Test Entry Point
 * ===========================================================================
 */

int metrics_health_test(void)
{
    g_tests_passed = 0;
    g_tests_failed = 0;

    kprintf("\n========================================\n");
    kprintf("  Health/Metrics Boot Test Suite\n");
    kprintf("========================================\n");

    /* Phase 1: Metrics Collector (keep alive for Prometheus test) */
    test_metrics_collector();

    /* Phase 2: Prometheus Exporter (needs metrics collector alive) */
    test_prometheus_exporter();

    /* Phase 3: Shut down metrics collector */
    metrics_collector_shutdown();

    /* Phase 4: Health Check (independent) */
    test_health_check();

    /* Summary */
    kprintf("\n========================================\n");
    kprintf("  Health/Metrics: %d/%d PASSED",
            g_tests_passed, g_tests_passed + g_tests_failed);
    if (g_tests_failed > 0) {
        kprintf(" (%d FAILED)", g_tests_failed);
    }
    kprintf("\n========================================\n");

    return g_tests_failed;
}
