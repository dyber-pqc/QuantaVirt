/* ===========================================================================
 * QuantaVirt Hypervisor - Core Logging Framework
 * File: management/logging/logger.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdarg.h>
#include <time.h>
#include <errno.h>
#include <pthread.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define LOG_MAX_MESSAGE_LEN     4096
#define LOG_MAX_SINKS           16
#define LOG_RING_BUFFER_SIZE    1024
#define LOG_MAX_MODULE_LEN      32
#define LOG_ROTATE_CHECK_INTERVAL 100

/* ===========================================================================
 * Types
 * ===========================================================================
 */

typedef enum {
    LOG_LEVEL_TRACE = 0,
    LOG_LEVEL_DEBUG = 1,
    LOG_LEVEL_INFO  = 2,
    LOG_LEVEL_WARN  = 3,
    LOG_LEVEL_ERROR = 4,
    LOG_LEVEL_FATAL = 5,
    LOG_LEVEL_COUNT = 6
} log_level_t;

typedef struct {
    log_level_t level;
    char        module[LOG_MAX_MODULE_LEN];
    char        message[LOG_MAX_MESSAGE_LEN];
    struct timespec timestamp;
    unsigned long   thread_id;
    uint64_t        sequence;
} log_entry_t;

typedef int  (*log_sink_write_fn)(void *ctx, const log_entry_t *entry);
typedef void (*log_sink_flush_fn)(void *ctx);
typedef void (*log_sink_close_fn)(void *ctx);

typedef struct {
    char                name[64];
    void               *ctx;
    log_sink_write_fn   write;
    log_sink_flush_fn   flush;
    log_sink_close_fn   close;
    log_level_t         min_level;
    int                 active;
} log_sink_t;

typedef struct {
    log_entry_t entries[LOG_RING_BUFFER_SIZE];
    uint32_t    head;
    uint32_t    tail;
    uint32_t    count;
    int         overflow_count;
} log_ring_buffer_t;

typedef struct {
    int                 initialized;
    log_level_t         global_level;
    log_sink_t          sinks[LOG_MAX_SINKS];
    int                 sink_count;
    log_ring_buffer_t   ring;
    pthread_mutex_t     lock;
    uint64_t            sequence;
    uint64_t            total_messages;
    uint64_t            dropped_messages;
} logger_ctx_t;

/* ===========================================================================
 * Global State
 * ===========================================================================
 */

static logger_ctx_t *g_logger = NULL;

/* ===========================================================================
 * Level Strings
 * ===========================================================================
 */

static const char *log_level_names[LOG_LEVEL_COUNT] = {
    "TRACE", "DEBUG", "INFO", "WARN", "ERROR", "FATAL"
};

/* ===========================================================================
 * Internal Helpers
 * ===========================================================================
 */

static void logger_get_timestamp(struct timespec *ts)
{
    clock_gettime(CLOCK_REALTIME, ts);
}

static unsigned long logger_get_thread_id(void)
{
    return (unsigned long)pthread_self();
}

static int ring_buffer_push(log_ring_buffer_t *ring, const log_entry_t *entry)
{
    if (ring->count >= LOG_RING_BUFFER_SIZE) {
        ring->overflow_count++;
        /* Overwrite oldest entry */
        ring->tail = (ring->tail + 1) % LOG_RING_BUFFER_SIZE;
        ring->count--;
    }

    memcpy(&ring->entries[ring->head], entry, sizeof(log_entry_t));
    ring->head = (ring->head + 1) % LOG_RING_BUFFER_SIZE;
    ring->count++;
    return 0;
}

static int ring_buffer_pop(log_ring_buffer_t *ring, log_entry_t *entry)
{
    if (ring->count == 0) {
        return -1;
    }

    memcpy(entry, &ring->entries[ring->tail], sizeof(log_entry_t));
    ring->tail = (ring->tail + 1) % LOG_RING_BUFFER_SIZE;
    ring->count--;
    return 0;
}

static void logger_dispatch_entry(logger_ctx_t *logger, const log_entry_t *entry)
{
    int i;

    for (i = 0; i < logger->sink_count; i++) {
        log_sink_t *sink = &logger->sinks[i];
        if (!sink->active) {
            continue;
        }
        if (entry->level < sink->min_level) {
            continue;
        }
        if (sink->write) {
            sink->write(sink->ctx, entry);
        }
    }
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

int logger_init(log_level_t level)
{
    if (g_logger) {
        return -EINVAL;
    }

    g_logger = calloc(1, sizeof(logger_ctx_t));
    if (!g_logger) {
        return -ENOMEM;
    }

    g_logger->global_level = level;
    g_logger->sink_count = 0;
    g_logger->sequence = 0;
    g_logger->total_messages = 0;
    g_logger->dropped_messages = 0;

    memset(&g_logger->ring, 0, sizeof(log_ring_buffer_t));

    if (pthread_mutex_init(&g_logger->lock, NULL) != 0) {
        free(g_logger);
        g_logger = NULL;
        return -ENOMEM;
    }

    g_logger->initialized = 1;

    printf("[LOGGER] Logging framework initialized (level=%s)\n",
           log_level_names[level]);
    return 0;
}

void logger_shutdown(void)
{
    int i;

    if (!g_logger) {
        return;
    }

    pthread_mutex_lock(&g_logger->lock);

    /* Flush and close all sinks */
    for (i = 0; i < g_logger->sink_count; i++) {
        log_sink_t *sink = &g_logger->sinks[i];
        if (!sink->active) {
            continue;
        }
        if (sink->flush) {
            sink->flush(sink->ctx);
        }
        if (sink->close) {
            sink->close(sink->ctx);
        }
        sink->active = 0;
    }

    pthread_mutex_unlock(&g_logger->lock);
    pthread_mutex_destroy(&g_logger->lock);

    printf("[LOGGER] Logging framework shut down (total=%lu, dropped=%lu)\n",
           (unsigned long)g_logger->total_messages,
           (unsigned long)g_logger->dropped_messages);

    free(g_logger);
    g_logger = NULL;
}

int logger_register_sink(const char *name, void *ctx,
                         log_sink_write_fn write_fn,
                         log_sink_flush_fn flush_fn,
                         log_sink_close_fn close_fn,
                         log_level_t min_level)
{
    log_sink_t *sink;

    if (!g_logger || !g_logger->initialized) {
        return -EINVAL;
    }
    if (!name || !write_fn) {
        return -EINVAL;
    }

    pthread_mutex_lock(&g_logger->lock);

    if (g_logger->sink_count >= LOG_MAX_SINKS) {
        pthread_mutex_unlock(&g_logger->lock);
        return -ENOMEM;
    }

    sink = &g_logger->sinks[g_logger->sink_count];
    memset(sink, 0, sizeof(log_sink_t));
    strncpy(sink->name, name, sizeof(sink->name) - 1);
    sink->ctx = ctx;
    sink->write = write_fn;
    sink->flush = flush_fn;
    sink->close = close_fn;
    sink->min_level = min_level;
    sink->active = 1;

    g_logger->sink_count++;

    pthread_mutex_unlock(&g_logger->lock);

    printf("[LOGGER] Registered sink '%s' (min_level=%s)\n",
           name, log_level_names[min_level]);
    return 0;
}

int logger_unregister_sink(const char *name)
{
    int i;

    if (!g_logger || !name) {
        return -EINVAL;
    }

    pthread_mutex_lock(&g_logger->lock);

    for (i = 0; i < g_logger->sink_count; i++) {
        log_sink_t *sink = &g_logger->sinks[i];
        if (!sink->active) {
            continue;
        }
        if (strcmp(sink->name, name) == 0) {
            if (sink->flush) {
                sink->flush(sink->ctx);
            }
            if (sink->close) {
                sink->close(sink->ctx);
            }
            sink->active = 0;
            pthread_mutex_unlock(&g_logger->lock);
            printf("[LOGGER] Unregistered sink '%s'\n", name);
            return 0;
        }
    }

    pthread_mutex_unlock(&g_logger->lock);
    return -ENOENT;
}

void logger_set_level(log_level_t level)
{
    if (!g_logger) {
        return;
    }
    if (level >= LOG_LEVEL_COUNT) {
        return;
    }

    pthread_mutex_lock(&g_logger->lock);
    g_logger->global_level = level;
    pthread_mutex_unlock(&g_logger->lock);
}

log_level_t logger_get_level(void)
{
    if (!g_logger) {
        return LOG_LEVEL_INFO;
    }
    return g_logger->global_level;
}

void logger_log(log_level_t level, const char *module, const char *fmt, ...)
{
    log_entry_t entry;
    va_list args;

    if (!g_logger || !g_logger->initialized) {
        return;
    }
    if (level < g_logger->global_level) {
        return;
    }

    memset(&entry, 0, sizeof(entry));
    entry.level = level;
    logger_get_timestamp(&entry.timestamp);
    entry.thread_id = logger_get_thread_id();

    if (module) {
        strncpy(entry.module, module, LOG_MAX_MODULE_LEN - 1);
    } else {
        strncpy(entry.module, "UNKNOWN", LOG_MAX_MODULE_LEN - 1);
    }

    va_start(args, fmt);
    vsnprintf(entry.message, LOG_MAX_MESSAGE_LEN, fmt, args);
    va_end(args);

    pthread_mutex_lock(&g_logger->lock);

    entry.sequence = g_logger->sequence++;
    g_logger->total_messages++;

    /* Store in ring buffer */
    ring_buffer_push(&g_logger->ring, &entry);

    /* Dispatch to all sinks */
    logger_dispatch_entry(g_logger, &entry);

    pthread_mutex_unlock(&g_logger->lock);
}

void logger_flush(void)
{
    int i;

    if (!g_logger) {
        return;
    }

    pthread_mutex_lock(&g_logger->lock);

    for (i = 0; i < g_logger->sink_count; i++) {
        log_sink_t *sink = &g_logger->sinks[i];
        if (sink->active && sink->flush) {
            sink->flush(sink->ctx);
        }
    }

    pthread_mutex_unlock(&g_logger->lock);
}

int logger_get_recent(log_entry_t *entries, int max_entries, int *out_count)
{
    int i, count;

    if (!g_logger || !entries || !out_count) {
        return -EINVAL;
    }

    pthread_mutex_lock(&g_logger->lock);

    count = g_logger->ring.count;
    if (count > max_entries) {
        count = max_entries;
    }

    for (i = 0; i < count; i++) {
        uint32_t idx = (g_logger->ring.tail + i) % LOG_RING_BUFFER_SIZE;
        memcpy(&entries[i], &g_logger->ring.entries[idx], sizeof(log_entry_t));
    }

    *out_count = count;

    pthread_mutex_unlock(&g_logger->lock);
    return 0;
}

void logger_get_stats(uint64_t *total, uint64_t *dropped, int *sink_count)
{
    if (!g_logger) {
        if (total) *total = 0;
        if (dropped) *dropped = 0;
        if (sink_count) *sink_count = 0;
        return;
    }

    pthread_mutex_lock(&g_logger->lock);
    if (total) *total = g_logger->total_messages;
    if (dropped) *dropped = g_logger->dropped_messages;
    if (sink_count) *sink_count = g_logger->sink_count;
    pthread_mutex_unlock(&g_logger->lock);
}

const char *logger_level_to_string(log_level_t level)
{
    if (level >= LOG_LEVEL_COUNT) {
        return "UNKNOWN";
    }
    return log_level_names[level];
}

log_level_t logger_string_to_level(const char *str)
{
    int i;

    if (!str) {
        return LOG_LEVEL_INFO;
    }

    for (i = 0; i < LOG_LEVEL_COUNT; i++) {
        if (strcasecmp(str, log_level_names[i]) == 0) {
            return (log_level_t)i;
        }
    }

    return LOG_LEVEL_INFO;
}

int logger_check_rotation(void)
{
    int i;

    if (!g_logger) {
        return -EINVAL;
    }

    pthread_mutex_lock(&g_logger->lock);

    /* Notify sinks that may need rotation */
    for (i = 0; i < g_logger->sink_count; i++) {
        log_sink_t *sink = &g_logger->sinks[i];
        if (sink->active && sink->flush) {
            sink->flush(sink->ctx);
        }
    }

    pthread_mutex_unlock(&g_logger->lock);
    return 0;
}

/* Convenience macros implemented as functions */
void log_trace(const char *module, const char *fmt, ...)
{
    va_list args;
    char buf[LOG_MAX_MESSAGE_LEN];

    va_start(args, fmt);
    vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);

    logger_log(LOG_LEVEL_TRACE, module, "%s", buf);
}

void log_debug(const char *module, const char *fmt, ...)
{
    va_list args;
    char buf[LOG_MAX_MESSAGE_LEN];

    va_start(args, fmt);
    vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);

    logger_log(LOG_LEVEL_DEBUG, module, "%s", buf);
}

void log_info(const char *module, const char *fmt, ...)
{
    va_list args;
    char buf[LOG_MAX_MESSAGE_LEN];

    va_start(args, fmt);
    vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);

    logger_log(LOG_LEVEL_INFO, module, "%s", buf);
}

void log_warn(const char *module, const char *fmt, ...)
{
    va_list args;
    char buf[LOG_MAX_MESSAGE_LEN];

    va_start(args, fmt);
    vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);

    logger_log(LOG_LEVEL_WARN, module, "%s", buf);
}

void log_error(const char *module, const char *fmt, ...)
{
    va_list args;
    char buf[LOG_MAX_MESSAGE_LEN];

    va_start(args, fmt);
    vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);

    logger_log(LOG_LEVEL_ERROR, module, "%s", buf);
}

void log_fatal(const char *module, const char *fmt, ...)
{
    va_list args;
    char buf[LOG_MAX_MESSAGE_LEN];

    va_start(args, fmt);
    vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);

    logger_log(LOG_LEVEL_FATAL, module, "%s", buf);
}
