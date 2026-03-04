/* ===========================================================================
 * QuantaVirt Hypervisor - File Logging Backend
 * File: management/logging/file_logger.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <errno.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdint.h>
#include <stdarg.h>
#include <pthread.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define FILE_LOG_PATH_MAX           512
#define FILE_LOG_TIMESTAMP_BUF_SIZE 64
#define FILE_LOG_DEFAULT_MAX_SIZE   (10 * 1024 * 1024)  /* 10 MB */
#define FILE_LOG_DEFAULT_MAX_FILES  5
#define FILE_LOG_DEFAULT_ROTATE_SEC (24 * 3600)  /* 24 hours */

#define LOG_LEVEL_TRACE     0
#define LOG_LEVEL_DEBUG     1
#define LOG_LEVEL_INFO      2
#define LOG_LEVEL_WARN      3
#define LOG_LEVEL_ERROR     4
#define LOG_LEVEL_FATAL     5
#define LOG_LEVEL_COUNT     6

#define LOG_MAX_MESSAGE_LEN 4096
#define LOG_MAX_MODULE_LEN  32

/* ===========================================================================
 * Types
 * ===========================================================================
 */

typedef struct {
    int             level;
    char            module[LOG_MAX_MODULE_LEN];
    char            message[LOG_MAX_MESSAGE_LEN];
    struct timespec timestamp;
    unsigned long   thread_id;
    uint64_t        sequence;
} log_entry_t;

typedef struct {
    int             initialized;
    char            base_path[FILE_LOG_PATH_MAX];
    FILE           *current_file;
    size_t          current_size;
    size_t          max_size;
    int             max_files;
    time_t          rotate_interval;
    time_t          last_rotate_time;
    int             min_level;
    int             compress_rotated;
    uint64_t        bytes_written;
    uint64_t        rotations;
    pthread_mutex_t file_lock;
} file_logger_ctx_t;

static const char *level_names[LOG_LEVEL_COUNT] = {
    "TRACE", "DEBUG", "INFO ", "WARN ", "ERROR", "FATAL"
};

/* ===========================================================================
 * Internal Helpers
 * ===========================================================================
 */

static void file_logger_format_timestamp(const struct timespec *ts, char *buf,
                                         size_t buf_size)
{
    struct tm tm_info;
    size_t len;

    localtime_r(&ts->tv_sec, &tm_info);
    len = strftime(buf, buf_size, "%Y-%m-%d %H:%M:%S", &tm_info);
    if (len < buf_size - 8) {
        snprintf(buf + len, buf_size - len, ".%06ld",
                 ts->tv_nsec / 1000);
    }
}

static int file_logger_get_file_size(const char *path, size_t *size)
{
    struct stat st;

    if (stat(path, &st) != 0) {
        *size = 0;
        return -1;
    }
    *size = (size_t)st.st_size;
    return 0;
}

static int file_logger_remove_oldest(file_logger_ctx_t *ctx)
{
    char path[FILE_LOG_PATH_MAX + 32];
    int i;

    /* Remove the oldest rotated log file */
    snprintf(path, sizeof(path), "%s.%d", ctx->base_path, ctx->max_files);
    unlink(path);

    /* Also try compressed version */
    snprintf(path, sizeof(path), "%s.%d.gz", ctx->base_path, ctx->max_files);
    unlink(path);

    /* Shift existing rotated files */
    for (i = ctx->max_files - 1; i >= 1; i--) {
        char old_path[FILE_LOG_PATH_MAX + 32];
        char new_path[FILE_LOG_PATH_MAX + 32];

        snprintf(old_path, sizeof(old_path), "%s.%d", ctx->base_path, i);
        snprintf(new_path, sizeof(new_path), "%s.%d", ctx->base_path, i + 1);
        rename(old_path, new_path);

        /* Also handle compressed versions */
        snprintf(old_path, sizeof(old_path), "%s.%d.gz", ctx->base_path, i);
        snprintf(new_path, sizeof(new_path), "%s.%d.gz", ctx->base_path, i + 1);
        rename(old_path, new_path);
    }

    return 0;
}

static int file_logger_compress_file(const char *path)
{
    char cmd[FILE_LOG_PATH_MAX + 32];

    /* Use gzip for compression (best-effort) */
    snprintf(cmd, sizeof(cmd), "gzip -f \"%s\" 2>/dev/null", path);
    return system(cmd);
}

static int file_logger_rotate(file_logger_ctx_t *ctx)
{
    char rotated_path[FILE_LOG_PATH_MAX + 16];

    if (!ctx->current_file) {
        return -EINVAL;
    }

    /* Close current file */
    fflush(ctx->current_file);
    fclose(ctx->current_file);
    ctx->current_file = NULL;

    /* Shift existing files */
    file_logger_remove_oldest(ctx);

    /* Rename current file to .1 */
    snprintf(rotated_path, sizeof(rotated_path), "%s.1", ctx->base_path);
    rename(ctx->base_path, rotated_path);

    /* Compress the rotated file if configured */
    if (ctx->compress_rotated) {
        file_logger_compress_file(rotated_path);
    }

    /* Open new file */
    ctx->current_file = fopen(ctx->base_path, "a");
    if (!ctx->current_file) {
        return -errno;
    }

    ctx->current_size = 0;
    ctx->last_rotate_time = time(NULL);
    ctx->rotations++;

    return 0;
}

static int file_logger_check_rotate(file_logger_ctx_t *ctx)
{
    time_t now;

    /* Check size-based rotation */
    if (ctx->max_size > 0 && ctx->current_size >= ctx->max_size) {
        return file_logger_rotate(ctx);
    }

    /* Check time-based rotation */
    if (ctx->rotate_interval > 0) {
        now = time(NULL);
        if ((now - ctx->last_rotate_time) >= ctx->rotate_interval) {
            return file_logger_rotate(ctx);
        }
    }

    return 0;
}

/* ===========================================================================
 * Sink Callbacks
 * ===========================================================================
 */

static int file_sink_write(void *ctx_ptr, const log_entry_t *entry)
{
    file_logger_ctx_t *ctx = (file_logger_ctx_t *)ctx_ptr;
    char ts_buf[FILE_LOG_TIMESTAMP_BUF_SIZE];
    int written;

    if (!ctx || !ctx->initialized || !ctx->current_file) {
        return -EINVAL;
    }
    if (entry->level < ctx->min_level) {
        return 0;
    }

    pthread_mutex_lock(&ctx->file_lock);

    /* Check if rotation is needed */
    file_logger_check_rotate(ctx);

    if (!ctx->current_file) {
        pthread_mutex_unlock(&ctx->file_lock);
        return -EIO;
    }

    /* Format timestamp */
    file_logger_format_timestamp(&entry->timestamp, ts_buf, sizeof(ts_buf));

    /* Write log line atomically */
    written = fprintf(ctx->current_file,
                      "%s %-5s [%s] (t:%lu seq:%lu) %s\n",
                      ts_buf,
                      level_names[entry->level],
                      entry->module,
                      entry->thread_id,
                      (unsigned long)entry->sequence,
                      entry->message);

    if (written > 0) {
        ctx->current_size += (size_t)written;
        ctx->bytes_written += (size_t)written;
    }

    pthread_mutex_unlock(&ctx->file_lock);
    return 0;
}

static void file_sink_flush(void *ctx_ptr)
{
    file_logger_ctx_t *ctx = (file_logger_ctx_t *)ctx_ptr;

    if (ctx && ctx->current_file) {
        pthread_mutex_lock(&ctx->file_lock);
        fflush(ctx->current_file);
        pthread_mutex_unlock(&ctx->file_lock);
    }
}

static void file_sink_close(void *ctx_ptr)
{
    file_logger_ctx_t *ctx = (file_logger_ctx_t *)ctx_ptr;

    if (!ctx) {
        return;
    }

    pthread_mutex_lock(&ctx->file_lock);

    if (ctx->current_file) {
        fflush(ctx->current_file);
        fclose(ctx->current_file);
        ctx->current_file = NULL;
    }

    ctx->initialized = 0;

    pthread_mutex_unlock(&ctx->file_lock);
    pthread_mutex_destroy(&ctx->file_lock);

    free(ctx);
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

typedef int  (*log_sink_write_fn)(void *ctx, const log_entry_t *entry);
typedef void (*log_sink_flush_fn)(void *ctx);
typedef void (*log_sink_close_fn)(void *ctx);

extern int logger_register_sink(const char *name, void *ctx,
                                log_sink_write_fn write_fn,
                                log_sink_flush_fn flush_fn,
                                log_sink_close_fn close_fn,
                                int min_level);

int file_logger_init(const char *path, int min_level)
{
    file_logger_ctx_t *ctx;
    int ret;

    if (!path) {
        return -EINVAL;
    }

    ctx = calloc(1, sizeof(file_logger_ctx_t));
    if (!ctx) {
        return -ENOMEM;
    }

    strncpy(ctx->base_path, path, FILE_LOG_PATH_MAX - 1);
    ctx->max_size = FILE_LOG_DEFAULT_MAX_SIZE;
    ctx->max_files = FILE_LOG_DEFAULT_MAX_FILES;
    ctx->rotate_interval = FILE_LOG_DEFAULT_ROTATE_SEC;
    ctx->min_level = min_level;
    ctx->compress_rotated = 1;
    ctx->last_rotate_time = time(NULL);

    if (pthread_mutex_init(&ctx->file_lock, NULL) != 0) {
        free(ctx);
        return -ENOMEM;
    }

    /* Open log file */
    ctx->current_file = fopen(path, "a");
    if (!ctx->current_file) {
        ret = -errno;
        pthread_mutex_destroy(&ctx->file_lock);
        free(ctx);
        return ret;
    }

    /* Get current file size */
    file_logger_get_file_size(path, &ctx->current_size);

    ctx->initialized = 1;

    ret = logger_register_sink("file", ctx,
                               file_sink_write,
                               file_sink_flush,
                               file_sink_close,
                               min_level);
    if (ret < 0) {
        fclose(ctx->current_file);
        pthread_mutex_destroy(&ctx->file_lock);
        free(ctx);
        return ret;
    }

    printf("[FILE_LOGGER] File logging backend initialized (path=%s)\n", path);
    return 0;
}

int file_logger_init_ex(const char *path, int min_level,
                        size_t max_size, int max_files,
                        int rotate_interval_sec, int compress)
{
    file_logger_ctx_t *ctx;
    int ret;

    if (!path) {
        return -EINVAL;
    }

    ctx = calloc(1, sizeof(file_logger_ctx_t));
    if (!ctx) {
        return -ENOMEM;
    }

    strncpy(ctx->base_path, path, FILE_LOG_PATH_MAX - 1);
    ctx->max_size = max_size > 0 ? max_size : FILE_LOG_DEFAULT_MAX_SIZE;
    ctx->max_files = max_files > 0 ? max_files : FILE_LOG_DEFAULT_MAX_FILES;
    ctx->rotate_interval = rotate_interval_sec > 0 ? rotate_interval_sec
                                                   : FILE_LOG_DEFAULT_ROTATE_SEC;
    ctx->min_level = min_level;
    ctx->compress_rotated = compress;
    ctx->last_rotate_time = time(NULL);

    if (pthread_mutex_init(&ctx->file_lock, NULL) != 0) {
        free(ctx);
        return -ENOMEM;
    }

    ctx->current_file = fopen(path, "a");
    if (!ctx->current_file) {
        ret = -errno;
        pthread_mutex_destroy(&ctx->file_lock);
        free(ctx);
        return ret;
    }

    file_logger_get_file_size(path, &ctx->current_size);
    ctx->initialized = 1;

    ret = logger_register_sink("file", ctx,
                               file_sink_write,
                               file_sink_flush,
                               file_sink_close,
                               min_level);
    if (ret < 0) {
        fclose(ctx->current_file);
        pthread_mutex_destroy(&ctx->file_lock);
        free(ctx);
        return ret;
    }

    printf("[FILE_LOGGER] File logging backend initialized "
           "(path=%s, max_size=%zu, max_files=%d)\n",
           path, ctx->max_size, ctx->max_files);
    return 0;
}
