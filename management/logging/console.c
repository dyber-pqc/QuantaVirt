/* ===========================================================================
 * QuantaVirt Hypervisor - Console Logging Backend
 * File: management/logging/console.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <stdint.h>
#include <stdarg.h>
#include <errno.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define CONSOLE_TIMESTAMP_BUF_SIZE  64

/* Log levels (must match logger.c) */
#define LOG_LEVEL_TRACE     0
#define LOG_LEVEL_DEBUG     1
#define LOG_LEVEL_INFO      2
#define LOG_LEVEL_WARN      3
#define LOG_LEVEL_ERROR     4
#define LOG_LEVEL_FATAL     5
#define LOG_LEVEL_COUNT     6

#define LOG_MAX_MESSAGE_LEN 4096
#define LOG_MAX_MODULE_LEN  32

/* ANSI color codes */
#define ANSI_RESET          "\033[0m"
#define ANSI_BOLD           "\033[1m"
#define ANSI_DIM            "\033[2m"
#define ANSI_RED            "\033[31m"
#define ANSI_GREEN          "\033[32m"
#define ANSI_YELLOW         "\033[33m"
#define ANSI_BLUE           "\033[34m"
#define ANSI_MAGENTA        "\033[35m"
#define ANSI_CYAN           "\033[36m"
#define ANSI_WHITE          "\033[37m"
#define ANSI_BOLD_RED       "\033[1;31m"
#define ANSI_BOLD_YELLOW    "\033[1;33m"
#define ANSI_BOLD_GREEN     "\033[1;32m"
#define ANSI_BOLD_CYAN      "\033[1;36m"
#define ANSI_BOLD_WHITE     "\033[1;37m"
#define ANSI_BG_RED         "\033[41m"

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
    int     initialized;
    int     color_enabled;
    int     show_timestamp;
    int     show_thread_id;
    int     show_module;
    int     min_level;
    FILE   *output;
} console_ctx_t;

/* ===========================================================================
 * Color Mapping
 * ===========================================================================
 */

static const char *level_colors[LOG_LEVEL_COUNT] = {
    ANSI_DIM,           /* TRACE - dim */
    ANSI_CYAN,          /* DEBUG - cyan */
    ANSI_GREEN,         /* INFO  - green */
    ANSI_BOLD_YELLOW,   /* WARN  - bold yellow */
    ANSI_BOLD_RED,      /* ERROR - bold red */
    ANSI_BG_RED ANSI_BOLD_WHITE  /* FATAL - white on red */
};

static const char *level_names[LOG_LEVEL_COUNT] = {
    "TRACE", "DEBUG", "INFO ", "WARN ", "ERROR", "FATAL"
};

/* ===========================================================================
 * Internal Helpers
 * ===========================================================================
 */

static void console_format_timestamp(const struct timespec *ts, char *buf,
                                     size_t buf_size)
{
    struct tm tm_info;
    size_t len;

    localtime_r(&ts->tv_sec, &tm_info);
    len = strftime(buf, buf_size, "%Y-%m-%d %H:%M:%S", &tm_info);
    if (len < buf_size - 8) {
        snprintf(buf + len, buf_size - len, ".%03ld",
                 ts->tv_nsec / 1000000);
    }
}

/* ===========================================================================
 * Sink Callbacks
 * ===========================================================================
 */

static int console_sink_write(void *ctx, const log_entry_t *entry)
{
    console_ctx_t *console = (console_ctx_t *)ctx;
    char ts_buf[CONSOLE_TIMESTAMP_BUF_SIZE];

    if (!console || !console->initialized) {
        return -EINVAL;
    }
    if (entry->level < console->min_level) {
        return 0;
    }

    /* Format timestamp */
    if (console->show_timestamp) {
        console_format_timestamp(&entry->timestamp, ts_buf, sizeof(ts_buf));
    }

    /* Write with or without color */
    if (console->color_enabled) {
        /* Colored output */
        if (console->show_timestamp) {
            fprintf(console->output, ANSI_DIM "%s " ANSI_RESET, ts_buf);
        }

        fprintf(console->output, "%s%-5s" ANSI_RESET " ",
                level_colors[entry->level], level_names[entry->level]);

        if (console->show_module && entry->module[0]) {
            fprintf(console->output, ANSI_BOLD "[%s]" ANSI_RESET " ",
                    entry->module);
        }

        if (console->show_thread_id) {
            fprintf(console->output, ANSI_DIM "(t:%lu) " ANSI_RESET,
                    entry->thread_id);
        }

        fprintf(console->output, "%s\n", entry->message);
    } else {
        /* Plain output */
        if (console->show_timestamp) {
            fprintf(console->output, "%s ", ts_buf);
        }

        fprintf(console->output, "%-5s ", level_names[entry->level]);

        if (console->show_module && entry->module[0]) {
            fprintf(console->output, "[%s] ", entry->module);
        }

        if (console->show_thread_id) {
            fprintf(console->output, "(t:%lu) ", entry->thread_id);
        }

        fprintf(console->output, "%s\n", entry->message);
    }

    /* Flush immediately for ERROR and FATAL */
    if (entry->level >= LOG_LEVEL_ERROR) {
        fflush(console->output);
    }

    return 0;
}

static void console_sink_flush(void *ctx)
{
    console_ctx_t *console = (console_ctx_t *)ctx;

    if (console && console->output) {
        fflush(console->output);
    }
}

static void console_sink_close(void *ctx)
{
    console_ctx_t *console = (console_ctx_t *)ctx;

    if (!console) {
        return;
    }

    if (console->output) {
        fflush(console->output);
    }

    console->initialized = 0;
    free(console);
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

int console_logger_init(int color_enabled, int min_level)
{
    console_ctx_t *console;
    int ret;

    console = calloc(1, sizeof(console_ctx_t));
    if (!console) {
        return -ENOMEM;
    }

    console->color_enabled = color_enabled;
    console->show_timestamp = 1;
    console->show_thread_id = 0;
    console->show_module = 1;
    console->min_level = min_level;
    console->output = stderr;
    console->initialized = 1;

    ret = logger_register_sink("console", console,
                               console_sink_write,
                               console_sink_flush,
                               console_sink_close,
                               min_level);
    if (ret < 0) {
        free(console);
        return ret;
    }

    printf("[CONSOLE] Console logging backend initialized (color=%s)\n",
           color_enabled ? "yes" : "no");
    return 0;
}

int console_logger_init_ex(int color_enabled, int min_level,
                           int show_timestamp, int show_thread_id,
                           int show_module, FILE *output)
{
    console_ctx_t *console;
    int ret;

    console = calloc(1, sizeof(console_ctx_t));
    if (!console) {
        return -ENOMEM;
    }

    console->color_enabled = color_enabled;
    console->show_timestamp = show_timestamp;
    console->show_thread_id = show_thread_id;
    console->show_module = show_module;
    console->min_level = min_level;
    console->output = output ? output : stderr;
    console->initialized = 1;

    ret = logger_register_sink("console", console,
                               console_sink_write,
                               console_sink_flush,
                               console_sink_close,
                               min_level);
    if (ret < 0) {
        free(console);
        return ret;
    }

    printf("[CONSOLE] Console logging backend initialized (extended)\n");
    return 0;
}
