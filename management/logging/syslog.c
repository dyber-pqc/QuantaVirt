/* ===========================================================================
 * QuantaVirt Hypervisor - Syslog Logging Backend
 * File: management/logging/syslog.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <errno.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdarg.h>
#include <arpa/inet.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define SYSLOG_MSG_MAX          2048
#define SYSLOG_IDENT_MAX        64
#define SYSLOG_DEFAULT_PORT     514
#define SYSLOG_UNIX_PATH        "/dev/log"
#define SYSLOG_ENTERPRISE_ID    "55555"   /* Example enterprise ID */

/* Syslog facilities */
#define SYSLOG_FACILITY_USER    (1 << 3)  /* user-level */
#define SYSLOG_FACILITY_DAEMON  (3 << 3)  /* system daemons */
#define SYSLOG_FACILITY_LOCAL0  (16 << 3)
#define SYSLOG_FACILITY_LOCAL7  (23 << 3)

/* Syslog severities (RFC 5424) */
#define SYSLOG_SEV_EMERG        0
#define SYSLOG_SEV_ALERT        1
#define SYSLOG_SEV_CRIT         2
#define SYSLOG_SEV_ERR          3
#define SYSLOG_SEV_WARNING      4
#define SYSLOG_SEV_NOTICE       5
#define SYSLOG_SEV_INFO         6
#define SYSLOG_SEV_DEBUG        7

/* Log levels from logger.c */
#define LOG_LEVEL_TRACE     0
#define LOG_LEVEL_DEBUG     1
#define LOG_LEVEL_INFO      2
#define LOG_LEVEL_WARN      3
#define LOG_LEVEL_ERROR     4
#define LOG_LEVEL_FATAL     5
#define LOG_LEVEL_COUNT     6

#define LOG_MAX_MESSAGE_LEN 4096
#define LOG_MAX_MODULE_LEN  32

/* Transport type */
#define SYSLOG_TRANSPORT_UNIX   0
#define SYSLOG_TRANSPORT_UDP    1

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
    int     transport;
    int     socket_fd;
    int     facility;
    int     min_level;
    char    ident[SYSLOG_IDENT_MAX];
    char    hostname[256];
    char    udp_host[256];
    int     udp_port;
    struct sockaddr_un  unix_addr;
    struct sockaddr_in  udp_addr;
    uint64_t messages_sent;
    uint64_t messages_failed;
} syslog_ctx_t;

/* ===========================================================================
 * Internal Helpers
 * ===========================================================================
 */

static int log_level_to_syslog_severity(int level)
{
    switch (level) {
    case LOG_LEVEL_TRACE:   return SYSLOG_SEV_DEBUG;
    case LOG_LEVEL_DEBUG:   return SYSLOG_SEV_DEBUG;
    case LOG_LEVEL_INFO:    return SYSLOG_SEV_INFO;
    case LOG_LEVEL_WARN:    return SYSLOG_SEV_WARNING;
    case LOG_LEVEL_ERROR:   return SYSLOG_SEV_ERR;
    case LOG_LEVEL_FATAL:   return SYSLOG_SEV_CRIT;
    default:                return SYSLOG_SEV_NOTICE;
    }
}

static int syslog_connect_unix(syslog_ctx_t *ctx)
{
    ctx->socket_fd = socket(AF_UNIX, SOCK_DGRAM, 0);
    if (ctx->socket_fd < 0) {
        return -errno;
    }

    memset(&ctx->unix_addr, 0, sizeof(ctx->unix_addr));
    ctx->unix_addr.sun_family = AF_UNIX;
    strncpy(ctx->unix_addr.sun_path, SYSLOG_UNIX_PATH,
            sizeof(ctx->unix_addr.sun_path) - 1);

    return 0;
}

static int syslog_connect_udp(syslog_ctx_t *ctx)
{
    ctx->socket_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (ctx->socket_fd < 0) {
        return -errno;
    }

    memset(&ctx->udp_addr, 0, sizeof(ctx->udp_addr));
    ctx->udp_addr.sin_family = AF_INET;
    ctx->udp_addr.sin_port = htons(ctx->udp_port);

    if (inet_pton(AF_INET, ctx->udp_host, &ctx->udp_addr.sin_addr) <= 0) {
        close(ctx->socket_fd);
        ctx->socket_fd = -1;
        return -EINVAL;
    }

    return 0;
}

static int syslog_send_message(syslog_ctx_t *ctx, const char *msg, size_t len)
{
    ssize_t sent;

    if (ctx->transport == SYSLOG_TRANSPORT_UNIX) {
        sent = sendto(ctx->socket_fd, msg, len, 0,
                      (struct sockaddr *)&ctx->unix_addr,
                      sizeof(ctx->unix_addr));
    } else {
        sent = sendto(ctx->socket_fd, msg, len, 0,
                      (struct sockaddr *)&ctx->udp_addr,
                      sizeof(ctx->udp_addr));
    }

    if (sent < 0) {
        ctx->messages_failed++;
        return -errno;
    }

    ctx->messages_sent++;
    return 0;
}

static void syslog_format_rfc5424(syslog_ctx_t *ctx, const log_entry_t *entry,
                                  char *buf, size_t buf_size)
{
    int priority;
    int severity;
    struct tm tm_info;
    char ts_buf[64];

    severity = log_level_to_syslog_severity(entry->level);
    priority = ctx->facility | severity;

    /* Format RFC 5424 timestamp */
    localtime_r(&entry->timestamp.tv_sec, &tm_info);
    strftime(ts_buf, sizeof(ts_buf), "%Y-%m-%dT%H:%M:%S", &tm_info);

    /* RFC 5424 format:
     * <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID SD MSG */
    snprintf(buf, buf_size,
             "<%d>1 %s.%06ld%+03d:00 %s %s %d - "
             "[quantavirt@" SYSLOG_ENTERPRISE_ID " "
             "module=\"%s\" seq=\"%lu\"] %s",
             priority,
             ts_buf,
             entry->timestamp.tv_nsec / 1000,
             (int)(tm_info.tm_gmtoff / 3600),
             ctx->hostname,
             ctx->ident,
             (int)getpid(),
             entry->module,
             (unsigned long)entry->sequence,
             entry->message);
}

/* ===========================================================================
 * Sink Callbacks
 * ===========================================================================
 */

static int syslog_sink_write(void *ctx_ptr, const log_entry_t *entry)
{
    syslog_ctx_t *ctx = (syslog_ctx_t *)ctx_ptr;
    char msg[SYSLOG_MSG_MAX];

    if (!ctx || !ctx->initialized) {
        return -EINVAL;
    }
    if (entry->level < ctx->min_level) {
        return 0;
    }

    syslog_format_rfc5424(ctx, entry, msg, sizeof(msg));
    return syslog_send_message(ctx, msg, strlen(msg));
}

static void syslog_sink_flush(void *ctx_ptr)
{
    /* UDP/Unix sockets don't buffer, nothing to flush */
    (void)ctx_ptr;
}

static void syslog_sink_close(void *ctx_ptr)
{
    syslog_ctx_t *ctx = (syslog_ctx_t *)ctx_ptr;

    if (!ctx) {
        return;
    }

    if (ctx->socket_fd >= 0) {
        close(ctx->socket_fd);
        ctx->socket_fd = -1;
    }

    ctx->initialized = 0;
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

int syslog_logger_init(const char *ident, int min_level)
{
    syslog_ctx_t *ctx;
    int ret;

    ctx = calloc(1, sizeof(syslog_ctx_t));
    if (!ctx) {
        return -ENOMEM;
    }

    strncpy(ctx->ident, ident ? ident : "quantavirt", SYSLOG_IDENT_MAX - 1);
    ctx->facility = SYSLOG_FACILITY_DAEMON;
    ctx->min_level = min_level;
    ctx->transport = SYSLOG_TRANSPORT_UNIX;
    ctx->socket_fd = -1;

    /* Get hostname */
    if (gethostname(ctx->hostname, sizeof(ctx->hostname) - 1) != 0) {
        strncpy(ctx->hostname, "localhost", sizeof(ctx->hostname) - 1);
    }

    ret = syslog_connect_unix(ctx);
    if (ret < 0) {
        free(ctx);
        return ret;
    }

    ctx->initialized = 1;

    ret = logger_register_sink("syslog", ctx,
                               syslog_sink_write,
                               syslog_sink_flush,
                               syslog_sink_close,
                               min_level);
    if (ret < 0) {
        close(ctx->socket_fd);
        free(ctx);
        return ret;
    }

    printf("[SYSLOG] Syslog backend initialized (transport=unix, ident=%s)\n",
           ctx->ident);
    return 0;
}

int syslog_logger_init_udp(const char *ident, const char *host, int port,
                           int min_level)
{
    syslog_ctx_t *ctx;
    int ret;

    if (!host) {
        return -EINVAL;
    }

    ctx = calloc(1, sizeof(syslog_ctx_t));
    if (!ctx) {
        return -ENOMEM;
    }

    strncpy(ctx->ident, ident ? ident : "quantavirt", SYSLOG_IDENT_MAX - 1);
    strncpy(ctx->udp_host, host, sizeof(ctx->udp_host) - 1);
    ctx->udp_port = port > 0 ? port : SYSLOG_DEFAULT_PORT;
    ctx->facility = SYSLOG_FACILITY_DAEMON;
    ctx->min_level = min_level;
    ctx->transport = SYSLOG_TRANSPORT_UDP;
    ctx->socket_fd = -1;

    if (gethostname(ctx->hostname, sizeof(ctx->hostname) - 1) != 0) {
        strncpy(ctx->hostname, "localhost", sizeof(ctx->hostname) - 1);
    }

    ret = syslog_connect_udp(ctx);
    if (ret < 0) {
        free(ctx);
        return ret;
    }

    ctx->initialized = 1;

    ret = logger_register_sink("syslog-udp", ctx,
                               syslog_sink_write,
                               syslog_sink_flush,
                               syslog_sink_close,
                               min_level);
    if (ret < 0) {
        close(ctx->socket_fd);
        free(ctx);
        return ret;
    }

    printf("[SYSLOG] Syslog backend initialized (transport=udp, host=%s:%d)\n",
           host, ctx->udp_port);
    return 0;
}
