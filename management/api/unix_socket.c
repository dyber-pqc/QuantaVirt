/* ===========================================================================
 * QuantaVirt Hypervisor - Unix Domain Socket API
 * File: management/api/unix_socket.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stddef.h>
#include <errno.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <pthread.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define UNIX_SOCK_PATH_MAX          256
#define UNIX_SOCK_DEFAULT_PATH      "/var/run/quantavirt.sock"
#define UNIX_SOCK_MAX_CONNECTIONS   32
#define UNIX_SOCK_BACKLOG           16
#define UNIX_SOCK_MAX_MSG_SIZE      (1024 * 1024)   /* 1 MB */
#define UNIX_SOCK_RECV_BUF_SIZE     8192
#define UNIX_SOCK_FRAME_HEADER_SIZE 4   /* 4-byte length prefix */
#define UNIX_SOCK_MAX_HANDLERS      64

/* ===========================================================================
 * Types
 * ===========================================================================
 */

typedef int (*unix_sock_handler_fn)(const char *command, const char *payload,
                                    int payload_len, char **response,
                                    int *response_len, void *ctx);

typedef struct {
    char                    command[128];
    unix_sock_handler_fn    handler;
    void                   *ctx;
    int                     active;
} unix_sock_route_t;

typedef struct {
    int             fd;
    pid_t           peer_pid;
    uid_t           peer_uid;
    gid_t           peer_gid;
    int             authenticated;
    int             active;
    pthread_t       thread;
} unix_sock_client_t;

typedef struct {
    int                     initialized;
    int                     listen_fd;
    char                    socket_path[UNIX_SOCK_PATH_MAX];
    unix_sock_route_t       routes[UNIX_SOCK_MAX_HANDLERS];
    int                     route_count;
    unix_sock_client_t      clients[UNIX_SOCK_MAX_CONNECTIONS];
    int                     client_count;
    pthread_t               accept_thread;
    int                     running;
    pthread_mutex_t         lock;
    uid_t                   allowed_uid;    /* 0 = any */
    gid_t                   allowed_gid;    /* 0 = any */
    uint64_t                messages_handled;
    uint64_t                connections_total;
    uint64_t                auth_failures;
} unix_sock_server_t;

/* ===========================================================================
 * Global State
 * ===========================================================================
 */

static unix_sock_server_t *g_unix = NULL;

/* ===========================================================================
 * Authentication via SO_PEERCRED
 * ===========================================================================
 */

static int unix_sock_authenticate(int client_fd, pid_t *pid, uid_t *uid,
                                  gid_t *gid)
{
    struct ucred cred;
    socklen_t len = sizeof(cred);

    if (getsockopt(client_fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) < 0) {
        printf("[UNIX_SOCK] Failed to get peer credentials: %s\n",
               strerror(errno));
        return -errno;
    }

    *pid = cred.pid;
    *uid = cred.uid;
    *gid = cred.gid;

    printf("[UNIX_SOCK] Peer credentials: pid=%d, uid=%d, gid=%d\n",
           cred.pid, cred.uid, cred.gid);

    /* Check allowed UID/GID if configured */
    if (g_unix->allowed_uid != 0 && cred.uid != 0 &&
        cred.uid != g_unix->allowed_uid) {
        printf("[UNIX_SOCK] Auth rejected: uid %d not allowed\n", cred.uid);
        return -EACCES;
    }

    if (g_unix->allowed_gid != 0 && cred.gid != 0 &&
        cred.gid != g_unix->allowed_gid) {
        printf("[UNIX_SOCK] Auth rejected: gid %d not allowed\n", cred.gid);
        return -EACCES;
    }

    return 0;
}

/* ===========================================================================
 * Framed Message Protocol
 * ===========================================================================
 */

static int unix_sock_send_frame(int fd, const char *data, int data_len)
{
    uint8_t header[UNIX_SOCK_FRAME_HEADER_SIZE];
    ssize_t sent;

    if (data_len > UNIX_SOCK_MAX_MSG_SIZE) {
        return -E2BIG;
    }

    /* 4-byte big-endian length prefix */
    header[0] = (uint8_t)((data_len >> 24) & 0xFF);
    header[1] = (uint8_t)((data_len >> 16) & 0xFF);
    header[2] = (uint8_t)((data_len >> 8) & 0xFF);
    header[3] = (uint8_t)(data_len & 0xFF);

    /* Send header */
    sent = write(fd, header, UNIX_SOCK_FRAME_HEADER_SIZE);
    if (sent != UNIX_SOCK_FRAME_HEADER_SIZE) {
        return -errno;
    }

    /* Send data */
    if (data_len > 0) {
        int total_sent = 0;
        while (total_sent < data_len) {
            sent = write(fd, data + total_sent, data_len - total_sent);
            if (sent <= 0) {
                return -errno;
            }
            total_sent += (int)sent;
        }
    }

    return data_len;
}

static int unix_sock_recv_frame(int fd, char **data, int *data_len)
{
    uint8_t header[UNIX_SOCK_FRAME_HEADER_SIZE];
    uint32_t msg_len;
    int total_read;
    ssize_t n;

    /* Read length header */
    total_read = 0;
    while (total_read < UNIX_SOCK_FRAME_HEADER_SIZE) {
        n = read(fd, header + total_read,
                 UNIX_SOCK_FRAME_HEADER_SIZE - total_read);
        if (n <= 0) {
            return n == 0 ? -ECONNRESET : -errno;
        }
        total_read += (int)n;
    }

    msg_len = ((uint32_t)header[0] << 24) |
              ((uint32_t)header[1] << 16) |
              ((uint32_t)header[2] << 8) |
              ((uint32_t)header[3]);

    if (msg_len > UNIX_SOCK_MAX_MSG_SIZE) {
        return -E2BIG;
    }

    /* Read message body */
    *data = calloc(1, msg_len + 1);
    if (!*data) {
        return -ENOMEM;
    }

    total_read = 0;
    while (total_read < (int)msg_len) {
        n = read(fd, *data + total_read, (int)msg_len - total_read);
        if (n <= 0) {
            free(*data);
            *data = NULL;
            return n == 0 ? -ECONNRESET : -errno;
        }
        total_read += (int)n;
    }

    *data_len = (int)msg_len;
    return 0;
}

/* ===========================================================================
 * Command Dispatch
 * ===========================================================================
 */

static int unix_sock_extract_command(const char *json, char *command,
                                     int cmd_size)
{
    /* Simple extraction of "command" field from JSON.
     * Look for "command": "..." pattern */
    const char *p = strstr(json, "\"command\"");
    const char *start, *end;

    if (!p) {
        return -EINVAL;
    }

    p = strchr(p + 9, '"');
    if (!p) {
        return -EINVAL;
    }
    p++; /* Skip opening quote */

    start = p;
    end = strchr(start, '"');
    if (!end) {
        return -EINVAL;
    }

    {
        int len = (int)(end - start);
        if (len >= cmd_size) {
            len = cmd_size - 1;
        }
        memcpy(command, start, len);
        command[len] = '\0';
    }

    return 0;
}

static int unix_sock_dispatch(const char *message, int msg_len,
                              char **response, int *resp_len)
{
    char command[128];
    int i, ret;

    /* Extract command from JSON message */
    ret = unix_sock_extract_command(message, command, sizeof(command));
    if (ret < 0) {
        *response = strdup("{\"error\": \"missing_command\", "
                           "\"message\": \"no command field in request\"}\n");
        *resp_len = (int)strlen(*response);
        return 0;
    }

    /* Find handler */
    for (i = 0; i < g_unix->route_count; i++) {
        unix_sock_route_t *route = &g_unix->routes[i];
        if (!route->active) {
            continue;
        }
        if (strcmp(route->command, command) == 0) {
            return route->handler(command, message, msg_len,
                                  response, resp_len, route->ctx);
        }
    }

    /* No handler found */
    {
        char err[256];
        snprintf(err, sizeof(err),
                 "{\"error\": \"unknown_command\", "
                 "\"command\": \"%s\"}\n", command);
        *response = strdup(err);
        *resp_len = (int)strlen(*response);
    }
    return 0;
}

/* ===========================================================================
 * Client Handler
 * ===========================================================================
 */

static void *unix_sock_client_thread(void *arg)
{
    unix_sock_client_t *client = (unix_sock_client_t *)arg;

    printf("[UNIX_SOCK] Client connected: pid=%d, uid=%d\n",
           client->peer_pid, client->peer_uid);

    while (g_unix && g_unix->running && client->active) {
        char *message = NULL;
        int msg_len = 0;
        char *response = NULL;
        int resp_len = 0;
        int ret;

        ret = unix_sock_recv_frame(client->fd, &message, &msg_len);
        if (ret < 0) {
            if (ret == -ECONNRESET) {
                printf("[UNIX_SOCK] Client disconnected: pid=%d\n",
                       client->peer_pid);
            }
            break;
        }

        /* Dispatch command */
        ret = unix_sock_dispatch(message, msg_len, &response, &resp_len);
        free(message);

        if (response) {
            unix_sock_send_frame(client->fd, response, resp_len);
            free(response);
        }

        if (g_unix) {
            pthread_mutex_lock(&g_unix->lock);
            g_unix->messages_handled++;
            pthread_mutex_unlock(&g_unix->lock);
        }
    }

    close(client->fd);
    client->fd = -1;
    client->active = 0;

    return NULL;
}

/* ===========================================================================
 * Accept Thread
 * ===========================================================================
 */

static void *unix_sock_accept_thread(void *arg)
{
    unix_sock_server_t *srv = (unix_sock_server_t *)arg;

    printf("[UNIX_SOCK] Listening on %s\n", srv->socket_path);

    while (srv->running) {
        struct sockaddr_un client_addr;
        socklen_t addr_len = sizeof(client_addr);
        int client_fd;
        unix_sock_client_t *client = NULL;
        pid_t pid;
        uid_t uid;
        gid_t gid;
        int i;

        client_fd = accept(srv->listen_fd,
                           (struct sockaddr *)&client_addr, &addr_len);
        if (client_fd < 0) {
            if (srv->running) {
                printf("[UNIX_SOCK] Accept error: %s\n", strerror(errno));
            }
            continue;
        }

        /* Authenticate peer */
        if (unix_sock_authenticate(client_fd, &pid, &uid, &gid) < 0) {
            pthread_mutex_lock(&srv->lock);
            srv->auth_failures++;
            pthread_mutex_unlock(&srv->lock);
            close(client_fd);
            continue;
        }

        /* Find a free client slot */
        pthread_mutex_lock(&srv->lock);
        for (i = 0; i < UNIX_SOCK_MAX_CONNECTIONS; i++) {
            if (!srv->clients[i].active) {
                client = &srv->clients[i];
                break;
            }
        }

        if (!client) {
            pthread_mutex_unlock(&srv->lock);
            printf("[UNIX_SOCK] Max connections reached, rejecting\n");
            close(client_fd);
            continue;
        }

        memset(client, 0, sizeof(unix_sock_client_t));
        client->fd = client_fd;
        client->peer_pid = pid;
        client->peer_uid = uid;
        client->peer_gid = gid;
        client->authenticated = 1;
        client->active = 1;
        srv->connections_total++;

        pthread_mutex_unlock(&srv->lock);

        /* Start client handler thread */
        if (pthread_create(&client->thread, NULL,
                           unix_sock_client_thread, client) != 0) {
            client->active = 0;
            close(client_fd);
            continue;
        }
        pthread_detach(client->thread);
    }

    return NULL;
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

int unix_sock_server_init(const char *socket_path)
{
    struct sockaddr_un addr;

    if (g_unix) {
        return -EINVAL;
    }

    g_unix = calloc(1, sizeof(unix_sock_server_t));
    if (!g_unix) {
        return -ENOMEM;
    }

    strncpy(g_unix->socket_path,
            socket_path ? socket_path : UNIX_SOCK_DEFAULT_PATH,
            UNIX_SOCK_PATH_MAX - 1);

    if (pthread_mutex_init(&g_unix->lock, NULL) != 0) {
        free(g_unix);
        g_unix = NULL;
        return -ENOMEM;
    }

    /* Remove existing socket file */
    unlink(g_unix->socket_path);

    g_unix->listen_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (g_unix->listen_fd < 0) {
        int err = errno;
        pthread_mutex_destroy(&g_unix->lock);
        free(g_unix);
        g_unix = NULL;
        return -err;
    }

    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, g_unix->socket_path,
            sizeof(addr.sun_path) - 1);

    if (bind(g_unix->listen_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        int err = errno;
        close(g_unix->listen_fd);
        pthread_mutex_destroy(&g_unix->lock);
        free(g_unix);
        g_unix = NULL;
        return -err;
    }

    if (listen(g_unix->listen_fd, UNIX_SOCK_BACKLOG) < 0) {
        int err = errno;
        close(g_unix->listen_fd);
        unlink(g_unix->socket_path);
        pthread_mutex_destroy(&g_unix->lock);
        free(g_unix);
        g_unix = NULL;
        return -err;
    }

    g_unix->initialized = 1;

    printf("[UNIX_SOCK] Unix socket server initialized (path=%s)\n",
           g_unix->socket_path);
    return 0;
}

int unix_sock_server_start(void)
{
    if (!g_unix || !g_unix->initialized) {
        return -EINVAL;
    }
    if (g_unix->running) {
        return 0;
    }

    g_unix->running = 1;

    if (pthread_create(&g_unix->accept_thread, NULL,
                       unix_sock_accept_thread, g_unix) != 0) {
        g_unix->running = 0;
        return -errno;
    }

    return 0;
}

void unix_sock_server_stop(void)
{
    if (!g_unix || !g_unix->running) {
        return;
    }

    g_unix->running = 0;

    if (g_unix->listen_fd >= 0) {
        shutdown(g_unix->listen_fd, SHUT_RDWR);
        close(g_unix->listen_fd);
        g_unix->listen_fd = -1;
    }

    pthread_join(g_unix->accept_thread, NULL);
}

void unix_sock_server_shutdown(void)
{
    if (!g_unix) {
        return;
    }

    unix_sock_server_stop();
    unlink(g_unix->socket_path);
    pthread_mutex_destroy(&g_unix->lock);

    printf("[UNIX_SOCK] Server shut down (messages=%lu, connections=%lu)\n",
           (unsigned long)g_unix->messages_handled,
           (unsigned long)g_unix->connections_total);

    free(g_unix);
    g_unix = NULL;
}

int unix_sock_register_handler(const char *command,
                               unix_sock_handler_fn handler,
                               void *ctx)
{
    unix_sock_route_t *route;

    if (!g_unix || !command || !handler) {
        return -EINVAL;
    }

    pthread_mutex_lock(&g_unix->lock);

    if (g_unix->route_count >= UNIX_SOCK_MAX_HANDLERS) {
        pthread_mutex_unlock(&g_unix->lock);
        return -ENOMEM;
    }

    route = &g_unix->routes[g_unix->route_count];
    memset(route, 0, sizeof(unix_sock_route_t));
    strncpy(route->command, command, sizeof(route->command) - 1);
    route->handler = handler;
    route->ctx = ctx;
    route->active = 1;

    g_unix->route_count++;

    pthread_mutex_unlock(&g_unix->lock);

    printf("[UNIX_SOCK] Registered handler: %s\n", command);
    return 0;
}

void unix_sock_set_access(uid_t uid, gid_t gid)
{
    if (!g_unix) {
        return;
    }
    g_unix->allowed_uid = uid;
    g_unix->allowed_gid = gid;
}
