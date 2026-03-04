/* ===========================================================================
 * QuantaVirt Hypervisor - REST API Server
 * File: management/api/rest_server.c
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
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <pthread.h>
#include <signal.h>
#include <fcntl.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define REST_MAX_ROUTES             64
#define REST_MAX_HEADERS            32
#define REST_MAX_HEADER_SIZE        4096
#define REST_MAX_BODY_SIZE          (1024 * 1024)  /* 1 MB */
#define REST_MAX_PATH_LEN           256
#define REST_MAX_METHOD_LEN         16
#define REST_MAX_CONNECTIONS        64
#define REST_RECV_BUFFER_SIZE       8192
#define REST_DEFAULT_PORT           8080
#define REST_BACKLOG                128

/* HTTP Methods */
#define HTTP_GET        0
#define HTTP_POST       1
#define HTTP_PUT        2
#define HTTP_DELETE     3
#define HTTP_PATCH      4
#define HTTP_OPTIONS    5

/* ===========================================================================
 * Types
 * ===========================================================================
 */

typedef struct {
    char    name[128];
    char    value[512];
} http_header_t;

typedef struct {
    int             method;
    char            path[REST_MAX_PATH_LEN];
    char            query_string[REST_MAX_PATH_LEN];
    char            version[16];
    http_header_t   headers[REST_MAX_HEADERS];
    int             header_count;
    char           *body;
    int             body_len;
    int             content_length;
    char            content_type[128];
    char            remote_addr[64];
} http_request_t;

typedef struct {
    int             status_code;
    char            status_text[64];
    http_header_t   headers[REST_MAX_HEADERS];
    int             header_count;
    char           *body;
    int             body_len;
    char            content_type[128];
} http_response_t;

typedef int (*route_handler_fn)(const http_request_t *req,
                                http_response_t *resp,
                                void *ctx);

typedef struct {
    int                 method;
    char                path[REST_MAX_PATH_LEN];
    route_handler_fn    handler;
    void               *ctx;
    int                 active;
} route_t;

typedef struct {
    int                 initialized;
    int                 listen_fd;
    int                 port;
    char                bind_addr[64];
    route_t             routes[REST_MAX_ROUTES];
    int                 route_count;
    pthread_t           accept_thread;
    int                 running;
    int                 tls_enabled;
    void               *tls_ctx;    /* Placeholder for TLS context */
    pthread_mutex_t     lock;
    uint64_t            requests_served;
    uint64_t            requests_failed;
    uint64_t            bytes_sent;
    uint64_t            bytes_received;
} rest_server_t;

/* ===========================================================================
 * Global State
 * ===========================================================================
 */

static rest_server_t *g_rest = NULL;

/* ===========================================================================
 * HTTP Status Texts
 * ===========================================================================
 */

static const char *http_status_text(int code)
{
    switch (code) {
    case 200: return "OK";
    case 201: return "Created";
    case 204: return "No Content";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 409: return "Conflict";
    case 413: return "Payload Too Large";
    case 500: return "Internal Server Error";
    case 503: return "Service Unavailable";
    default:  return "Unknown";
    }
}

static int parse_method(const char *method)
{
    if (strcmp(method, "GET") == 0)     return HTTP_GET;
    if (strcmp(method, "POST") == 0)    return HTTP_POST;
    if (strcmp(method, "PUT") == 0)     return HTTP_PUT;
    if (strcmp(method, "DELETE") == 0)  return HTTP_DELETE;
    if (strcmp(method, "PATCH") == 0)   return HTTP_PATCH;
    if (strcmp(method, "OPTIONS") == 0) return HTTP_OPTIONS;
    return -1;
}

/* ===========================================================================
 * Request Parsing
 * ===========================================================================
 */

static int rest_parse_request_line(const char *line, http_request_t *req)
{
    char method[REST_MAX_METHOD_LEN];
    char uri[REST_MAX_PATH_LEN * 2];
    char *query;
    int n;

    n = sscanf(line, "%15s %511s %15s", method, uri, req->version);
    if (n < 2) {
        return -EINVAL;
    }

    req->method = parse_method(method);
    if (req->method < 0) {
        return -EINVAL;
    }

    /* Split URI into path and query string */
    query = strchr(uri, '?');
    if (query) {
        *query = '\0';
        strncpy(req->query_string, query + 1, REST_MAX_PATH_LEN - 1);
    }
    strncpy(req->path, uri, REST_MAX_PATH_LEN - 1);

    return 0;
}

static int rest_parse_header(const char *line, http_header_t *header)
{
    const char *colon;
    const char *value;

    colon = strchr(line, ':');
    if (!colon) {
        return -EINVAL;
    }

    /* Copy header name */
    {
        int name_len = (int)(colon - line);
        if (name_len >= (int)sizeof(header->name)) {
            name_len = (int)sizeof(header->name) - 1;
        }
        memcpy(header->name, line, name_len);
        header->name[name_len] = '\0';
    }

    /* Skip colon and whitespace */
    value = colon + 1;
    while (*value == ' ' || *value == '\t') {
        value++;
    }
    strncpy(header->value, value, sizeof(header->value) - 1);

    /* Trim trailing whitespace */
    {
        int len = (int)strlen(header->value);
        while (len > 0 && (header->value[len - 1] == '\r' ||
                           header->value[len - 1] == '\n' ||
                           header->value[len - 1] == ' ')) {
            header->value[--len] = '\0';
        }
    }

    return 0;
}

static int rest_parse_request(const char *raw, int raw_len,
                              http_request_t *req)
{
    const char *line_start = raw;
    const char *line_end;
    int first_line = 1;
    int header_end = 0;
    int ret;

    memset(req, 0, sizeof(http_request_t));

    while (line_start < raw + raw_len) {
        line_end = strstr(line_start, "\r\n");
        if (!line_end) {
            break;
        }

        if (line_end == line_start) {
            /* Empty line = end of headers */
            header_end = 1;
            line_start = line_end + 2;
            break;
        }

        /* Temporary null-terminate the line */
        {
            char line_buf[REST_MAX_HEADER_SIZE];
            int line_len = (int)(line_end - line_start);
            if (line_len >= REST_MAX_HEADER_SIZE) {
                line_len = REST_MAX_HEADER_SIZE - 1;
            }
            memcpy(line_buf, line_start, line_len);
            line_buf[line_len] = '\0';

            if (first_line) {
                ret = rest_parse_request_line(line_buf, req);
                if (ret < 0) {
                    return ret;
                }
                first_line = 0;
            } else {
                if (req->header_count < REST_MAX_HEADERS) {
                    ret = rest_parse_header(
                        line_buf,
                        &req->headers[req->header_count]);
                    if (ret == 0) {
                        /* Check for Content-Length */
                        if (strcasecmp(req->headers[req->header_count].name,
                                       "Content-Length") == 0) {
                            req->content_length = atoi(
                                req->headers[req->header_count].value);
                        }
                        if (strcasecmp(req->headers[req->header_count].name,
                                       "Content-Type") == 0) {
                            strncpy(req->content_type,
                                    req->headers[req->header_count].value,
                                    sizeof(req->content_type) - 1);
                        }
                        req->header_count++;
                    }
                }
            }
        }

        line_start = line_end + 2;
    }

    /* Extract body */
    if (header_end && req->content_length > 0) {
        int remaining = (int)(raw + raw_len - line_start);
        if (remaining > 0) {
            int body_len = remaining < req->content_length
                           ? remaining : req->content_length;
            if (body_len > REST_MAX_BODY_SIZE) {
                return -E2BIG;
            }
            req->body = calloc(1, body_len + 1);
            if (req->body) {
                memcpy(req->body, line_start, body_len);
                req->body_len = body_len;
            }
        }
    }

    return 0;
}

/* ===========================================================================
 * Response Formatting
 * ===========================================================================
 */

static void rest_response_init(http_response_t *resp)
{
    memset(resp, 0, sizeof(http_response_t));
    resp->status_code = 200;
    strncpy(resp->content_type, "application/json",
            sizeof(resp->content_type) - 1);
}

static void rest_response_set_status(http_response_t *resp, int code)
{
    resp->status_code = code;
    strncpy(resp->status_text, http_status_text(code),
            sizeof(resp->status_text) - 1);
}

static void rest_response_set_body(http_response_t *resp, const char *body)
{
    if (resp->body) {
        free(resp->body);
    }
    if (body) {
        resp->body = strdup(body);
        resp->body_len = (int)strlen(body);
    }
}

static void rest_response_add_header(http_response_t *resp,
                                     const char *name, const char *value)
{
    if (resp->header_count < REST_MAX_HEADERS) {
        strncpy(resp->headers[resp->header_count].name, name,
                sizeof(resp->headers[0].name) - 1);
        strncpy(resp->headers[resp->header_count].value, value,
                sizeof(resp->headers[0].value) - 1);
        resp->header_count++;
    }
}

static int rest_send_response(int client_fd, http_response_t *resp)
{
    char header_buf[4096];
    int header_len;
    int i;
    ssize_t sent;

    header_len = snprintf(header_buf, sizeof(header_buf),
                          "HTTP/1.1 %d %s\r\n"
                          "Content-Type: %s\r\n"
                          "Content-Length: %d\r\n"
                          "Connection: close\r\n"
                          "Server: QuantaVirt/1.0\r\n"
                          "Access-Control-Allow-Origin: *\r\n"
                          "Access-Control-Allow-Methods: "
                          "GET, POST, PUT, DELETE, OPTIONS\r\n"
                          "Access-Control-Allow-Headers: "
                          "Content-Type, Authorization\r\n",
                          resp->status_code,
                          http_status_text(resp->status_code),
                          resp->content_type,
                          resp->body_len);

    /* Add custom headers */
    for (i = 0; i < resp->header_count; i++) {
        header_len += snprintf(header_buf + header_len,
                               sizeof(header_buf) - header_len,
                               "%s: %s\r\n",
                               resp->headers[i].name,
                               resp->headers[i].value);
    }

    header_len += snprintf(header_buf + header_len,
                           sizeof(header_buf) - header_len,
                           "\r\n");

    /* Send headers */
    sent = write(client_fd, header_buf, header_len);
    if (sent < 0) {
        return -errno;
    }

    /* Send body */
    if (resp->body && resp->body_len > 0) {
        sent = write(client_fd, resp->body, resp->body_len);
        if (sent < 0) {
            return -errno;
        }
    }

    return header_len + resp->body_len;
}

/* ===========================================================================
 * Route Matching
 * ===========================================================================
 */

static route_t *rest_find_route(rest_server_t *srv, int method,
                                const char *path)
{
    int i;
    route_t *wildcard_match = NULL;

    for (i = 0; i < srv->route_count; i++) {
        route_t *r = &srv->routes[i];
        if (!r->active) {
            continue;
        }

        /* Check for exact path match */
        if (r->method == method && strcmp(r->path, path) == 0) {
            return r;
        }

        /* Check for prefix match (wildcard routes ending with *) */
        {
            int plen = (int)strlen(r->path);
            if (plen > 0 && r->path[plen - 1] == '*') {
                if (r->method == method &&
                    strncmp(r->path, path, plen - 1) == 0) {
                    wildcard_match = r;
                }
            }
        }
    }

    return wildcard_match;
}

/* ===========================================================================
 * Built-in Handlers
 * ===========================================================================
 */

static int rest_handle_options(const http_request_t *req,
                               http_response_t *resp, void *ctx)
{
    (void)req;
    (void)ctx;
    rest_response_set_status(resp, 204);
    return 0;
}

static int rest_handle_not_found(const http_request_t *req,
                                 http_response_t *resp, void *ctx)
{
    char body[512];
    (void)ctx;

    snprintf(body, sizeof(body),
             "{\"error\": \"not_found\", \"path\": \"%s\"}\n", req->path);
    rest_response_set_status(resp, 404);
    rest_response_set_body(resp, body);
    return 0;
}

/* ===========================================================================
 * Connection Handler
 * ===========================================================================
 */

static void *rest_handle_connection(void *arg)
{
    int client_fd = *(int *)arg;
    char recv_buf[REST_RECV_BUFFER_SIZE];
    int recv_len;
    http_request_t req;
    http_response_t resp;
    route_t *route;
    int bytes_sent;

    free(arg);

    memset(recv_buf, 0, sizeof(recv_buf));
    recv_len = (int)read(client_fd, recv_buf, sizeof(recv_buf) - 1);
    if (recv_len <= 0) {
        close(client_fd);
        return NULL;
    }

    /* Parse request */
    if (rest_parse_request(recv_buf, recv_len, &req) < 0) {
        rest_response_init(&resp);
        rest_response_set_status(&resp, 400);
        rest_response_set_body(&resp,
            "{\"error\": \"bad_request\", \"message\": \"malformed HTTP\"}\n");
        rest_send_response(client_fd, &resp);
        free(resp.body);
        close(client_fd);
        return NULL;
    }

    /* Handle OPTIONS for CORS */
    rest_response_init(&resp);

    if (req.method == HTTP_OPTIONS) {
        rest_handle_options(&req, &resp, NULL);
    } else {
        /* Find matching route */
        route = rest_find_route(g_rest, req.method, req.path);
        if (route && route->handler) {
            route->handler(&req, &resp, route->ctx);
        } else {
            rest_handle_not_found(&req, &resp, NULL);
        }
    }

    /* Send response */
    bytes_sent = rest_send_response(client_fd, &resp);

    /* Update stats */
    if (g_rest) {
        pthread_mutex_lock(&g_rest->lock);
        g_rest->requests_served++;
        if (bytes_sent > 0) {
            g_rest->bytes_sent += bytes_sent;
        }
        g_rest->bytes_received += recv_len;
        pthread_mutex_unlock(&g_rest->lock);
    }

    /* Cleanup */
    free(req.body);
    free(resp.body);
    close(client_fd);

    return NULL;
}

/* ===========================================================================
 * Accept Thread
 * ===========================================================================
 */

static void *rest_accept_thread(void *arg)
{
    rest_server_t *srv = (rest_server_t *)arg;

    printf("[REST] Server listening on %s:%d\n", srv->bind_addr, srv->port);

    while (srv->running) {
        struct sockaddr_in client_addr;
        socklen_t addr_len = sizeof(client_addr);
        int client_fd;
        int *fd_arg;
        pthread_t thread;

        client_fd = accept(srv->listen_fd,
                           (struct sockaddr *)&client_addr, &addr_len);
        if (client_fd < 0) {
            if (srv->running) {
                printf("[REST] Accept error: %s\n", strerror(errno));
            }
            continue;
        }

        /* Spawn handler thread */
        fd_arg = malloc(sizeof(int));
        if (!fd_arg) {
            close(client_fd);
            continue;
        }
        *fd_arg = client_fd;

        if (pthread_create(&thread, NULL, rest_handle_connection,
                           fd_arg) != 0) {
            free(fd_arg);
            close(client_fd);
            continue;
        }
        pthread_detach(thread);
    }

    printf("[REST] Accept thread stopped\n");
    return NULL;
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

int rest_server_init(const char *bind_addr, int port)
{
    struct sockaddr_in addr;
    int opt = 1;

    if (g_rest) {
        return -EINVAL;
    }

    g_rest = calloc(1, sizeof(rest_server_t));
    if (!g_rest) {
        return -ENOMEM;
    }

    g_rest->port = port > 0 ? port : REST_DEFAULT_PORT;
    strncpy(g_rest->bind_addr,
            bind_addr ? bind_addr : "0.0.0.0",
            sizeof(g_rest->bind_addr) - 1);

    if (pthread_mutex_init(&g_rest->lock, NULL) != 0) {
        free(g_rest);
        g_rest = NULL;
        return -ENOMEM;
    }

    /* Create listening socket */
    g_rest->listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (g_rest->listen_fd < 0) {
        int err = errno;
        pthread_mutex_destroy(&g_rest->lock);
        free(g_rest);
        g_rest = NULL;
        return -err;
    }

    setsockopt(g_rest->listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(g_rest->port);
    inet_pton(AF_INET, g_rest->bind_addr, &addr.sin_addr);

    if (bind(g_rest->listen_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        int err = errno;
        close(g_rest->listen_fd);
        pthread_mutex_destroy(&g_rest->lock);
        free(g_rest);
        g_rest = NULL;
        return -err;
    }

    if (listen(g_rest->listen_fd, REST_BACKLOG) < 0) {
        int err = errno;
        close(g_rest->listen_fd);
        pthread_mutex_destroy(&g_rest->lock);
        free(g_rest);
        g_rest = NULL;
        return -err;
    }

    g_rest->initialized = 1;

    printf("[REST] REST server initialized on %s:%d\n",
           g_rest->bind_addr, g_rest->port);
    return 0;
}

int rest_server_start(void)
{
    if (!g_rest || !g_rest->initialized) {
        return -EINVAL;
    }
    if (g_rest->running) {
        return 0;
    }

    g_rest->running = 1;

    if (pthread_create(&g_rest->accept_thread, NULL,
                       rest_accept_thread, g_rest) != 0) {
        g_rest->running = 0;
        return -errno;
    }

    return 0;
}

void rest_server_stop(void)
{
    if (!g_rest || !g_rest->running) {
        return;
    }

    g_rest->running = 0;

    /* Close listening socket to unblock accept */
    if (g_rest->listen_fd >= 0) {
        shutdown(g_rest->listen_fd, SHUT_RDWR);
        close(g_rest->listen_fd);
        g_rest->listen_fd = -1;
    }

    pthread_join(g_rest->accept_thread, NULL);
}

void rest_server_shutdown(void)
{
    if (!g_rest) {
        return;
    }

    rest_server_stop();
    pthread_mutex_destroy(&g_rest->lock);

    printf("[REST] REST server shut down (requests=%lu, bytes_sent=%lu)\n",
           (unsigned long)g_rest->requests_served,
           (unsigned long)g_rest->bytes_sent);

    free(g_rest);
    g_rest = NULL;
}

int rest_server_register_route(int method, const char *path,
                               route_handler_fn handler, void *ctx)
{
    route_t *route;

    if (!g_rest || !path || !handler) {
        return -EINVAL;
    }

    pthread_mutex_lock(&g_rest->lock);

    if (g_rest->route_count >= REST_MAX_ROUTES) {
        pthread_mutex_unlock(&g_rest->lock);
        return -ENOMEM;
    }

    route = &g_rest->routes[g_rest->route_count];
    memset(route, 0, sizeof(route_t));
    route->method = method;
    strncpy(route->path, path, REST_MAX_PATH_LEN - 1);
    route->handler = handler;
    route->ctx = ctx;
    route->active = 1;

    g_rest->route_count++;

    pthread_mutex_unlock(&g_rest->lock);

    printf("[REST] Registered route: %s %s\n",
           method == HTTP_GET ? "GET" :
           method == HTTP_POST ? "POST" :
           method == HTTP_PUT ? "PUT" :
           method == HTTP_DELETE ? "DELETE" : "???",
           path);
    return 0;
}

int rest_server_enable_tls(const char *cert_path, const char *key_path)
{
    if (!g_rest) {
        return -EINVAL;
    }

    /* TLS support is a hook for future implementation.
     * Would integrate with OpenSSL or mbedTLS here. */
    printf("[REST] TLS support requested (cert=%s, key=%s) - "
           "not yet implemented\n",
           cert_path ? cert_path : "(null)",
           key_path ? key_path : "(null)");

    g_rest->tls_enabled = 0;
    return -ENOSYS;
}

void rest_server_get_stats(uint64_t *requests, uint64_t *failed,
                           uint64_t *bytes_sent, uint64_t *bytes_received)
{
    if (!g_rest) {
        if (requests) *requests = 0;
        if (failed) *failed = 0;
        if (bytes_sent) *bytes_sent = 0;
        if (bytes_received) *bytes_received = 0;
        return;
    }

    pthread_mutex_lock(&g_rest->lock);
    if (requests) *requests = g_rest->requests_served;
    if (failed) *failed = g_rest->requests_failed;
    if (bytes_sent) *bytes_sent = g_rest->bytes_sent;
    if (bytes_received) *bytes_received = g_rest->bytes_received;
    pthread_mutex_unlock(&g_rest->lock);
}
