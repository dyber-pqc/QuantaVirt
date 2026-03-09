/* ===========================================================================
 * QuantaVirt Userspace Test - REST API Parser & Route Matching
 * File: tests/userspace/rest_api_test.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Exercises the HTTP/1.1 parser, route matcher, and response formatter in
 * management/api/rest_server.c.  Static functions are made visible by
 * including the .c file directly into this translation unit.
 *
 * Build: make rest_api_test
 * Run:   ./rest_api_test
 * ===========================================================================
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

/* Pull in the source directly so static functions are accessible */
#include "../../management/api/rest_server.c"

/* ======================================================================= */
/* Test Harness                                                             */
/* ======================================================================= */

static int tests_run    = 0;
static int tests_passed = 0;

#define RUN_TEST(name) do {                           \
    tests_run++;                                      \
    printf("  %-52s ", #name);                        \
    if (name()) {                                     \
        tests_passed++;                               \
        printf("PASSED\n");                           \
    } else {                                          \
        printf("FAILED\n");                           \
    }                                                 \
} while (0)

/* ======================================================================= */
/* 1. parse_method() tests                                                  */
/* ======================================================================= */

static int test_parse_method_get(void)
{
    return parse_method("GET") == HTTP_GET;
}

static int test_parse_method_post(void)
{
    return parse_method("POST") == HTTP_POST;
}

static int test_parse_method_put(void)
{
    return parse_method("PUT") == HTTP_PUT;
}

static int test_parse_method_delete(void)
{
    return parse_method("DELETE") == HTTP_DELETE;
}

static int test_parse_method_patch(void)
{
    return parse_method("PATCH") == HTTP_PATCH;
}

static int test_parse_method_options(void)
{
    return parse_method("OPTIONS") == HTTP_OPTIONS;
}

static int test_parse_method_invalid(void)
{
    return parse_method("FOOBAR") == -1;
}

/* ======================================================================= */
/* 2. rest_parse_request_line() tests                                       */
/* ======================================================================= */

static int test_request_line_get(void)
{
    http_request_t req;
    memset(&req, 0, sizeof(req));
    int ret = rest_parse_request_line("GET /api/v1/vms HTTP/1.1", &req);
    return ret == 0 &&
           req.method == HTTP_GET &&
           strcmp(req.path, "/api/v1/vms") == 0 &&
           strcmp(req.version, "HTTP/1.1") == 0;
}

static int test_request_line_post(void)
{
    http_request_t req;
    memset(&req, 0, sizeof(req));
    int ret = rest_parse_request_line("POST /api/v1/vms HTTP/1.1", &req);
    return ret == 0 && req.method == HTTP_POST &&
           strcmp(req.path, "/api/v1/vms") == 0;
}

static int test_request_line_delete(void)
{
    http_request_t req;
    memset(&req, 0, sizeof(req));
    int ret = rest_parse_request_line("DELETE /api/v1/vms/5 HTTP/1.1", &req);
    return ret == 0 && req.method == HTTP_DELETE &&
           strcmp(req.path, "/api/v1/vms/5") == 0;
}

static int test_request_line_query_string(void)
{
    http_request_t req;
    memset(&req, 0, sizeof(req));
    int ret = rest_parse_request_line(
        "GET /api/v1/vms?status=running&limit=10 HTTP/1.1", &req);
    return ret == 0 &&
           req.method == HTTP_GET &&
           strcmp(req.path, "/api/v1/vms") == 0 &&
           strcmp(req.query_string, "status=running&limit=10") == 0;
}

static int test_request_line_no_version(void)
{
    http_request_t req;
    memset(&req, 0, sizeof(req));
    /* sscanf parses 2 tokens — still valid (n >= 2) */
    int ret = rest_parse_request_line("GET /index.html", &req);
    return ret == 0 && req.method == HTTP_GET &&
           strcmp(req.path, "/index.html") == 0;
}

static int test_request_line_malformed(void)
{
    http_request_t req;
    memset(&req, 0, sizeof(req));
    /* Only 1 token -> n < 2 -> -EINVAL */
    int ret = rest_parse_request_line("GARBAGE", &req);
    return ret < 0;
}

static int test_request_line_bad_method(void)
{
    http_request_t req;
    memset(&req, 0, sizeof(req));
    /* parse_method("XYZZY") returns -1 -> -EINVAL */
    int ret = rest_parse_request_line("XYZZY /path HTTP/1.1", &req);
    return ret < 0;
}

static int test_request_line_root_path(void)
{
    http_request_t req;
    memset(&req, 0, sizeof(req));
    int ret = rest_parse_request_line("GET / HTTP/1.0", &req);
    return ret == 0 && strcmp(req.path, "/") == 0 &&
           strcmp(req.version, "HTTP/1.0") == 0;
}

/* ======================================================================= */
/* 3. rest_parse_header() tests                                             */
/* ======================================================================= */

static int test_header_basic(void)
{
    http_header_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    int ret = rest_parse_header("Content-Type: application/json", &hdr);
    return ret == 0 &&
           strcmp(hdr.name, "Content-Type") == 0 &&
           strcmp(hdr.value, "application/json") == 0;
}

static int test_header_whitespace_trim(void)
{
    http_header_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    int ret = rest_parse_header("Host:   example.com   ", &hdr);
    return ret == 0 &&
           strcmp(hdr.name, "Host") == 0 &&
           strcmp(hdr.value, "example.com") == 0;
}

static int test_header_no_colon(void)
{
    http_header_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    int ret = rest_parse_header("InvalidHeader", &hdr);
    return ret < 0;  /* -EINVAL */
}

static int test_header_empty_value(void)
{
    http_header_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    int ret = rest_parse_header("X-Empty:", &hdr);
    return ret == 0 &&
           strcmp(hdr.name, "X-Empty") == 0 &&
           strlen(hdr.value) == 0;
}

static int test_header_crlf_trim(void)
{
    http_header_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    int ret = rest_parse_header("Accept: text/html\r\n", &hdr);
    return ret == 0 &&
           strcmp(hdr.name, "Accept") == 0 &&
           strcmp(hdr.value, "text/html") == 0;
}

static int test_header_tab_after_colon(void)
{
    http_header_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    int ret = rest_parse_header("Authorization:\tBearer tok123", &hdr);
    return ret == 0 &&
           strcmp(hdr.name, "Authorization") == 0 &&
           strcmp(hdr.value, "Bearer tok123") == 0;
}

/* ======================================================================= */
/* 4. rest_parse_request() — full HTTP request                              */
/* ======================================================================= */

static int test_full_request_get(void)
{
    const char *raw =
        "GET /api/v1/vms HTTP/1.1\r\n"
        "Host: localhost:8080\r\n"
        "Accept: application/json\r\n"
        "\r\n";
    http_request_t req;
    int ret = rest_parse_request(raw, (int)strlen(raw), &req);
    int ok = (ret == 0 &&
              req.method == HTTP_GET &&
              strcmp(req.path, "/api/v1/vms") == 0 &&
              req.header_count == 2 &&
              req.body == NULL &&
              req.content_length == 0);
    return ok;
}

static int test_full_request_post_body(void)
{
    const char *body = "{\"name\":\"test-vm\",\"vcpus\":2}";
    int body_len = (int)strlen(body);
    char raw[1024];
    snprintf(raw, sizeof(raw),
             "POST /api/v1/vms HTTP/1.1\r\n"
             "Host: localhost:8080\r\n"
             "Content-Type: application/json\r\n"
             "Content-Length: %d\r\n"
             "\r\n"
             "%s", body_len, body);

    http_request_t req;
    int ret = rest_parse_request(raw, (int)strlen(raw), &req);
    int ok = (ret == 0 &&
              req.method == HTTP_POST &&
              strcmp(req.path, "/api/v1/vms") == 0 &&
              req.header_count == 3 &&
              req.content_length == body_len &&
              strcmp(req.content_type, "application/json") == 0 &&
              req.body != NULL &&
              req.body_len == body_len &&
              strstr(req.body, "\"name\":\"test-vm\"") != NULL);
    free(req.body);
    return ok;
}

static int test_full_request_multiple_headers(void)
{
    const char *raw =
        "GET /health HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "Accept: */*\r\n"
        "User-Agent: test/1.0\r\n"
        "Authorization: Bearer token123\r\n"
        "X-Request-ID: abc-def-ghi\r\n"
        "\r\n";
    http_request_t req;
    int ret = rest_parse_request(raw, (int)strlen(raw), &req);
    return ret == 0 && req.header_count == 5;
}

static int test_full_request_content_length(void)
{
    /* PUT with exact 42-byte body */
    char body[43];
    memset(body, 'x', 42);
    body[42] = '\0';

    char raw[512];
    snprintf(raw, sizeof(raw),
             "PUT /api/v1/vms/1 HTTP/1.1\r\n"
             "Content-Length: 42\r\n"
             "\r\n"
             "%s", body);

    http_request_t req;
    int ret = rest_parse_request(raw, (int)strlen(raw), &req);
    int ok = (ret == 0 &&
              req.content_length == 42 &&
              req.body != NULL &&
              req.body_len == 42);
    free(req.body);
    return ok;
}

static int test_full_request_delete_no_body(void)
{
    const char *raw =
        "DELETE /api/v1/vms/5 HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "\r\n";
    http_request_t req;
    int ret = rest_parse_request(raw, (int)strlen(raw), &req);
    return ret == 0 &&
           req.method == HTTP_DELETE &&
           strcmp(req.path, "/api/v1/vms/5") == 0 &&
           req.body == NULL;
}

static int test_full_request_options(void)
{
    const char *raw =
        "OPTIONS /api/v1/vms HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "Origin: http://example.com\r\n"
        "\r\n";
    http_request_t req;
    int ret = rest_parse_request(raw, (int)strlen(raw), &req);
    return ret == 0 && req.method == HTTP_OPTIONS;
}

static int test_full_request_content_type_extract(void)
{
    const char *raw =
        "PATCH /api/v1/vms/1 HTTP/1.1\r\n"
        "Content-Type: text/plain\r\n"
        "Content-Length: 5\r\n"
        "\r\n"
        "hello";
    http_request_t req;
    int ret = rest_parse_request(raw, (int)strlen(raw), &req);
    int ok = (ret == 0 &&
              strcmp(req.content_type, "text/plain") == 0 &&
              req.body != NULL &&
              req.body_len == 5 &&
              memcmp(req.body, "hello", 5) == 0);
    free(req.body);
    return ok;
}

static int test_full_request_query_preserved(void)
{
    const char *raw =
        "GET /api/v1/vms?name=web&state=running HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "\r\n";
    http_request_t req;
    int ret = rest_parse_request(raw, (int)strlen(raw), &req);
    return ret == 0 &&
           strcmp(req.path, "/api/v1/vms") == 0 &&
           strcmp(req.query_string, "name=web&state=running") == 0;
}

/* ======================================================================= */
/* 5. http_status_text() tests                                              */
/* ======================================================================= */

static int test_status_200(void)
{
    return strcmp(http_status_text(200), "OK") == 0;
}

static int test_status_201(void)
{
    return strcmp(http_status_text(201), "Created") == 0;
}

static int test_status_204(void)
{
    return strcmp(http_status_text(204), "No Content") == 0;
}

static int test_status_400(void)
{
    return strcmp(http_status_text(400), "Bad Request") == 0;
}

static int test_status_404(void)
{
    return strcmp(http_status_text(404), "Not Found") == 0;
}

static int test_status_500(void)
{
    return strcmp(http_status_text(500), "Internal Server Error") == 0;
}

static int test_status_unknown(void)
{
    return strcmp(http_status_text(999), "Unknown") == 0;
}

/* ======================================================================= */
/* 6. rest_find_route() tests                                               */
/* ======================================================================= */

static int dummy_handler(const http_request_t *req,
                          http_response_t *resp, void *ctx)
{
    (void)req; (void)resp; (void)ctx;
    return 0;
}

static int test_route_exact_match(void)
{
    rest_server_t srv;
    memset(&srv, 0, sizeof(srv));

    srv.routes[0].method = HTTP_GET;
    strncpy(srv.routes[0].path, "/api/v1/vms", REST_MAX_PATH_LEN - 1);
    srv.routes[0].handler = dummy_handler;
    srv.routes[0].active = 1;
    srv.route_count = 1;

    route_t *r = rest_find_route(&srv, HTTP_GET, "/api/v1/vms");
    return r != NULL && r == &srv.routes[0];
}

static int test_route_wildcard_match(void)
{
    rest_server_t srv;
    memset(&srv, 0, sizeof(srv));

    srv.routes[0].method = HTTP_GET;
    strncpy(srv.routes[0].path, "/api/v1/vms/*", REST_MAX_PATH_LEN - 1);
    srv.routes[0].handler = dummy_handler;
    srv.routes[0].active = 1;
    srv.route_count = 1;

    route_t *r = rest_find_route(&srv, HTTP_GET, "/api/v1/vms/123");
    return r != NULL && r == &srv.routes[0];
}

static int test_route_exact_over_wildcard(void)
{
    rest_server_t srv;
    memset(&srv, 0, sizeof(srv));

    /* Wildcard first */
    srv.routes[0].method = HTTP_GET;
    strncpy(srv.routes[0].path, "/api/v1/vms/*", REST_MAX_PATH_LEN - 1);
    srv.routes[0].handler = dummy_handler;
    srv.routes[0].active = 1;

    /* Exact second */
    srv.routes[1].method = HTTP_GET;
    strncpy(srv.routes[1].path, "/api/v1/vms/list", REST_MAX_PATH_LEN - 1);
    srv.routes[1].handler = dummy_handler;
    srv.routes[1].active = 1;

    srv.route_count = 2;

    /* Exact match should be returned over wildcard */
    route_t *r = rest_find_route(&srv, HTTP_GET, "/api/v1/vms/list");
    return r == &srv.routes[1];
}

static int test_route_no_match(void)
{
    rest_server_t srv;
    memset(&srv, 0, sizeof(srv));

    srv.routes[0].method = HTTP_GET;
    strncpy(srv.routes[0].path, "/api/v1/vms", REST_MAX_PATH_LEN - 1);
    srv.routes[0].handler = dummy_handler;
    srv.routes[0].active = 1;
    srv.route_count = 1;

    route_t *r = rest_find_route(&srv, HTTP_GET, "/api/v1/hosts");
    return r == NULL;
}

static int test_route_method_mismatch(void)
{
    rest_server_t srv;
    memset(&srv, 0, sizeof(srv));

    srv.routes[0].method = HTTP_GET;
    strncpy(srv.routes[0].path, "/api/v1/vms", REST_MAX_PATH_LEN - 1);
    srv.routes[0].handler = dummy_handler;
    srv.routes[0].active = 1;
    srv.route_count = 1;

    /* POST to a GET-only route */
    route_t *r = rest_find_route(&srv, HTTP_POST, "/api/v1/vms");
    return r == NULL;
}

static int test_route_inactive(void)
{
    rest_server_t srv;
    memset(&srv, 0, sizeof(srv));

    srv.routes[0].method = HTTP_GET;
    strncpy(srv.routes[0].path, "/api/v1/vms", REST_MAX_PATH_LEN - 1);
    srv.routes[0].handler = dummy_handler;
    srv.routes[0].active = 0;  /* Deactivated */
    srv.route_count = 1;

    route_t *r = rest_find_route(&srv, HTTP_GET, "/api/v1/vms");
    return r == NULL;
}

static int test_route_multiple_methods(void)
{
    rest_server_t srv;
    memset(&srv, 0, sizeof(srv));

    srv.routes[0].method = HTTP_GET;
    strncpy(srv.routes[0].path, "/api/v1/vms", REST_MAX_PATH_LEN - 1);
    srv.routes[0].handler = dummy_handler;
    srv.routes[0].active = 1;

    srv.routes[1].method = HTTP_POST;
    strncpy(srv.routes[1].path, "/api/v1/vms", REST_MAX_PATH_LEN - 1);
    srv.routes[1].handler = dummy_handler;
    srv.routes[1].active = 1;

    srv.routes[2].method = HTTP_DELETE;
    strncpy(srv.routes[2].path, "/api/v1/vms/*", REST_MAX_PATH_LEN - 1);
    srv.routes[2].handler = dummy_handler;
    srv.routes[2].active = 1;

    srv.route_count = 3;

    /* Each method resolves correctly */
    route_t *rg = rest_find_route(&srv, HTTP_GET, "/api/v1/vms");
    route_t *rp = rest_find_route(&srv, HTTP_POST, "/api/v1/vms");
    route_t *rd = rest_find_route(&srv, HTTP_DELETE, "/api/v1/vms/42");

    return rg == &srv.routes[0] &&
           rp == &srv.routes[1] &&
           rd == &srv.routes[2];
}

/* ======================================================================= */
/* 7. Response formatting tests                                             */
/* ======================================================================= */

static int test_response_init(void)
{
    http_response_t resp;
    rest_response_init(&resp);
    return resp.status_code == 200 &&
           strcmp(resp.content_type, "application/json") == 0 &&
           resp.header_count == 0 &&
           resp.body == NULL;
}

static int test_response_set_status(void)
{
    http_response_t resp;
    rest_response_init(&resp);
    rest_response_set_status(&resp, 404);
    return resp.status_code == 404 &&
           strcmp(resp.status_text, "Not Found") == 0;
}

static int test_response_set_body(void)
{
    http_response_t resp;
    rest_response_init(&resp);
    rest_response_set_body(&resp, "{\"status\":\"ok\"}");
    int ok = (resp.body != NULL &&
              strcmp(resp.body, "{\"status\":\"ok\"}") == 0 &&
              resp.body_len == (int)strlen("{\"status\":\"ok\"}"));
    free(resp.body);
    return ok;
}

static int test_response_add_header(void)
{
    http_response_t resp;
    rest_response_init(&resp);
    rest_response_add_header(&resp, "X-Custom", "test-value");
    return resp.header_count == 1 &&
           strcmp(resp.headers[0].name, "X-Custom") == 0 &&
           strcmp(resp.headers[0].value, "test-value") == 0;
}

static int test_response_body_replace(void)
{
    http_response_t resp;
    rest_response_init(&resp);
    rest_response_set_body(&resp, "first");
    rest_response_set_body(&resp, "second");
    int ok = (resp.body != NULL &&
              strcmp(resp.body, "second") == 0 &&
              resp.body_len == 6);
    free(resp.body);
    return ok;
}

static int test_response_multiple_headers(void)
{
    http_response_t resp;
    rest_response_init(&resp);
    rest_response_add_header(&resp, "X-One", "1");
    rest_response_add_header(&resp, "X-Two", "2");
    rest_response_add_header(&resp, "X-Three", "3");
    return resp.header_count == 3 &&
           strcmp(resp.headers[2].name, "X-Three") == 0;
}

/* ======================================================================= */
/* 8. rest_send_response() wire format via pipe                             */
/* ======================================================================= */

static int test_send_response_pipe(void)
{
    int pipefd[2];
    if (pipe(pipefd) < 0) return 0;

    http_response_t resp;
    rest_response_init(&resp);
    rest_response_set_status(&resp, 200);
    rest_response_set_body(&resp, "{\"ok\":true}");
    rest_response_add_header(&resp, "X-Test", "yes");

    int ret = rest_send_response(pipefd[1], &resp);
    close(pipefd[1]);

    /* Read the raw HTTP response from pipe */
    char buf[4096];
    memset(buf, 0, sizeof(buf));
    ssize_t n = read(pipefd[0], buf, sizeof(buf) - 1);
    close(pipefd[0]);
    free(resp.body);

    if (ret <= 0 || n <= 0) return 0;

    /* Verify HTTP response format */
    return (strstr(buf, "HTTP/1.1 200 OK") != NULL &&
            strstr(buf, "Content-Type: application/json") != NULL &&
            strstr(buf, "Content-Length: 11") != NULL &&
            strstr(buf, "Server: QuantaVirt/1.0") != NULL &&
            strstr(buf, "Access-Control-Allow-Origin: *") != NULL &&
            strstr(buf, "X-Test: yes") != NULL &&
            strstr(buf, "{\"ok\":true}") != NULL);
}

static int test_send_response_404(void)
{
    int pipefd[2];
    if (pipe(pipefd) < 0) return 0;

    http_response_t resp;
    rest_response_init(&resp);
    rest_response_set_status(&resp, 404);
    rest_response_set_body(&resp, "{\"error\":\"not_found\"}");

    int ret = rest_send_response(pipefd[1], &resp);
    close(pipefd[1]);

    char buf[4096];
    memset(buf, 0, sizeof(buf));
    ssize_t n = read(pipefd[0], buf, sizeof(buf) - 1);
    close(pipefd[0]);
    free(resp.body);

    if (ret <= 0 || n <= 0) return 0;

    return (strstr(buf, "HTTP/1.1 404 Not Found") != NULL &&
            strstr(buf, "Content-Length: 21") != NULL &&
            strstr(buf, "{\"error\":\"not_found\"}") != NULL);
}

static int test_send_response_empty_body(void)
{
    int pipefd[2];
    if (pipe(pipefd) < 0) return 0;

    http_response_t resp;
    rest_response_init(&resp);
    rest_response_set_status(&resp, 204);
    /* No body set */

    int ret = rest_send_response(pipefd[1], &resp);
    close(pipefd[1]);

    char buf[4096];
    memset(buf, 0, sizeof(buf));
    ssize_t n = read(pipefd[0], buf, sizeof(buf) - 1);
    close(pipefd[0]);

    if (ret <= 0 || n <= 0) return 0;

    return (strstr(buf, "HTTP/1.1 204 No Content") != NULL &&
            strstr(buf, "Content-Length: 0") != NULL);
}

/* ======================================================================= */
/* 9. Built-in handler tests                                                */
/* ======================================================================= */

static int test_handle_options_cors(void)
{
    http_request_t req;
    memset(&req, 0, sizeof(req));
    req.method = HTTP_OPTIONS;
    strcpy(req.path, "/api/v1/vms");

    http_response_t resp;
    rest_response_init(&resp);

    int ret = rest_handle_options(&req, &resp, NULL);
    return ret == 0 && resp.status_code == 204;
}

static int test_handle_not_found(void)
{
    http_request_t req;
    memset(&req, 0, sizeof(req));
    req.method = HTTP_GET;
    strcpy(req.path, "/nonexistent");

    http_response_t resp;
    rest_response_init(&resp);

    int ret = rest_handle_not_found(&req, &resp, NULL);
    int ok = (ret == 0 &&
              resp.status_code == 404 &&
              resp.body != NULL &&
              strstr(resp.body, "not_found") != NULL &&
              strstr(resp.body, "/nonexistent") != NULL);
    free(resp.body);
    return ok;
}

/* ======================================================================= */
/* Main                                                                     */
/* ======================================================================= */

int main(void)
{
    printf("=== QuantaVirt REST API Parser Tests ===\n\n");

    printf("--- Method parsing ---\n");
    RUN_TEST(test_parse_method_get);
    RUN_TEST(test_parse_method_post);
    RUN_TEST(test_parse_method_put);
    RUN_TEST(test_parse_method_delete);
    RUN_TEST(test_parse_method_patch);
    RUN_TEST(test_parse_method_options);
    RUN_TEST(test_parse_method_invalid);

    printf("\n--- Request line parsing ---\n");
    RUN_TEST(test_request_line_get);
    RUN_TEST(test_request_line_post);
    RUN_TEST(test_request_line_delete);
    RUN_TEST(test_request_line_query_string);
    RUN_TEST(test_request_line_no_version);
    RUN_TEST(test_request_line_malformed);
    RUN_TEST(test_request_line_bad_method);
    RUN_TEST(test_request_line_root_path);

    printf("\n--- Header parsing ---\n");
    RUN_TEST(test_header_basic);
    RUN_TEST(test_header_whitespace_trim);
    RUN_TEST(test_header_no_colon);
    RUN_TEST(test_header_empty_value);
    RUN_TEST(test_header_crlf_trim);
    RUN_TEST(test_header_tab_after_colon);

    printf("\n--- Full request parsing ---\n");
    RUN_TEST(test_full_request_get);
    RUN_TEST(test_full_request_post_body);
    RUN_TEST(test_full_request_multiple_headers);
    RUN_TEST(test_full_request_content_length);
    RUN_TEST(test_full_request_delete_no_body);
    RUN_TEST(test_full_request_options);
    RUN_TEST(test_full_request_content_type_extract);
    RUN_TEST(test_full_request_query_preserved);

    printf("\n--- HTTP status text ---\n");
    RUN_TEST(test_status_200);
    RUN_TEST(test_status_201);
    RUN_TEST(test_status_204);
    RUN_TEST(test_status_400);
    RUN_TEST(test_status_404);
    RUN_TEST(test_status_500);
    RUN_TEST(test_status_unknown);

    printf("\n--- Route matching ---\n");
    RUN_TEST(test_route_exact_match);
    RUN_TEST(test_route_wildcard_match);
    RUN_TEST(test_route_exact_over_wildcard);
    RUN_TEST(test_route_no_match);
    RUN_TEST(test_route_method_mismatch);
    RUN_TEST(test_route_inactive);
    RUN_TEST(test_route_multiple_methods);

    printf("\n--- Response formatting ---\n");
    RUN_TEST(test_response_init);
    RUN_TEST(test_response_set_status);
    RUN_TEST(test_response_set_body);
    RUN_TEST(test_response_add_header);
    RUN_TEST(test_response_body_replace);
    RUN_TEST(test_response_multiple_headers);

    printf("\n--- Response wire format ---\n");
    RUN_TEST(test_send_response_pipe);
    RUN_TEST(test_send_response_404);
    RUN_TEST(test_send_response_empty_body);

    printf("\n--- Built-in handlers ---\n");
    RUN_TEST(test_handle_options_cors);
    RUN_TEST(test_handle_not_found);

    printf("\n=== REST API: %d/%d PASSED ===\n",
           tests_passed, tests_run);

    return (tests_passed == tests_run) ? 0 : 1;
}
