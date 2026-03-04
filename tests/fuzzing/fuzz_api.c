/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - API Fuzzing Tests
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Fuzz testing for the REST/management API layer. Generates random
 * and malformed inputs to exercise error handling, boundary conditions,
 * and robustness of the API request parser.
 */

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* =========================================================================
 * Constants
 * =========================================================================
 */

#define MAX_REQUEST_SIZE    4096
#define MAX_PATH_SIZE       256
#define MAX_BODY_SIZE       2048
#define FUZZ_ITERATIONS     1000

typedef enum {
    HTTP_GET = 0,
    HTTP_POST,
    HTTP_PUT,
    HTTP_DELETE,
    HTTP_PATCH,
    HTTP_METHOD_COUNT
} http_method_t;

typedef enum {
    API_OK = 200,
    API_CREATED = 201,
    API_BAD_REQUEST = 400,
    API_NOT_FOUND = 404,
    API_METHOD_NOT_ALLOWED = 405,
    API_INTERNAL_ERROR = 500
} api_status_t;

/* =========================================================================
 * Mock Structures
 * =========================================================================
 */

typedef struct {
    http_method_t method;
    char path[MAX_PATH_SIZE];
    char body[MAX_BODY_SIZE];
    int body_len;
    int content_length;
} mock_api_request_t;

typedef struct {
    api_status_t status;
    char body[MAX_BODY_SIZE];
    int body_len;
} mock_api_response_t;

/* Simple PRNG for deterministic fuzzing */
static unsigned int g_fuzz_seed = 12345;

static unsigned int fuzz_rand(void) {
    g_fuzz_seed = g_fuzz_seed * 1103515245 + 12345;
    return (g_fuzz_seed >> 16) & 0x7FFF;
}

static void fuzz_seed_set(unsigned int seed) {
    g_fuzz_seed = seed;
}

/* =========================================================================
 * Mock API Handler
 * =========================================================================
 */

static const char *g_valid_paths[] = {
    "/api/v1/vms",
    "/api/v1/vms/create",
    "/api/v1/vms/0/start",
    "/api/v1/vms/0/stop",
    "/api/v1/vms/0/pause",
    "/api/v1/vms/0/status",
    "/api/v1/keys",
    "/api/v1/health",
    NULL
};

static int is_valid_path(const char *path) {
    for (int i = 0; g_valid_paths[i]; i++) {
        if (strcmp(path, g_valid_paths[i]) == 0) return 1;
    }
    return 0;
}

static api_status_t api_handle_request(const mock_api_request_t *req,
                                       mock_api_response_t *resp) {
    if (!req || !resp) return API_INTERNAL_ERROR;
    memset(resp, 0, sizeof(mock_api_response_t));

    /* Validate path */
    if (req->path[0] == '\0' || req->path[0] != '/') {
        resp->status = API_BAD_REQUEST;
        return API_BAD_REQUEST;
    }

    /* Check for path traversal */
    if (strstr(req->path, "..") != NULL) {
        resp->status = API_BAD_REQUEST;
        return API_BAD_REQUEST;
    }

    /* Check path length */
    if (strlen(req->path) >= MAX_PATH_SIZE - 1) {
        resp->status = API_BAD_REQUEST;
        return API_BAD_REQUEST;
    }

    /* Validate method */
    if (req->method < 0 || req->method >= HTTP_METHOD_COUNT) {
        resp->status = API_METHOD_NOT_ALLOWED;
        return API_METHOD_NOT_ALLOWED;
    }

    /* Validate content-length vs body */
    if (req->content_length < 0 || req->content_length > MAX_BODY_SIZE) {
        resp->status = API_BAD_REQUEST;
        return API_BAD_REQUEST;
    }

    /* Route request */
    if (!is_valid_path(req->path)) {
        resp->status = API_NOT_FOUND;
        return API_NOT_FOUND;
    }

    resp->status = API_OK;
    return API_OK;
}

/* =========================================================================
 * Fuzz Input Generators
 * =========================================================================
 */

static void fuzz_generate_path(char *path, int max_len) {
    int strategy = (int)(fuzz_rand() % 6);
    switch (strategy) {
    case 0: /* Valid path */
        strncpy(path, g_valid_paths[fuzz_rand() % 8], (size_t)(max_len - 1));
        break;
    case 1: /* Empty path */
        path[0] = '\0';
        break;
    case 2: /* Path traversal */
        strncpy(path, "/api/../../etc/passwd", (size_t)(max_len - 1));
        break;
    case 3: /* Very long path */
        memset(path, 'A', (size_t)(max_len - 1));
        path[0] = '/';
        path[max_len - 1] = '\0';
        break;
    case 4: /* Random bytes */
        {
            int len = (int)(fuzz_rand() % (unsigned int)(max_len - 1)) + 1;
            for (int i = 0; i < len; i++)
                path[i] = (char)(fuzz_rand() % 256);
            path[len] = '\0';
        }
        break;
    case 5: /* Null bytes in path */
        strncpy(path, "/api/v1\0/vms", (size_t)(max_len - 1));
        break;
    }
}

static void fuzz_generate_request(mock_api_request_t *req) {
    memset(req, 0, sizeof(mock_api_request_t));
    req->method = (http_method_t)(fuzz_rand() % (HTTP_METHOD_COUNT + 2));
    fuzz_generate_path(req->path, MAX_PATH_SIZE);
    req->body_len = (int)(fuzz_rand() % MAX_BODY_SIZE);
    for (int i = 0; i < req->body_len; i++)
        req->body[i] = (char)(fuzz_rand() % 256);
    /* Sometimes mismatch content-length */
    if (fuzz_rand() % 4 == 0)
        req->content_length = (int)(fuzz_rand() % (MAX_BODY_SIZE * 2)) - MAX_BODY_SIZE;
    else
        req->content_length = req->body_len;
}

/* =========================================================================
 * Test Functions
 * =========================================================================
 */

static void test_fuzz_random_requests(void) {
    fuzz_seed_set(42);
    int errors = 0;
    for (int i = 0; i < FUZZ_ITERATIONS; i++) {
        mock_api_request_t req;
        mock_api_response_t resp;
        fuzz_generate_request(&req);
        api_status_t status = api_handle_request(&req, &resp);
        /* API should never crash - all responses should be valid status codes */
        assert(status == API_OK || status == API_CREATED ||
               status == API_BAD_REQUEST || status == API_NOT_FOUND ||
               status == API_METHOD_NOT_ALLOWED || status == API_INTERNAL_ERROR);
        if (status != API_OK) errors++;
    }
    assert(errors > 0); /* We should see some errors from random input */
    printf("  test_fuzz_random_requests: PASSED (%d/%d rejected)\n",
           errors, FUZZ_ITERATIONS);
}

static void test_fuzz_path_traversal(void) {
    const char *traversal_paths[] = {
        "/api/../../../etc/passwd",
        "/api/v1/vms/../../secret",
        "/../../../",
        "/api/v1/../v1/../../../",
        NULL
    };
    for (int i = 0; traversal_paths[i]; i++) {
        mock_api_request_t req;
        mock_api_response_t resp;
        memset(&req, 0, sizeof(req));
        req.method = HTTP_GET;
        strncpy(req.path, traversal_paths[i], MAX_PATH_SIZE - 1);
        api_status_t status = api_handle_request(&req, &resp);
        assert(status == API_BAD_REQUEST);
    }
    printf("  test_fuzz_path_traversal: PASSED\n");
}

static void test_fuzz_invalid_methods(void) {
    mock_api_request_t req;
    mock_api_response_t resp;
    memset(&req, 0, sizeof(req));
    strncpy(req.path, "/api/v1/vms", MAX_PATH_SIZE - 1);
    /* Out-of-range method values */
    req.method = (http_method_t)99;
    assert(api_handle_request(&req, &resp) == API_METHOD_NOT_ALLOWED);
    req.method = (http_method_t)-1;
    assert(api_handle_request(&req, &resp) == API_METHOD_NOT_ALLOWED);
    printf("  test_fuzz_invalid_methods: PASSED\n");
}

static void test_fuzz_oversized_content_length(void) {
    mock_api_request_t req;
    mock_api_response_t resp;
    memset(&req, 0, sizeof(req));
    req.method = HTTP_POST;
    strncpy(req.path, "/api/v1/vms/create", MAX_PATH_SIZE - 1);
    req.content_length = MAX_BODY_SIZE + 1;
    assert(api_handle_request(&req, &resp) == API_BAD_REQUEST);
    req.content_length = -1;
    assert(api_handle_request(&req, &resp) == API_BAD_REQUEST);
    printf("  test_fuzz_oversized_content_length: PASSED\n");
}

static void test_fuzz_empty_path(void) {
    mock_api_request_t req;
    mock_api_response_t resp;
    memset(&req, 0, sizeof(req));
    req.method = HTTP_GET;
    req.path[0] = '\0';
    assert(api_handle_request(&req, &resp) == API_BAD_REQUEST);
    printf("  test_fuzz_empty_path: PASSED\n");
}

static void test_fuzz_null_request(void) {
    mock_api_response_t resp;
    assert(api_handle_request(NULL, &resp) == API_INTERNAL_ERROR);
    mock_api_request_t req;
    memset(&req, 0, sizeof(req));
    assert(api_handle_request(&req, NULL) == API_INTERNAL_ERROR);
    printf("  test_fuzz_null_request: PASSED\n");
}

static void test_fuzz_valid_paths_accepted(void) {
    for (int i = 0; g_valid_paths[i]; i++) {
        mock_api_request_t req;
        mock_api_response_t resp;
        memset(&req, 0, sizeof(req));
        req.method = HTTP_GET;
        strncpy(req.path, g_valid_paths[i], MAX_PATH_SIZE - 1);
        assert(api_handle_request(&req, &resp) == API_OK);
    }
    printf("  test_fuzz_valid_paths_accepted: PASSED\n");
}

static void test_fuzz_deterministic_replay(void) {
    /* Run twice with same seed, results should match */
    api_status_t results1[100], results2[100];
    fuzz_seed_set(9999);
    for (int i = 0; i < 100; i++) {
        mock_api_request_t req;
        mock_api_response_t resp;
        fuzz_generate_request(&req);
        results1[i] = api_handle_request(&req, &resp);
    }
    fuzz_seed_set(9999);
    for (int i = 0; i < 100; i++) {
        mock_api_request_t req;
        mock_api_response_t resp;
        fuzz_generate_request(&req);
        results2[i] = api_handle_request(&req, &resp);
    }
    assert(memcmp(results1, results2, sizeof(results1)) == 0);
    printf("  test_fuzz_deterministic_replay: PASSED\n");
}

/* =========================================================================
 * Main
 * =========================================================================
 */

int main(void) {
    printf("=== API Fuzzing Tests ===\n");

    test_fuzz_random_requests();
    test_fuzz_path_traversal();
    test_fuzz_invalid_methods();
    test_fuzz_oversized_content_length();
    test_fuzz_empty_path();
    test_fuzz_null_request();
    test_fuzz_valid_paths_accepted();
    test_fuzz_deterministic_replay();

    printf("=== All 8 API Fuzzing tests PASSED ===\n");
    return 0;
}
