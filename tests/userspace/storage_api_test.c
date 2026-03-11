/* ===========================================================================
 * QuantaVirt Userspace Test — Storage Management API
 * File: tests/userspace/storage_api_test.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Tests storage API lifecycle, disk CRUD, attach/detach state machine,
 * snapshot management, I/O throttling, backend configuration, and
 * format/bus parsing helpers.
 * ===========================================================================
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <errno.h>
#include <time.h>
#include <pthread.h>
#include <stdarg.h>
#include <assert.h>

/* ===========================================================================
 * Mock JSON Implementation
 * ===========================================================================
 * Provides minimal JSON stubs that storage_api.c needs. String/int values
 * are stored in a mock table and looked up by key name.
 * ===========================================================================
 */

struct json_value {
    int refcount; /* 0=static, >0=heap-allocated */
};

typedef struct json_value json_value_t;

#define MOCK_JSON_MAX_FIELDS 32

static struct {
    char key[64];
    char str_val[256];
    int  int_val;
    int  is_string; /* 1=string, 0=int/bool */
} mock_json_fields[MOCK_JSON_MAX_FIELDS];

static int mock_json_field_count = 0;
static struct json_value mock_json_static_obj = {0};
static int mock_json_parse_should_fail = 0;

static void mock_json_reset(void) {
    mock_json_field_count = 0;
    mock_json_parse_should_fail = 0;
}

static void mock_json_set_string(const char *key, const char *val) {
    assert(mock_json_field_count < MOCK_JSON_MAX_FIELDS);
    int i = mock_json_field_count++;
    strncpy(mock_json_fields[i].key, key, 63);
    mock_json_fields[i].key[63] = '\0';
    strncpy(mock_json_fields[i].str_val, val, 255);
    mock_json_fields[i].str_val[255] = '\0';
    mock_json_fields[i].is_string = 1;
}

static void mock_json_set_int(const char *key, int val) {
    assert(mock_json_field_count < MOCK_JSON_MAX_FIELDS);
    int i = mock_json_field_count++;
    strncpy(mock_json_fields[i].key, key, 63);
    mock_json_fields[i].key[63] = '\0';
    mock_json_fields[i].int_val = val;
    mock_json_fields[i].is_string = 0;
}

/* --- JSON API function implementations (satisfy extern declarations) --- */

json_value_t *json_parse(const char *input, char *error_buf, int error_buf_size) {
    (void)error_buf; (void)error_buf_size;
    if (!input || mock_json_parse_should_fail) return NULL;
    return &mock_json_static_obj;
}

void json_value_free(json_value_t *v) {
    if (v && v->refcount > 0) {
        free(v);
    }
}

const char *json_get_string(const json_value_t *obj, const char *key,
                            const char *def) {
    (void)obj;
    for (int i = 0; i < mock_json_field_count; i++) {
        if (mock_json_fields[i].is_string &&
            strcmp(mock_json_fields[i].key, key) == 0) {
            return mock_json_fields[i].str_val;
        }
    }
    return def;
}

int json_get_int(const json_value_t *obj, const char *key, int def) {
    (void)obj;
    for (int i = 0; i < mock_json_field_count; i++) {
        if (!mock_json_fields[i].is_string &&
            strcmp(mock_json_fields[i].key, key) == 0) {
            return mock_json_fields[i].int_val;
        }
    }
    return def;
}

int json_get_bool(const json_value_t *obj, const char *key, int def) {
    return json_get_int(obj, key, def);
}

json_value_t *json_create_object(void) {
    json_value_t *obj = calloc(1, sizeof(json_value_t));
    if (obj) obj->refcount = 1;
    return obj;
}

json_value_t *json_create_array(void) {
    json_value_t *arr = calloc(1, sizeof(json_value_t));
    if (arr) arr->refcount = 1;
    return arr;
}

int json_object_set_string(json_value_t *obj, const char *key,
                           const char *val) {
    (void)obj; (void)key; (void)val;
    return 0;
}

int json_object_set_int(json_value_t *obj, const char *key, int val) {
    (void)obj; (void)key; (void)val;
    return 0;
}

int json_object_set_bool(json_value_t *obj, const char *key, int val) {
    (void)obj; (void)key; (void)val;
    return 0;
}

int json_object_set_number(json_value_t *obj, const char *key, double val) {
    (void)obj; (void)key; (void)val;
    return 0;
}

int json_object_set(json_value_t *obj, const char *key, json_value_t *val) {
    (void)obj; (void)key;
    if (val && val->refcount > 0) free(val);
    return 0;
}

int json_array_append(json_value_t *arr, json_value_t *val) {
    (void)arr;
    if (val && val->refcount > 0) free(val);
    return 0;
}

char *json_serialize(const json_value_t *v, int pretty) {
    (void)v; (void)pretty;
    return strdup("{\"status\": \"ok\"}");
}

/* ===========================================================================
 * Include storage_api.c for static function access
 * ===========================================================================
 */

#include "../../management/api/storage_api.c"

/* ===========================================================================
 * Tests
 * ===========================================================================
 */

static int passed = 0;

/* -----------------------------------------------------------------------
 * Helper: create a disk directly in g_storage_api (bypasses JSON)
 * Returns the disk ID.
 * ----------------------------------------------------------------------- */
static int create_test_disk(const char *name, disk_format_t fmt,
                            uint64_t size_mb) {
    virtual_disk_t *disk = &g_storage_api->disks[g_storage_api->disk_count];
    memset(disk, 0, sizeof(virtual_disk_t));
    disk->id = g_storage_api->next_disk_id++;
    strncpy(disk->name, name, STORAGE_DISK_NAME_MAX - 1);
    storage_api_generate_uuid(disk->uuid, STORAGE_UUID_LEN);
    disk->format = fmt;
    disk->bus = DISK_BUS_VIRTIO;
    disk->state = DISK_STATE_DETACHED;
    disk->size_bytes = size_mb * 1024 * 1024;
    disk->allocated_bytes = (fmt == DISK_FORMAT_QCOW2) ? 196608
                                                        : disk->size_bytes;
    disk->created_at = time(NULL);
    disk->active = 1;
    g_storage_api->disk_count++;
    return disk->id;
}

/* ===========================================================================
 * Tests — Init / Shutdown
 * ===========================================================================
 */

static void test_storage_init(void) {
    int ret = storage_api_init();
    assert(ret == 0);
    assert(g_storage_api != NULL);
    assert(g_storage_api->initialized == 1);
    assert(g_storage_api->next_disk_id == 1);
    assert(g_storage_api->next_snapshot_id == 1);
    assert(g_storage_api->disk_count == 0);

    storage_api_shutdown();
    assert(g_storage_api == NULL);

    passed++;
    printf("test_storage_init: PASSED\n");
}

static void test_storage_double_init(void) {
    storage_api_init();

    int ret = storage_api_init();
    assert(ret == -EINVAL);

    storage_api_shutdown();
    passed++;
    printf("test_storage_double_init: PASSED\n");
}

static void test_storage_shutdown_null_safe(void) {
    assert(g_storage_api == NULL);
    storage_api_shutdown(); /* Should not crash */

    passed++;
    printf("test_storage_shutdown_null_safe: PASSED\n");
}

/* ===========================================================================
 * Tests — Parse Helpers
 * ===========================================================================
 */

static void test_storage_parse_format(void) {
    storage_api_init();

    assert(storage_api_parse_format(NULL) == DISK_FORMAT_RAW);
    assert(storage_api_parse_format("raw") == DISK_FORMAT_RAW);
    assert(storage_api_parse_format("qcow2") == DISK_FORMAT_QCOW2);
    assert(storage_api_parse_format("QCOW2") == DISK_FORMAT_QCOW2);
    assert(storage_api_parse_format("nvme_passthrough") == DISK_FORMAT_NVME_PASSTHROUGH);
    assert(storage_api_parse_format("nvme") == DISK_FORMAT_NVME_PASSTHROUGH);
    assert(storage_api_parse_format("unknown") == DISK_FORMAT_RAW);

    storage_api_shutdown();
    passed++;
    printf("test_storage_parse_format: PASSED\n");
}

static void test_storage_parse_bus(void) {
    storage_api_init();

    assert(storage_api_parse_bus(NULL) == DISK_BUS_VIRTIO);
    assert(storage_api_parse_bus("virtio") == DISK_BUS_VIRTIO);
    assert(storage_api_parse_bus("scsi") == DISK_BUS_SCSI);
    assert(storage_api_parse_bus("SCSI") == DISK_BUS_SCSI);
    assert(storage_api_parse_bus("ide") == DISK_BUS_IDE);
    assert(storage_api_parse_bus("nvme") == DISK_BUS_NVME);
    assert(storage_api_parse_bus("unknown") == DISK_BUS_VIRTIO);

    storage_api_shutdown();
    passed++;
    printf("test_storage_parse_bus: PASSED\n");
}

static void test_storage_generate_uuid(void) {
    storage_api_init();

    char uuid[STORAGE_UUID_LEN];
    storage_api_generate_uuid(uuid, STORAGE_UUID_LEN);

    /* UUID format: xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx */
    assert(strlen(uuid) > 0);
    assert(uuid[8] == '-');
    assert(uuid[13] == '-');
    assert(uuid[18] == '-');
    assert(uuid[23] == '-');

    storage_api_shutdown();
    passed++;
    printf("test_storage_generate_uuid: PASSED\n");
}

/* ===========================================================================
 * Tests — Disk Create (via API)
 * ===========================================================================
 */

static void test_storage_create_disk(void) {
    storage_api_init();

    mock_json_reset();
    mock_json_set_string("name", "test-disk");
    mock_json_set_int("size_mb", 1024);

    char *response = NULL;
    int ret = storage_api_create_disk("{}", &response);
    assert(ret == 0);
    assert(response != NULL);
    free(response);

    assert(g_storage_api->disk_count == 1);
    assert(g_storage_api->disks[0].id == 1);
    assert(strcmp(g_storage_api->disks[0].name, "test-disk") == 0);
    assert(g_storage_api->disks[0].size_bytes == 1024ULL * 1024 * 1024);
    assert(g_storage_api->disks[0].format == DISK_FORMAT_RAW);
    assert(g_storage_api->disks[0].bus == DISK_BUS_VIRTIO);
    assert(g_storage_api->disks[0].state == DISK_STATE_DETACHED);
    assert(g_storage_api->disks[0].active == 1);
    assert(g_storage_api->disks[0].allocated_bytes == 1024ULL * 1024 * 1024);

    storage_api_shutdown();
    passed++;
    printf("test_storage_create_disk: PASSED\n");
}

static void test_storage_create_disk_qcow2(void) {
    storage_api_init();

    mock_json_reset();
    mock_json_set_string("name", "qcow2-disk");
    mock_json_set_int("size_mb", 2048);
    mock_json_set_string("format", "qcow2");

    char *response = NULL;
    int ret = storage_api_create_disk("{}", &response);
    assert(ret == 0);
    free(response);

    assert(g_storage_api->disks[0].format == DISK_FORMAT_QCOW2);
    assert(g_storage_api->disks[0].allocated_bytes == 196608); /* qcow2 header */
    assert(g_storage_api->disks[0].size_bytes == 2048ULL * 1024 * 1024);

    storage_api_shutdown();
    passed++;
    printf("test_storage_create_disk_qcow2: PASSED\n");
}

static void test_storage_create_disk_duplicate(void) {
    storage_api_init();

    /* First disk */
    mock_json_reset();
    mock_json_set_string("name", "dup-disk");
    mock_json_set_int("size_mb", 512);
    char *response = NULL;
    int ret = storage_api_create_disk("{}", &response);
    assert(ret == 0);
    free(response);

    /* Duplicate name */
    mock_json_reset();
    mock_json_set_string("name", "dup-disk");
    mock_json_set_int("size_mb", 256);
    response = NULL;
    ret = storage_api_create_disk("{}", &response);
    assert(ret == -EEXIST);
    free(response);

    storage_api_shutdown();
    passed++;
    printf("test_storage_create_disk_duplicate: PASSED\n");
}

/* ===========================================================================
 * Tests — Disk Find
 * ===========================================================================
 */

static void test_storage_find_disk_by_id(void) {
    storage_api_init();

    int id = create_test_disk("find-me", DISK_FORMAT_RAW, 512);
    virtual_disk_t *disk = storage_api_find_disk(id);
    assert(disk != NULL);
    assert(strcmp(disk->name, "find-me") == 0);

    storage_api_shutdown();
    passed++;
    printf("test_storage_find_disk_by_id: PASSED\n");
}

static void test_storage_find_disk_not_found(void) {
    storage_api_init();

    virtual_disk_t *disk = storage_api_find_disk(999);
    assert(disk == NULL);

    storage_api_shutdown();
    passed++;
    printf("test_storage_find_disk_not_found: PASSED\n");
}

static void test_storage_find_disk_by_name(void) {
    storage_api_init();

    create_test_disk("named-disk", DISK_FORMAT_RAW, 256);
    virtual_disk_t *disk = storage_api_find_disk_by_name("named-disk");
    assert(disk != NULL);
    assert(strcmp(disk->name, "named-disk") == 0);

    /* Not found */
    disk = storage_api_find_disk_by_name("nonexistent");
    assert(disk == NULL);

    storage_api_shutdown();
    passed++;
    printf("test_storage_find_disk_by_name: PASSED\n");
}

/* ===========================================================================
 * Tests — Disk Delete
 * ===========================================================================
 */

static void test_storage_delete_disk(void) {
    storage_api_init();

    int id = create_test_disk("del-disk", DISK_FORMAT_RAW, 512);

    char *response = NULL;
    int ret = storage_api_delete_disk(id, &response);
    assert(ret == 0);
    assert(response != NULL);
    free(response);

    /* Disk should be inactive */
    assert(g_storage_api->disks[0].active == 0);

    storage_api_shutdown();
    passed++;
    printf("test_storage_delete_disk: PASSED\n");
}

static void test_storage_delete_disk_not_found(void) {
    storage_api_init();

    char *response = NULL;
    int ret = storage_api_delete_disk(999, &response);
    assert(ret == -ENOENT);
    free(response);

    storage_api_shutdown();
    passed++;
    printf("test_storage_delete_disk_not_found: PASSED\n");
}

static void test_storage_delete_attached_disk(void) {
    storage_api_init();

    int id = create_test_disk("attached-del", DISK_FORMAT_RAW, 512);

    /* Attach it */
    char *response = NULL;
    int ret = storage_api_attach_disk(id, 42, &response);
    assert(ret == 0);
    free(response);

    /* Try to delete — should fail */
    response = NULL;
    ret = storage_api_delete_disk(id, &response);
    assert(ret == -EBUSY);
    free(response);

    storage_api_shutdown();
    passed++;
    printf("test_storage_delete_attached_disk: PASSED\n");
}

/* ===========================================================================
 * Tests — Attach / Detach State Machine
 * ===========================================================================
 */

static void test_storage_attach_disk(void) {
    storage_api_init();

    int id = create_test_disk("attach-disk", DISK_FORMAT_RAW, 512);

    char *response = NULL;
    int ret = storage_api_attach_disk(id, 1, &response);
    assert(ret == 0);
    free(response);

    virtual_disk_t *disk = storage_api_find_disk(id);
    assert(disk->state == DISK_STATE_ATTACHED);
    assert(disk->vm_id == 1);

    storage_api_shutdown();
    passed++;
    printf("test_storage_attach_disk: PASSED\n");
}

static void test_storage_attach_already_attached_same(void) {
    storage_api_init();

    int id = create_test_disk("aa-same", DISK_FORMAT_RAW, 512);

    char *response = NULL;
    storage_api_attach_disk(id, 10, &response);
    free(response);

    /* Attach again to same VM */
    response = NULL;
    int ret = storage_api_attach_disk(id, 10, &response);
    assert(ret == -EBUSY);
    free(response);

    storage_api_shutdown();
    passed++;
    printf("test_storage_attach_already_attached_same: PASSED\n");
}

static void test_storage_attach_already_attached_other(void) {
    storage_api_init();

    int id = create_test_disk("aa-other", DISK_FORMAT_RAW, 512);

    char *response = NULL;
    storage_api_attach_disk(id, 10, &response);
    free(response);

    /* Attach to different VM */
    response = NULL;
    int ret = storage_api_attach_disk(id, 20, &response);
    assert(ret == -EBUSY);
    free(response);

    storage_api_shutdown();
    passed++;
    printf("test_storage_attach_already_attached_other: PASSED\n");
}

static void test_storage_attach_invalid_vm(void) {
    storage_api_init();

    int id = create_test_disk("inv-vm", DISK_FORMAT_RAW, 512);

    char *response = NULL;
    int ret = storage_api_attach_disk(id, 0, &response);
    assert(ret == -EINVAL);
    free(response);

    storage_api_shutdown();
    passed++;
    printf("test_storage_attach_invalid_vm: PASSED\n");
}

static void test_storage_detach_disk(void) {
    storage_api_init();

    int id = create_test_disk("detach-disk", DISK_FORMAT_RAW, 512);

    /* Attach then detach */
    char *response = NULL;
    storage_api_attach_disk(id, 5, &response);
    free(response);

    response = NULL;
    int ret = storage_api_detach_disk(id, &response);
    assert(ret == 0);
    free(response);

    virtual_disk_t *disk = storage_api_find_disk(id);
    assert(disk->state == DISK_STATE_DETACHED);
    assert(disk->vm_id == 0);

    storage_api_shutdown();
    passed++;
    printf("test_storage_detach_disk: PASSED\n");
}

static void test_storage_detach_not_attached(void) {
    storage_api_init();

    int id = create_test_disk("not-att", DISK_FORMAT_RAW, 512);

    char *response = NULL;
    int ret = storage_api_detach_disk(id, &response);
    assert(ret == -EINVAL);
    free(response);

    storage_api_shutdown();
    passed++;
    printf("test_storage_detach_not_attached: PASSED\n");
}

/* ===========================================================================
 * Tests — Snapshots
 * ===========================================================================
 */

static void test_storage_create_snapshot(void) {
    storage_api_init();

    int id = create_test_disk("snap-disk", DISK_FORMAT_QCOW2, 1024);

    char *response = NULL;
    int ret = storage_api_create_snapshot(id, "snap-1", &response);
    assert(ret == 0);
    free(response);

    assert(g_storage_api->snapshot_count == 1);
    assert(g_storage_api->snapshots[0].id == 1);
    assert(strcmp(g_storage_api->snapshots[0].name, "snap-1") == 0);
    assert(g_storage_api->snapshots[0].disk_id == id);
    assert(g_storage_api->snapshots[0].active == 1);

    virtual_disk_t *disk = storage_api_find_disk(id);
    assert(disk->snapshot_count == 1);

    storage_api_shutdown();
    passed++;
    printf("test_storage_create_snapshot: PASSED\n");
}

static void test_storage_create_snapshot_raw_fails(void) {
    storage_api_init();

    int id = create_test_disk("raw-snap", DISK_FORMAT_RAW, 512);

    char *response = NULL;
    int ret = storage_api_create_snapshot(id, "snap-fail", &response);
    assert(ret == -ENOTSUP);
    free(response);

    storage_api_shutdown();
    passed++;
    printf("test_storage_create_snapshot_raw_fails: PASSED\n");
}

static void test_storage_delete_snapshot(void) {
    storage_api_init();

    int id = create_test_disk("dsnap-disk", DISK_FORMAT_QCOW2, 1024);

    char *response = NULL;
    storage_api_create_snapshot(id, "to-delete", &response);
    free(response);

    int snap_id = g_storage_api->snapshots[0].id;

    response = NULL;
    int ret = storage_api_delete_snapshot(snap_id, &response);
    assert(ret == 0);
    free(response);

    assert(g_storage_api->snapshots[0].active == 0);

    virtual_disk_t *disk = storage_api_find_disk(id);
    assert(disk->snapshot_count == 0);

    storage_api_shutdown();
    passed++;
    printf("test_storage_delete_snapshot: PASSED\n");
}

static void test_storage_delete_snapshot_not_found(void) {
    storage_api_init();

    char *response = NULL;
    int ret = storage_api_delete_snapshot(999, &response);
    assert(ret == -ENOENT);
    free(response);

    storage_api_shutdown();
    passed++;
    printf("test_storage_delete_snapshot_not_found: PASSED\n");
}

/* ===========================================================================
 * Tests — I/O Throttle
 * ===========================================================================
 */

static void test_storage_set_throttle(void) {
    storage_api_init();

    int id = create_test_disk("throttle-disk", DISK_FORMAT_RAW, 512);

    mock_json_reset();
    mock_json_set_int("read_iops_limit", 10000);
    mock_json_set_int("write_iops_limit", 5000);
    mock_json_set_int("read_bw_mbps", 100);
    mock_json_set_int("write_bw_mbps", 50);

    char *response = NULL;
    int ret = storage_api_set_io_throttle(id, "{}", &response);
    assert(ret == 0);
    free(response);

    virtual_disk_t *disk = storage_api_find_disk(id);
    assert(disk->throttle.enabled == 1);
    assert(disk->throttle.read_iops_limit == 10000);
    assert(disk->throttle.write_iops_limit == 5000);
    assert(disk->throttle.read_bw_mbps == 100);
    assert(disk->throttle.write_bw_mbps == 50);

    storage_api_shutdown();
    passed++;
    printf("test_storage_set_throttle: PASSED\n");
}

static void test_storage_throttle_disabled(void) {
    storage_api_init();

    int id = create_test_disk("nothrottle", DISK_FORMAT_RAW, 512);

    /* All limits zero → throttle disabled */
    mock_json_reset();
    /* No fields set — defaults to 0 */

    char *response = NULL;
    int ret = storage_api_set_io_throttle(id, "{}", &response);
    assert(ret == 0);
    free(response);

    virtual_disk_t *disk = storage_api_find_disk(id);
    assert(disk->throttle.enabled == 0);

    storage_api_shutdown();
    passed++;
    printf("test_storage_throttle_disabled: PASSED\n");
}

static void test_storage_throttle_not_found(void) {
    storage_api_init();

    mock_json_reset();
    mock_json_set_int("read_iops_limit", 100);

    char *response = NULL;
    int ret = storage_api_set_io_throttle(999, "{}", &response);
    assert(ret == -ENOENT);
    free(response);

    storage_api_shutdown();
    passed++;
    printf("test_storage_throttle_not_found: PASSED\n");
}

/* ===========================================================================
 * Tests — Backend Configuration
 * ===========================================================================
 */

static void test_storage_configure_backend(void) {
    storage_api_init();

    mock_json_reset();
    mock_json_set_string("name", "local-storage");
    mock_json_set_string("type", "file");
    mock_json_set_int("total_gb", 500);

    char *response = NULL;
    int ret = storage_api_configure_backend("{}", &response);
    assert(ret == 0);
    free(response);

    assert(g_storage_api->backend_count == 1);
    assert(g_storage_api->backends[0].id == 1);
    assert(strcmp(g_storage_api->backends[0].name, "local-storage") == 0);
    assert(g_storage_api->backends[0].type == BACKEND_TYPE_FILE);
    assert(g_storage_api->backends[0].total_bytes ==
           500ULL * 1024 * 1024 * 1024);
    assert(g_storage_api->backends[0].active == 1);

    storage_api_shutdown();
    passed++;
    printf("test_storage_configure_backend: PASSED\n");
}

/* ===========================================================================
 * Main
 * ===========================================================================
 */

int main(void) {
    printf("=== Storage API Tests ===\n");

    /* Init / Shutdown */
    test_storage_init();
    test_storage_double_init();
    test_storage_shutdown_null_safe();

    /* Parse helpers */
    test_storage_parse_format();
    test_storage_parse_bus();
    test_storage_generate_uuid();

    /* Disk create (via API) */
    test_storage_create_disk();
    test_storage_create_disk_qcow2();
    test_storage_create_disk_duplicate();

    /* Disk find */
    test_storage_find_disk_by_id();
    test_storage_find_disk_not_found();
    test_storage_find_disk_by_name();

    /* Disk delete */
    test_storage_delete_disk();
    test_storage_delete_disk_not_found();
    test_storage_delete_attached_disk();

    /* Attach / detach state machine */
    test_storage_attach_disk();
    test_storage_attach_already_attached_same();
    test_storage_attach_already_attached_other();
    test_storage_attach_invalid_vm();
    test_storage_detach_disk();
    test_storage_detach_not_attached();

    /* Snapshots */
    test_storage_create_snapshot();
    test_storage_create_snapshot_raw_fails();
    test_storage_delete_snapshot();
    test_storage_delete_snapshot_not_found();

    /* I/O throttle */
    test_storage_set_throttle();
    test_storage_throttle_disabled();
    test_storage_throttle_not_found();

    /* Backend configuration */
    test_storage_configure_backend();

    printf("\nStorage API: %d/%d PASSED\n", passed, passed);
    return 0;
}
