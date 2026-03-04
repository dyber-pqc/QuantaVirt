/* ===========================================================================
 * QuantaVirt Hypervisor - Storage Management API
 * File: management/api/storage_api.c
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
#include <time.h>
#include <pthread.h>
#include <stdarg.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define STORAGE_MAX_DISKS           256
#define STORAGE_MAX_SNAPSHOTS       1024
#define STORAGE_MAX_BACKENDS        16
#define STORAGE_DISK_NAME_MAX       128
#define STORAGE_PATH_MAX            512
#define STORAGE_UUID_LEN            37
#define STORAGE_SNAP_NAME_MAX       64

/* I/O throttle limits */
#define STORAGE_MAX_IOPS            1000000
#define STORAGE_MAX_BW_MBPS         100000

/* ===========================================================================
 * Types
 * ===========================================================================
 */

typedef enum {
    DISK_FORMAT_RAW = 0,
    DISK_FORMAT_QCOW2,
    DISK_FORMAT_NVME_PASSTHROUGH
} disk_format_t;

typedef enum {
    DISK_BUS_VIRTIO = 0,
    DISK_BUS_SCSI,
    DISK_BUS_IDE,
    DISK_BUS_NVME
} disk_bus_t;

typedef enum {
    DISK_STATE_DETACHED = 0,
    DISK_STATE_ATTACHING,
    DISK_STATE_ATTACHED,
    DISK_STATE_DETACHING,
    DISK_STATE_ERROR
} disk_state_t;

typedef enum {
    BACKEND_TYPE_FILE = 0,
    BACKEND_TYPE_BLOCK,
    BACKEND_TYPE_NVME,
    BACKEND_TYPE_NETWORK
} backend_type_t;

typedef struct {
    int             id;
    char            name[STORAGE_SNAP_NAME_MAX];
    int             disk_id;
    uint64_t        size_bytes;
    time_t          created_at;
    int             active;
} snapshot_t;

typedef struct {
    uint64_t        read_iops_limit;
    uint64_t        write_iops_limit;
    uint64_t        read_bw_mbps;
    uint64_t        write_bw_mbps;
    int             enabled;
} io_throttle_t;

typedef struct {
    int             id;
    char            name[STORAGE_DISK_NAME_MAX];
    char            path[STORAGE_PATH_MAX];
    char            uuid[STORAGE_UUID_LEN];
    disk_format_t   format;
    disk_bus_t      bus;
    disk_state_t    state;
    uint64_t        size_bytes;
    uint64_t        allocated_bytes;
    uint32_t        vm_id;          /* 0 if not attached */
    int             readonly;
    int             cache_mode;     /* 0=none, 1=writeback, 2=writethrough */
    io_throttle_t   throttle;
    int             snapshot_count;
    time_t          created_at;
    uint64_t        read_bytes;
    uint64_t        write_bytes;
    uint64_t        read_ops;
    uint64_t        write_ops;
    int             active;
} virtual_disk_t;

typedef struct {
    int             id;
    char            name[STORAGE_DISK_NAME_MAX];
    backend_type_t  type;
    char            base_path[STORAGE_PATH_MAX];
    uint64_t        total_bytes;
    uint64_t        used_bytes;
    int             active;
} storage_backend_t;

typedef struct {
    int                 initialized;
    virtual_disk_t      disks[STORAGE_MAX_DISKS];
    int                 disk_count;
    int                 next_disk_id;
    snapshot_t          snapshots[STORAGE_MAX_SNAPSHOTS];
    int                 snapshot_count;
    int                 next_snapshot_id;
    storage_backend_t   backends[STORAGE_MAX_BACKENDS];
    int                 backend_count;
    int                 next_backend_id;
    pthread_mutex_t     lock;
    uint64_t            ops_count;
} storage_api_ctx_t;

/* JSON types from json_config.c */
typedef struct json_value json_value_t;

extern json_value_t *json_parse(const char *input, char *error_buf,
                                int error_buf_size);
extern void          json_value_free(json_value_t *v);
extern const char   *json_get_string(const json_value_t *obj, const char *key,
                                     const char *def);
extern int           json_get_int(const json_value_t *obj, const char *key,
                                  int def);
extern int           json_get_bool(const json_value_t *obj, const char *key,
                                   int def);
extern json_value_t *json_create_object(void);
extern json_value_t *json_create_array(void);
extern int           json_object_set_string(json_value_t *obj, const char *key,
                                            const char *val);
extern int           json_object_set_int(json_value_t *obj, const char *key,
                                         int val);
extern int           json_object_set_bool(json_value_t *obj, const char *key,
                                          int val);
extern int           json_object_set_number(json_value_t *obj, const char *key,
                                            double val);
extern int           json_object_set(json_value_t *obj, const char *key,
                                     json_value_t *val);
extern int           json_array_append(json_value_t *arr, json_value_t *val);
extern char         *json_serialize(const json_value_t *v, int pretty);

/* ===========================================================================
 * Global State
 * ===========================================================================
 */

static storage_api_ctx_t *g_storage_api = NULL;

static const char *disk_format_names[] = {
    "raw", "qcow2", "nvme_passthrough"
};

static const char *disk_bus_names[] = {
    "virtio", "scsi", "ide", "nvme"
};

static const char *disk_state_names[] = {
    "detached", "attaching", "attached", "detaching", "error"
};

static const char *backend_type_names[] = {
    "file", "block", "nvme", "network"
};

/* ===========================================================================
 * Internal Helpers
 * ===========================================================================
 */

static void storage_api_generate_uuid(char *uuid, int size)
{
    snprintf(uuid, size,
             "%08x-%04x-%04x-%04x-%08x%04x",
             (unsigned)rand(), (unsigned)(rand() & 0xFFFF),
             (unsigned)(0x4000 | (rand() & 0x0FFF)),
             (unsigned)(0x8000 | (rand() & 0x3FFF)),
             (unsigned)rand(), (unsigned)(rand() & 0xFFFF));
}

static virtual_disk_t *storage_api_find_disk(int disk_id)
{
    int i;
    for (i = 0; i < g_storage_api->disk_count; i++) {
        if (g_storage_api->disks[i].id == disk_id &&
            g_storage_api->disks[i].active) {
            return &g_storage_api->disks[i];
        }
    }
    return NULL;
}

static virtual_disk_t *storage_api_find_disk_by_name(const char *name)
{
    int i;
    for (i = 0; i < g_storage_api->disk_count; i++) {
        if (g_storage_api->disks[i].active &&
            strcmp(g_storage_api->disks[i].name, name) == 0) {
            return &g_storage_api->disks[i];
        }
    }
    return NULL;
}

static disk_format_t storage_api_parse_format(const char *fmt)
{
    if (!fmt) {
        return DISK_FORMAT_RAW;
    }
    if (strcasecmp(fmt, "qcow2") == 0) {
        return DISK_FORMAT_QCOW2;
    }
    if (strcasecmp(fmt, "nvme_passthrough") == 0 ||
        strcasecmp(fmt, "nvme") == 0) {
        return DISK_FORMAT_NVME_PASSTHROUGH;
    }
    return DISK_FORMAT_RAW;
}

static disk_bus_t storage_api_parse_bus(const char *bus)
{
    if (!bus) {
        return DISK_BUS_VIRTIO;
    }
    if (strcasecmp(bus, "scsi") == 0) {
        return DISK_BUS_SCSI;
    }
    if (strcasecmp(bus, "ide") == 0) {
        return DISK_BUS_IDE;
    }
    if (strcasecmp(bus, "nvme") == 0) {
        return DISK_BUS_NVME;
    }
    return DISK_BUS_VIRTIO;
}

static json_value_t *disk_to_json(const virtual_disk_t *disk)
{
    json_value_t *obj = json_create_object();
    if (!obj) {
        return NULL;
    }

    json_object_set_int(obj, "id", disk->id);
    json_object_set_string(obj, "name", disk->name);
    json_object_set_string(obj, "path", disk->path);
    json_object_set_string(obj, "uuid", disk->uuid);
    json_object_set_string(obj, "format", disk_format_names[disk->format]);
    json_object_set_string(obj, "bus", disk_bus_names[disk->bus]);
    json_object_set_string(obj, "state", disk_state_names[disk->state]);
    json_object_set_number(obj, "size_bytes", (double)disk->size_bytes);
    json_object_set_number(obj, "allocated_bytes",
                           (double)disk->allocated_bytes);
    json_object_set_int(obj, "vm_id", (int)disk->vm_id);
    json_object_set_bool(obj, "readonly", disk->readonly);
    json_object_set_int(obj, "snapshot_count", disk->snapshot_count);
    json_object_set_number(obj, "created_at", (double)disk->created_at);
    json_object_set_number(obj, "read_bytes", (double)disk->read_bytes);
    json_object_set_number(obj, "write_bytes", (double)disk->write_bytes);
    json_object_set_number(obj, "read_ops", (double)disk->read_ops);
    json_object_set_number(obj, "write_ops", (double)disk->write_ops);

    /* I/O throttle info */
    if (disk->throttle.enabled) {
        json_value_t *throttle = json_create_object();
        json_object_set_bool(throttle, "enabled", 1);
        json_object_set_number(throttle, "read_iops_limit",
                               (double)disk->throttle.read_iops_limit);
        json_object_set_number(throttle, "write_iops_limit",
                               (double)disk->throttle.write_iops_limit);
        json_object_set_number(throttle, "read_bw_mbps",
                               (double)disk->throttle.read_bw_mbps);
        json_object_set_number(throttle, "write_bw_mbps",
                               (double)disk->throttle.write_bw_mbps);
        json_object_set(obj, "throttle", throttle);
    }

    return obj;
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

int storage_api_init(void)
{
    if (g_storage_api) {
        return -EINVAL;
    }

    g_storage_api = calloc(1, sizeof(storage_api_ctx_t));
    if (!g_storage_api) {
        return -ENOMEM;
    }

    g_storage_api->next_disk_id = 1;
    g_storage_api->next_snapshot_id = 1;
    g_storage_api->next_backend_id = 1;

    if (pthread_mutex_init(&g_storage_api->lock, NULL) != 0) {
        free(g_storage_api);
        g_storage_api = NULL;
        return -ENOMEM;
    }

    g_storage_api->initialized = 1;

    printf("[STORAGE_API] Storage API initialized\n");
    return 0;
}

void storage_api_shutdown(void)
{
    if (!g_storage_api) {
        return;
    }

    pthread_mutex_destroy(&g_storage_api->lock);

    printf("[STORAGE_API] Storage API shut down (ops=%lu)\n",
           (unsigned long)g_storage_api->ops_count);

    free(g_storage_api);
    g_storage_api = NULL;
}

int storage_api_create_disk(const char *json_request, char **response)
{
    json_value_t *req;
    json_value_t *result;
    virtual_disk_t *disk;
    char error_buf[256];
    const char *name;
    const char *path;
    const char *format_str;
    const char *bus_str;
    int size_mb;

    if (!g_storage_api || !json_request || !response) {
        return -EINVAL;
    }

    req = json_parse(json_request, error_buf, sizeof(error_buf));
    if (!req) {
        *response = strdup("{\"error\": \"invalid_request\"}\n");
        return -EINVAL;
    }

    name = json_get_string(req, "name", "");
    if (!name || name[0] == '\0') {
        json_value_free(req);
        *response = strdup("{\"error\": \"missing_name\"}\n");
        return -EINVAL;
    }

    size_mb = json_get_int(req, "size_mb", 0);
    if (size_mb <= 0) {
        json_value_free(req);
        *response = strdup("{\"error\": \"invalid_size\", "
                           "\"message\": \"size_mb must be positive\"}\n");
        return -EINVAL;
    }

    path = json_get_string(req, "path", "");
    format_str = json_get_string(req, "format", "raw");
    bus_str = json_get_string(req, "bus", "virtio");

    pthread_mutex_lock(&g_storage_api->lock);

    /* Check for duplicate name */
    if (storage_api_find_disk_by_name(name)) {
        pthread_mutex_unlock(&g_storage_api->lock);
        json_value_free(req);
        *response = strdup("{\"error\": \"duplicate_name\", "
                           "\"message\": \"disk with this name exists\"}\n");
        return -EEXIST;
    }

    if (g_storage_api->disk_count >= STORAGE_MAX_DISKS) {
        pthread_mutex_unlock(&g_storage_api->lock);
        json_value_free(req);
        *response = strdup("{\"error\": \"max_disks_reached\"}\n");
        return -ENOMEM;
    }

    /* Create disk entry */
    disk = &g_storage_api->disks[g_storage_api->disk_count];
    memset(disk, 0, sizeof(virtual_disk_t));
    disk->id = g_storage_api->next_disk_id++;
    strncpy(disk->name, name, STORAGE_DISK_NAME_MAX - 1);
    storage_api_generate_uuid(disk->uuid, STORAGE_UUID_LEN);
    disk->format = storage_api_parse_format(format_str);
    disk->bus = storage_api_parse_bus(bus_str);
    disk->state = DISK_STATE_DETACHED;
    disk->size_bytes = (uint64_t)size_mb * 1024 * 1024;
    disk->readonly = json_get_bool(req, "readonly", 0);
    disk->cache_mode = json_get_int(req, "cache_mode", 0);
    disk->created_at = time(NULL);
    disk->active = 1;

    /* Build path if not provided */
    if (path && path[0]) {
        strncpy(disk->path, path, STORAGE_PATH_MAX - 1);
    } else {
        const char *ext = (disk->format == DISK_FORMAT_QCOW2)
                          ? "qcow2" : "img";
        snprintf(disk->path, STORAGE_PATH_MAX,
                 "/var/lib/quantavirt/disks/%s.%s", name, ext);
    }

    /* For qcow2, allocated starts at header size; raw is full size */
    if (disk->format == DISK_FORMAT_QCOW2) {
        disk->allocated_bytes = 196608; /* ~192KB qcow2 header */
    } else {
        disk->allocated_bytes = disk->size_bytes;
    }

    g_storage_api->disk_count++;
    g_storage_api->ops_count++;

    pthread_mutex_unlock(&g_storage_api->lock);

    json_value_free(req);

    result = disk_to_json(disk);
    json_object_set_string(result, "status", "created");
    *response = json_serialize(result, 1);
    json_value_free(result);

    printf("[STORAGE_API] Created disk: id=%d, name=%s, format=%s, "
           "size=%d MB\n",
           disk->id, disk->name, disk_format_names[disk->format], size_mb);
    return 0;
}

int storage_api_delete_disk(int disk_id, char **response)
{
    virtual_disk_t *disk;

    if (!g_storage_api || !response) {
        return -EINVAL;
    }

    pthread_mutex_lock(&g_storage_api->lock);

    disk = storage_api_find_disk(disk_id);
    if (!disk) {
        pthread_mutex_unlock(&g_storage_api->lock);
        *response = strdup("{\"error\": \"not_found\"}\n");
        return -ENOENT;
    }

    if (disk->state == DISK_STATE_ATTACHED) {
        pthread_mutex_unlock(&g_storage_api->lock);
        *response = strdup("{\"error\": \"disk_attached\", "
                           "\"message\": \"detach disk before deleting\"}\n");
        return -EBUSY;
    }

    /* Check for active snapshots */
    if (disk->snapshot_count > 0) {
        int i, active_snaps = 0;
        for (i = 0; i < g_storage_api->snapshot_count; i++) {
            if (g_storage_api->snapshots[i].disk_id == disk_id &&
                g_storage_api->snapshots[i].active) {
                active_snaps++;
            }
        }
        if (active_snaps > 0) {
            pthread_mutex_unlock(&g_storage_api->lock);
            *response = strdup("{\"error\": \"has_snapshots\", "
                               "\"message\": \"delete snapshots first\"}\n");
            return -EBUSY;
        }
    }

    printf("[STORAGE_API] Deleted disk: id=%d, name=%s\n",
           disk->id, disk->name);

    disk->active = 0;
    g_storage_api->ops_count++;

    pthread_mutex_unlock(&g_storage_api->lock);

    *response = strdup("{\"status\": \"deleted\"}\n");
    return 0;
}

int storage_api_attach_disk(int disk_id, uint32_t vm_id, char **response)
{
    virtual_disk_t *disk;
    json_value_t *result;

    if (!g_storage_api || !response) {
        return -EINVAL;
    }

    if (vm_id == 0) {
        *response = strdup("{\"error\": \"invalid_vm_id\"}\n");
        return -EINVAL;
    }

    pthread_mutex_lock(&g_storage_api->lock);

    disk = storage_api_find_disk(disk_id);
    if (!disk) {
        pthread_mutex_unlock(&g_storage_api->lock);
        *response = strdup("{\"error\": \"disk_not_found\"}\n");
        return -ENOENT;
    }

    if (disk->state == DISK_STATE_ATTACHED) {
        pthread_mutex_unlock(&g_storage_api->lock);
        if (disk->vm_id == vm_id) {
            *response = strdup("{\"error\": \"already_attached\", "
                               "\"message\": \"disk already attached "
                               "to this VM\"}\n");
        } else {
            *response = strdup("{\"error\": \"attached_elsewhere\", "
                               "\"message\": \"disk attached to "
                               "another VM\"}\n");
        }
        return -EBUSY;
    }

    if (disk->state != DISK_STATE_DETACHED) {
        pthread_mutex_unlock(&g_storage_api->lock);
        *response = strdup("{\"error\": \"invalid_state\", "
                           "\"message\": \"disk must be detached\"}\n");
        return -EINVAL;
    }

    /* Transition through attaching state */
    disk->state = DISK_STATE_ATTACHING;
    disk->vm_id = vm_id;

    /* In real implementation, would configure the VM's virtio-blk/scsi device.
     * For now, transition directly to attached. */
    disk->state = DISK_STATE_ATTACHED;
    g_storage_api->ops_count++;

    pthread_mutex_unlock(&g_storage_api->lock);

    result = disk_to_json(disk);
    json_object_set_string(result, "status", "attached");
    *response = json_serialize(result, 1);
    json_value_free(result);

    printf("[STORAGE_API] Attached disk: id=%d, vm=%u, bus=%s\n",
           disk->id, vm_id, disk_bus_names[disk->bus]);
    return 0;
}

int storage_api_detach_disk(int disk_id, char **response)
{
    virtual_disk_t *disk;

    if (!g_storage_api || !response) {
        return -EINVAL;
    }

    pthread_mutex_lock(&g_storage_api->lock);

    disk = storage_api_find_disk(disk_id);
    if (!disk) {
        pthread_mutex_unlock(&g_storage_api->lock);
        *response = strdup("{\"error\": \"not_found\"}\n");
        return -ENOENT;
    }

    if (disk->state != DISK_STATE_ATTACHED) {
        pthread_mutex_unlock(&g_storage_api->lock);
        *response = strdup("{\"error\": \"not_attached\"}\n");
        return -EINVAL;
    }

    /* Transition through detaching state */
    disk->state = DISK_STATE_DETACHING;

    /* In real implementation, would flush caches and remove device.
     * Transition directly to detached. */
    printf("[STORAGE_API] Detached disk: id=%d from vm=%u\n",
           disk->id, disk->vm_id);

    disk->state = DISK_STATE_DETACHED;
    disk->vm_id = 0;
    g_storage_api->ops_count++;

    pthread_mutex_unlock(&g_storage_api->lock);

    *response = strdup("{\"status\": \"detached\"}\n");
    return 0;
}

int storage_api_create_snapshot(int disk_id, const char *snap_name,
                                 char **response)
{
    virtual_disk_t *disk;
    snapshot_t *snap;
    json_value_t *result;

    if (!g_storage_api || !snap_name || !response) {
        return -EINVAL;
    }

    pthread_mutex_lock(&g_storage_api->lock);

    disk = storage_api_find_disk(disk_id);
    if (!disk) {
        pthread_mutex_unlock(&g_storage_api->lock);
        *response = strdup("{\"error\": \"disk_not_found\"}\n");
        return -ENOENT;
    }

    if (disk->format == DISK_FORMAT_RAW) {
        pthread_mutex_unlock(&g_storage_api->lock);
        *response = strdup("{\"error\": \"unsupported\", "
                           "\"message\": \"snapshots not supported "
                           "for raw format\"}\n");
        return -ENOTSUP;
    }

    if (disk->format == DISK_FORMAT_NVME_PASSTHROUGH) {
        pthread_mutex_unlock(&g_storage_api->lock);
        *response = strdup("{\"error\": \"unsupported\", "
                           "\"message\": \"snapshots not supported "
                           "for NVMe passthrough\"}\n");
        return -ENOTSUP;
    }

    if (g_storage_api->snapshot_count >= STORAGE_MAX_SNAPSHOTS) {
        pthread_mutex_unlock(&g_storage_api->lock);
        *response = strdup("{\"error\": \"max_snapshots_reached\"}\n");
        return -ENOMEM;
    }

    snap = &g_storage_api->snapshots[g_storage_api->snapshot_count];
    memset(snap, 0, sizeof(snapshot_t));
    snap->id = g_storage_api->next_snapshot_id++;
    strncpy(snap->name, snap_name, STORAGE_SNAP_NAME_MAX - 1);
    snap->disk_id = disk_id;
    snap->size_bytes = disk->allocated_bytes;
    snap->created_at = time(NULL);
    snap->active = 1;

    g_storage_api->snapshot_count++;
    disk->snapshot_count++;
    g_storage_api->ops_count++;

    pthread_mutex_unlock(&g_storage_api->lock);

    result = json_create_object();
    json_object_set_int(result, "id", snap->id);
    json_object_set_string(result, "name", snap->name);
    json_object_set_int(result, "disk_id", disk_id);
    json_object_set_string(result, "disk_name", disk->name);
    json_object_set_number(result, "size_bytes", (double)snap->size_bytes);
    json_object_set_number(result, "created_at", (double)snap->created_at);
    json_object_set_string(result, "status", "created");

    *response = json_serialize(result, 1);
    json_value_free(result);

    printf("[STORAGE_API] Created snapshot: id=%d, name=%s, disk=%d\n",
           snap->id, snap->name, disk_id);
    return 0;
}

int storage_api_delete_snapshot(int snapshot_id, char **response)
{
    int i;

    if (!g_storage_api || !response) {
        return -EINVAL;
    }

    pthread_mutex_lock(&g_storage_api->lock);

    for (i = 0; i < g_storage_api->snapshot_count; i++) {
        if (g_storage_api->snapshots[i].id == snapshot_id &&
            g_storage_api->snapshots[i].active) {
            int disk_id = g_storage_api->snapshots[i].disk_id;
            virtual_disk_t *disk = storage_api_find_disk(disk_id);

            g_storage_api->snapshots[i].active = 0;
            if (disk) {
                disk->snapshot_count--;
            }
            g_storage_api->ops_count++;

            pthread_mutex_unlock(&g_storage_api->lock);

            printf("[STORAGE_API] Deleted snapshot: id=%d\n", snapshot_id);
            *response = strdup("{\"status\": \"deleted\"}\n");
            return 0;
        }
    }

    pthread_mutex_unlock(&g_storage_api->lock);
    *response = strdup("{\"error\": \"not_found\"}\n");
    return -ENOENT;
}

int storage_api_list_snapshots(int disk_id, char **response)
{
    json_value_t *root;
    json_value_t *arr;
    int i;

    if (!g_storage_api || !response) {
        return -EINVAL;
    }

    root = json_create_object();
    arr = json_create_array();

    pthread_mutex_lock(&g_storage_api->lock);

    for (i = 0; i < g_storage_api->snapshot_count; i++) {
        snapshot_t *snap = &g_storage_api->snapshots[i];
        if (!snap->active) {
            continue;
        }
        if (disk_id > 0 && snap->disk_id != disk_id) {
            continue;
        }

        json_value_t *obj = json_create_object();
        json_object_set_int(obj, "id", snap->id);
        json_object_set_string(obj, "name", snap->name);
        json_object_set_int(obj, "disk_id", snap->disk_id);
        json_object_set_number(obj, "size_bytes", (double)snap->size_bytes);
        json_object_set_number(obj, "created_at", (double)snap->created_at);
        json_array_append(arr, obj);
    }

    pthread_mutex_unlock(&g_storage_api->lock);

    json_object_set(root, "snapshots", arr);

    *response = json_serialize(root, 1);
    json_value_free(root);

    return 0;
}

int storage_api_set_io_throttle(int disk_id, const char *json_request,
                                 char **response)
{
    json_value_t *req;
    virtual_disk_t *disk;
    char error_buf[256];
    uint64_t read_iops, write_iops, read_bw, write_bw;

    if (!g_storage_api || !json_request || !response) {
        return -EINVAL;
    }

    req = json_parse(json_request, error_buf, sizeof(error_buf));
    if (!req) {
        *response = strdup("{\"error\": \"invalid_request\"}\n");
        return -EINVAL;
    }

    read_iops = (uint64_t)json_get_int(req, "read_iops_limit", 0);
    write_iops = (uint64_t)json_get_int(req, "write_iops_limit", 0);
    read_bw = (uint64_t)json_get_int(req, "read_bw_mbps", 0);
    write_bw = (uint64_t)json_get_int(req, "write_bw_mbps", 0);

    json_value_free(req);

    /* Validate limits */
    if (read_iops > STORAGE_MAX_IOPS || write_iops > STORAGE_MAX_IOPS) {
        *response = strdup("{\"error\": \"iops_limit_exceeded\", "
                           "\"message\": \"max IOPS is 1000000\"}\n");
        return -EINVAL;
    }
    if (read_bw > STORAGE_MAX_BW_MBPS || write_bw > STORAGE_MAX_BW_MBPS) {
        *response = strdup("{\"error\": \"bw_limit_exceeded\", "
                           "\"message\": \"max bandwidth is 100000 MB/s\"}\n");
        return -EINVAL;
    }

    pthread_mutex_lock(&g_storage_api->lock);

    disk = storage_api_find_disk(disk_id);
    if (!disk) {
        pthread_mutex_unlock(&g_storage_api->lock);
        *response = strdup("{\"error\": \"not_found\"}\n");
        return -ENOENT;
    }

    disk->throttle.read_iops_limit = read_iops;
    disk->throttle.write_iops_limit = write_iops;
    disk->throttle.read_bw_mbps = read_bw;
    disk->throttle.write_bw_mbps = write_bw;
    disk->throttle.enabled = (read_iops > 0 || write_iops > 0 ||
                              read_bw > 0 || write_bw > 0) ? 1 : 0;
    g_storage_api->ops_count++;

    pthread_mutex_unlock(&g_storage_api->lock);

    printf("[STORAGE_API] Set I/O throttle: disk=%d, read_iops=%lu, "
           "write_iops=%lu, read_bw=%lu MB/s, write_bw=%lu MB/s\n",
           disk_id,
           (unsigned long)read_iops, (unsigned long)write_iops,
           (unsigned long)read_bw, (unsigned long)write_bw);

    *response = strdup("{\"status\": \"throttle_set\"}\n");
    return 0;
}

int storage_api_configure_backend(const char *json_request, char **response)
{
    json_value_t *req;
    json_value_t *result;
    storage_backend_t *backend;
    char error_buf[256];
    const char *name;
    const char *type_str;
    const char *base_path;

    if (!g_storage_api || !json_request || !response) {
        return -EINVAL;
    }

    req = json_parse(json_request, error_buf, sizeof(error_buf));
    if (!req) {
        *response = strdup("{\"error\": \"invalid_request\"}\n");
        return -EINVAL;
    }

    name = json_get_string(req, "name", "");
    if (!name || name[0] == '\0') {
        json_value_free(req);
        *response = strdup("{\"error\": \"missing_name\"}\n");
        return -EINVAL;
    }

    type_str = json_get_string(req, "type", "file");
    base_path = json_get_string(req, "base_path",
                                "/var/lib/quantavirt/storage");

    pthread_mutex_lock(&g_storage_api->lock);

    if (g_storage_api->backend_count >= STORAGE_MAX_BACKENDS) {
        pthread_mutex_unlock(&g_storage_api->lock);
        json_value_free(req);
        *response = strdup("{\"error\": \"max_backends_reached\"}\n");
        return -ENOMEM;
    }

    backend = &g_storage_api->backends[g_storage_api->backend_count];
    memset(backend, 0, sizeof(storage_backend_t));
    backend->id = g_storage_api->next_backend_id++;
    strncpy(backend->name, name, STORAGE_DISK_NAME_MAX - 1);

    if (strcasecmp(type_str, "block") == 0) {
        backend->type = BACKEND_TYPE_BLOCK;
    } else if (strcasecmp(type_str, "nvme") == 0) {
        backend->type = BACKEND_TYPE_NVME;
    } else if (strcasecmp(type_str, "network") == 0) {
        backend->type = BACKEND_TYPE_NETWORK;
    } else {
        backend->type = BACKEND_TYPE_FILE;
    }

    strncpy(backend->base_path, base_path, STORAGE_PATH_MAX - 1);
    backend->total_bytes = (uint64_t)json_get_int(req, "total_gb", 100)
                           * 1024 * 1024 * 1024;
    backend->active = 1;

    g_storage_api->backend_count++;
    g_storage_api->ops_count++;

    pthread_mutex_unlock(&g_storage_api->lock);

    json_value_free(req);

    result = json_create_object();
    json_object_set_int(result, "id", backend->id);
    json_object_set_string(result, "name", backend->name);
    json_object_set_string(result, "type", backend_type_names[backend->type]);
    json_object_set_string(result, "base_path", backend->base_path);
    json_object_set_number(result, "total_bytes",
                           (double)backend->total_bytes);
    json_object_set_string(result, "status", "configured");

    *response = json_serialize(result, 1);
    json_value_free(result);

    printf("[STORAGE_API] Configured backend: id=%d, name=%s, type=%s\n",
           backend->id, backend->name, backend_type_names[backend->type]);
    return 0;
}

int storage_api_list_disks(const char *filter_state, char **response)
{
    json_value_t *root;
    json_value_t *arr;
    int i;
    int total = 0;

    if (!g_storage_api || !response) {
        return -EINVAL;
    }

    root = json_create_object();
    arr = json_create_array();

    pthread_mutex_lock(&g_storage_api->lock);

    for (i = 0; i < g_storage_api->disk_count; i++) {
        virtual_disk_t *disk = &g_storage_api->disks[i];
        if (!disk->active) {
            continue;
        }

        /* Apply state filter */
        if (filter_state && filter_state[0]) {
            if (strcmp(disk_state_names[disk->state], filter_state) != 0) {
                continue;
            }
        }

        json_array_append(arr, disk_to_json(disk));
        total++;
    }

    pthread_mutex_unlock(&g_storage_api->lock);

    json_object_set(root, "disks", arr);
    json_object_set_int(root, "total", total);

    *response = json_serialize(root, 1);
    json_value_free(root);

    return 0;
}

int storage_api_disk_info(int disk_id, char **response)
{
    virtual_disk_t *disk;
    json_value_t *result;

    if (!g_storage_api || !response) {
        return -EINVAL;
    }

    pthread_mutex_lock(&g_storage_api->lock);

    disk = storage_api_find_disk(disk_id);
    if (!disk) {
        pthread_mutex_unlock(&g_storage_api->lock);
        *response = strdup("{\"error\": \"not_found\"}\n");
        return -ENOENT;
    }

    result = disk_to_json(disk);

    pthread_mutex_unlock(&g_storage_api->lock);

    *response = json_serialize(result, 1);
    json_value_free(result);

    return 0;
}

int storage_api_list_backends(char **response)
{
    json_value_t *root;
    json_value_t *arr;
    int i;

    if (!g_storage_api || !response) {
        return -EINVAL;
    }

    root = json_create_object();
    arr = json_create_array();

    pthread_mutex_lock(&g_storage_api->lock);

    for (i = 0; i < g_storage_api->backend_count; i++) {
        storage_backend_t *be = &g_storage_api->backends[i];
        if (!be->active) {
            continue;
        }

        json_value_t *obj = json_create_object();
        json_object_set_int(obj, "id", be->id);
        json_object_set_string(obj, "name", be->name);
        json_object_set_string(obj, "type", backend_type_names[be->type]);
        json_object_set_string(obj, "base_path", be->base_path);
        json_object_set_number(obj, "total_bytes",
                               (double)be->total_bytes);
        json_object_set_number(obj, "used_bytes",
                               (double)be->used_bytes);

        double usage_pct = 0.0;
        if (be->total_bytes > 0) {
            usage_pct = ((double)be->used_bytes / (double)be->total_bytes)
                        * 100.0;
        }
        json_object_set_number(obj, "usage_percent", usage_pct);
        json_array_append(arr, obj);
    }

    pthread_mutex_unlock(&g_storage_api->lock);

    json_object_set(root, "backends", arr);

    *response = json_serialize(root, 1);
    json_value_free(root);

    return 0;
}
