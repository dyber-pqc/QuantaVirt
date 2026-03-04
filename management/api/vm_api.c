/* ===========================================================================
 * QuantaVirt Hypervisor - VM Lifecycle Operations API
 * File: management/api/vm_api.c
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

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define VM_API_MAX_VMS              256
#define VM_API_NAME_MAX             64
#define VM_API_UUID_LEN             37
#define VM_API_MAX_RESPONSE_SIZE    (64 * 1024)

/* ===========================================================================
 * Types
 * ===========================================================================
 */

typedef enum {
    VM_STATE_STOPPED = 0,
    VM_STATE_STARTING,
    VM_STATE_RUNNING,
    VM_STATE_PAUSED,
    VM_STATE_STOPPING,
    VM_STATE_ERROR
} vm_state_t;

typedef struct {
    uint32_t    id;
    char        name[VM_API_NAME_MAX];
    char        uuid[VM_API_UUID_LEN];
    vm_state_t  state;
    uint32_t    vcpus;
    uint64_t    memory_mb;
    int         disk_count;
    int         nic_count;
    time_t      created_at;
    time_t      started_at;
    double      cpu_percent;
    uint64_t    memory_used_mb;
    int         pqc_enabled;
    int         active;
} vm_entry_t;

typedef struct {
    int             initialized;
    vm_entry_t      vms[VM_API_MAX_VMS];
    int             vm_count;
    uint32_t        next_id;
    pthread_mutex_t lock;
    uint64_t        ops_create;
    uint64_t        ops_start;
    uint64_t        ops_stop;
    uint64_t        ops_destroy;
} vm_api_ctx_t;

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

static vm_api_ctx_t *g_vm_api = NULL;

static const char *vm_state_names[] = {
    "stopped", "starting", "running", "paused", "stopping", "error"
};

/* ===========================================================================
 * Internal Helpers
 * ===========================================================================
 */

static vm_entry_t *vm_api_find_by_id(uint32_t id)
{
    int i;
    for (i = 0; i < g_vm_api->vm_count; i++) {
        if (g_vm_api->vms[i].id == id && g_vm_api->vms[i].active) {
            return &g_vm_api->vms[i];
        }
    }
    return NULL;
}

static vm_entry_t *vm_api_find_by_name(const char *name)
{
    int i;
    for (i = 0; i < g_vm_api->vm_count; i++) {
        if (g_vm_api->vms[i].active &&
            strcmp(g_vm_api->vms[i].name, name) == 0) {
            return &g_vm_api->vms[i];
        }
    }
    return NULL;
}

static void vm_api_generate_uuid(char *uuid, int size)
{
    /* Simplified UUID generation */
    snprintf(uuid, size,
             "%08x-%04x-%04x-%04x-%08x%04x",
             (unsigned)rand(), (unsigned)(rand() & 0xFFFF),
             (unsigned)(0x4000 | (rand() & 0x0FFF)),
             (unsigned)(0x8000 | (rand() & 0x3FFF)),
             (unsigned)rand(), (unsigned)(rand() & 0xFFFF));
}

static json_value_t *vm_entry_to_json(const vm_entry_t *vm)
{
    json_value_t *obj = json_create_object();
    if (!obj) {
        return NULL;
    }

    json_object_set_int(obj, "id", (int)vm->id);
    json_object_set_string(obj, "name", vm->name);
    json_object_set_string(obj, "uuid", vm->uuid);
    json_object_set_string(obj, "state", vm_state_names[vm->state]);
    json_object_set_int(obj, "vcpus", (int)vm->vcpus);
    json_object_set_number(obj, "memory_mb", (double)vm->memory_mb);
    json_object_set_int(obj, "disk_count", vm->disk_count);
    json_object_set_int(obj, "nic_count", vm->nic_count);
    json_object_set_number(obj, "created_at", (double)vm->created_at);
    json_object_set_number(obj, "started_at", (double)vm->started_at);
    json_object_set_number(obj, "cpu_percent", vm->cpu_percent);
    json_object_set_number(obj, "memory_used_mb", (double)vm->memory_used_mb);
    json_object_set_bool(obj, "pqc_enabled", vm->pqc_enabled);

    return obj;
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

int vm_api_init(void)
{
    if (g_vm_api) {
        return -EINVAL;
    }

    g_vm_api = calloc(1, sizeof(vm_api_ctx_t));
    if (!g_vm_api) {
        return -ENOMEM;
    }

    g_vm_api->next_id = 1;

    if (pthread_mutex_init(&g_vm_api->lock, NULL) != 0) {
        free(g_vm_api);
        g_vm_api = NULL;
        return -ENOMEM;
    }

    g_vm_api->initialized = 1;

    printf("[VM_API] VM API initialized\n");
    return 0;
}

void vm_api_shutdown(void)
{
    if (!g_vm_api) {
        return;
    }

    pthread_mutex_destroy(&g_vm_api->lock);

    printf("[VM_API] VM API shut down (created=%lu, started=%lu, "
           "stopped=%lu, destroyed=%lu)\n",
           (unsigned long)g_vm_api->ops_create,
           (unsigned long)g_vm_api->ops_start,
           (unsigned long)g_vm_api->ops_stop,
           (unsigned long)g_vm_api->ops_destroy);

    free(g_vm_api);
    g_vm_api = NULL;
}

int vm_api_create(const char *json_config, char **response)
{
    json_value_t *config;
    json_value_t *result;
    vm_entry_t *vm;
    char error_buf[256];
    const char *name;
    int vcpus;
    int memory_mb;

    if (!g_vm_api || !json_config || !response) {
        return -EINVAL;
    }

    config = json_parse(json_config, error_buf, sizeof(error_buf));
    if (!config) {
        char err[512];
        snprintf(err, sizeof(err),
                 "{\"error\": \"invalid_config\", \"message\": \"%s\"}\n",
                 error_buf);
        *response = strdup(err);
        return -EINVAL;
    }

    name = json_get_string(config, "name", "");
    vcpus = json_get_int(config, "vcpus", 1);
    memory_mb = json_get_int(config, "memory_mb", 1024);

    if (!name || name[0] == '\0') {
        json_value_free(config);
        *response = strdup("{\"error\": \"missing_name\"}\n");
        return -EINVAL;
    }

    pthread_mutex_lock(&g_vm_api->lock);

    /* Check for duplicate name */
    if (vm_api_find_by_name(name)) {
        pthread_mutex_unlock(&g_vm_api->lock);
        json_value_free(config);
        *response = strdup("{\"error\": \"duplicate_name\", "
                           "\"message\": \"VM with this name already exists\"}\n");
        return -EEXIST;
    }

    if (g_vm_api->vm_count >= VM_API_MAX_VMS) {
        pthread_mutex_unlock(&g_vm_api->lock);
        json_value_free(config);
        *response = strdup("{\"error\": \"max_vms_reached\"}\n");
        return -ENOMEM;
    }

    /* Create VM entry */
    vm = &g_vm_api->vms[g_vm_api->vm_count];
    memset(vm, 0, sizeof(vm_entry_t));
    vm->id = g_vm_api->next_id++;
    strncpy(vm->name, name, VM_API_NAME_MAX - 1);
    vm_api_generate_uuid(vm->uuid, VM_API_UUID_LEN);
    vm->state = VM_STATE_STOPPED;
    vm->vcpus = (uint32_t)vcpus;
    vm->memory_mb = (uint64_t)memory_mb;
    vm->disk_count = json_get_int(config, "disk_count", 0);
    vm->nic_count = json_get_int(config, "nic_count", 0);
    vm->pqc_enabled = json_get_bool(config, "pqc_enabled", 0);
    vm->created_at = time(NULL);
    vm->active = 1;

    g_vm_api->vm_count++;
    g_vm_api->ops_create++;

    pthread_mutex_unlock(&g_vm_api->lock);

    json_value_free(config);

    /* Build response */
    result = vm_entry_to_json(vm);
    *response = json_serialize(result, 1);
    json_value_free(result);

    printf("[VM_API] Created VM: id=%u, name=%s, vcpus=%u, memory=%lu MB\n",
           vm->id, vm->name, vm->vcpus, (unsigned long)vm->memory_mb);
    return 0;
}

int vm_api_start(uint32_t vm_id, char **response)
{
    vm_entry_t *vm;
    json_value_t *result;

    if (!g_vm_api || !response) {
        return -EINVAL;
    }

    pthread_mutex_lock(&g_vm_api->lock);

    vm = vm_api_find_by_id(vm_id);
    if (!vm) {
        pthread_mutex_unlock(&g_vm_api->lock);
        *response = strdup("{\"error\": \"not_found\"}\n");
        return -ENOENT;
    }

    if (vm->state == VM_STATE_RUNNING) {
        pthread_mutex_unlock(&g_vm_api->lock);
        *response = strdup("{\"error\": \"already_running\"}\n");
        return -EINVAL;
    }

    if (vm->state != VM_STATE_STOPPED && vm->state != VM_STATE_PAUSED) {
        pthread_mutex_unlock(&g_vm_api->lock);
        *response = strdup("{\"error\": \"invalid_state\", "
                           "\"message\": \"VM must be stopped or paused\"}\n");
        return -EINVAL;
    }

    /* Simulate boot sequence */
    vm->state = VM_STATE_RUNNING;
    vm->started_at = time(NULL);
    g_vm_api->ops_start++;

    pthread_mutex_unlock(&g_vm_api->lock);

    result = vm_entry_to_json(vm);
    *response = json_serialize(result, 1);
    json_value_free(result);

    printf("[VM_API] Started VM: id=%u, name=%s\n", vm->id, vm->name);
    return 0;
}

int vm_api_stop(uint32_t vm_id, int force, char **response)
{
    vm_entry_t *vm;
    json_value_t *result;

    if (!g_vm_api || !response) {
        return -EINVAL;
    }

    pthread_mutex_lock(&g_vm_api->lock);

    vm = vm_api_find_by_id(vm_id);
    if (!vm) {
        pthread_mutex_unlock(&g_vm_api->lock);
        *response = strdup("{\"error\": \"not_found\"}\n");
        return -ENOENT;
    }

    if (vm->state != VM_STATE_RUNNING && vm->state != VM_STATE_PAUSED) {
        pthread_mutex_unlock(&g_vm_api->lock);
        *response = strdup("{\"error\": \"not_running\"}\n");
        return -EINVAL;
    }

    if (force) {
        /* Force stop - immediate */
        vm->state = VM_STATE_STOPPED;
        printf("[VM_API] Force stopped VM: id=%u, name=%s\n",
               vm->id, vm->name);
    } else {
        /* ACPI shutdown - graceful */
        vm->state = VM_STATE_STOPPING;
        /* In real implementation, would send ACPI event and wait */
        vm->state = VM_STATE_STOPPED;
        printf("[VM_API] Gracefully stopped VM: id=%u, name=%s\n",
               vm->id, vm->name);
    }

    g_vm_api->ops_stop++;

    pthread_mutex_unlock(&g_vm_api->lock);

    result = vm_entry_to_json(vm);
    *response = json_serialize(result, 1);
    json_value_free(result);

    return 0;
}

int vm_api_destroy(uint32_t vm_id, char **response)
{
    vm_entry_t *vm;

    if (!g_vm_api || !response) {
        return -EINVAL;
    }

    pthread_mutex_lock(&g_vm_api->lock);

    vm = vm_api_find_by_id(vm_id);
    if (!vm) {
        pthread_mutex_unlock(&g_vm_api->lock);
        *response = strdup("{\"error\": \"not_found\"}\n");
        return -ENOENT;
    }

    if (vm->state == VM_STATE_RUNNING) {
        pthread_mutex_unlock(&g_vm_api->lock);
        *response = strdup("{\"error\": \"still_running\", "
                           "\"message\": \"stop the VM before destroying\"}\n");
        return -EBUSY;
    }

    printf("[VM_API] Destroying VM: id=%u, name=%s\n", vm->id, vm->name);

    vm->active = 0;
    g_vm_api->ops_destroy++;

    pthread_mutex_unlock(&g_vm_api->lock);

    *response = strdup("{\"status\": \"destroyed\"}\n");
    return 0;
}

int vm_api_list(const char *filter_state, char **response)
{
    json_value_t *root;
    json_value_t *arr;
    int i;

    if (!g_vm_api || !response) {
        return -EINVAL;
    }

    root = json_create_object();
    arr = json_create_array();

    pthread_mutex_lock(&g_vm_api->lock);

    for (i = 0; i < g_vm_api->vm_count; i++) {
        vm_entry_t *vm = &g_vm_api->vms[i];
        if (!vm->active) {
            continue;
        }

        /* Apply state filter */
        if (filter_state && filter_state[0]) {
            if (strcmp(vm_state_names[vm->state], filter_state) != 0) {
                continue;
            }
        }

        json_array_append(arr, vm_entry_to_json(vm));
    }

    pthread_mutex_unlock(&g_vm_api->lock);

    json_object_set(root, "vms", arr);

    /* Count active VMs for the response */
    {
        int count = 0;
        pthread_mutex_lock(&g_vm_api->lock);
        for (i = 0; i < g_vm_api->vm_count; i++) {
            if (g_vm_api->vms[i].active) {
                count++;
            }
        }
        pthread_mutex_unlock(&g_vm_api->lock);
        json_object_set_int(root, "total", count);
    }

    *response = json_serialize(root, 1);
    json_value_free(root);

    return 0;
}

int vm_api_info(uint32_t vm_id, char **response)
{
    vm_entry_t *vm;
    json_value_t *result;

    if (!g_vm_api || !response) {
        return -EINVAL;
    }

    pthread_mutex_lock(&g_vm_api->lock);

    vm = vm_api_find_by_id(vm_id);
    if (!vm) {
        pthread_mutex_unlock(&g_vm_api->lock);
        *response = strdup("{\"error\": \"not_found\"}\n");
        return -ENOENT;
    }

    result = vm_entry_to_json(vm);

    pthread_mutex_unlock(&g_vm_api->lock);

    *response = json_serialize(result, 1);
    json_value_free(result);

    return 0;
}

int vm_api_pause(uint32_t vm_id, char **response)
{
    vm_entry_t *vm;
    json_value_t *result;

    if (!g_vm_api || !response) {
        return -EINVAL;
    }

    pthread_mutex_lock(&g_vm_api->lock);

    vm = vm_api_find_by_id(vm_id);
    if (!vm) {
        pthread_mutex_unlock(&g_vm_api->lock);
        *response = strdup("{\"error\": \"not_found\"}\n");
        return -ENOENT;
    }

    if (vm->state != VM_STATE_RUNNING) {
        pthread_mutex_unlock(&g_vm_api->lock);
        *response = strdup("{\"error\": \"not_running\"}\n");
        return -EINVAL;
    }

    vm->state = VM_STATE_PAUSED;

    pthread_mutex_unlock(&g_vm_api->lock);

    result = vm_entry_to_json(vm);
    *response = json_serialize(result, 1);
    json_value_free(result);

    printf("[VM_API] Paused VM: id=%u, name=%s\n", vm->id, vm->name);
    return 0;
}

int vm_api_resume(uint32_t vm_id, char **response)
{
    vm_entry_t *vm;
    json_value_t *result;

    if (!g_vm_api || !response) {
        return -EINVAL;
    }

    pthread_mutex_lock(&g_vm_api->lock);

    vm = vm_api_find_by_id(vm_id);
    if (!vm) {
        pthread_mutex_unlock(&g_vm_api->lock);
        *response = strdup("{\"error\": \"not_found\"}\n");
        return -ENOENT;
    }

    if (vm->state != VM_STATE_PAUSED) {
        pthread_mutex_unlock(&g_vm_api->lock);
        *response = strdup("{\"error\": \"not_paused\"}\n");
        return -EINVAL;
    }

    vm->state = VM_STATE_RUNNING;

    pthread_mutex_unlock(&g_vm_api->lock);

    result = vm_entry_to_json(vm);
    *response = json_serialize(result, 1);
    json_value_free(result);

    printf("[VM_API] Resumed VM: id=%u, name=%s\n", vm->id, vm->name);
    return 0;
}
