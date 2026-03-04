/* ===========================================================================
 * QuantaVirt Hypervisor - VM Configuration Management
 * File: hypervisor/core/vm/vm_config.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Manages VM configuration: creation, loading, saving, and validation.
 *
 * VM configurations define the virtual hardware layout of a VM:
 *   - Name and UUID
 *   - Number of vCPUs and memory size
 *   - Disk and NIC devices
 *   - Boot order and PQC settings
 *
 * Design:
 *   - Configuration stored in a vm_config_t structure
 *   - Simple key=value parser for loading from file
 *   - Validation checks consistency (e.g., vcpus > 0, memory > 0)
 *   - Default configuration generation for quick VM creation
 *
 * Thread Safety:
 *   VM configurations are typically accessed single-threaded during
 *   VM creation/destruction. No internal locking.
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/debug.h>

/* ===========================================================================
 * Constants
 * =========================================================================== */

#define VM_CONFIG_NAME_LEN          64
#define VM_CONFIG_UUID_LEN          37      /* "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx\0" */
#define VM_CONFIG_MAX_DISKS         8
#define VM_CONFIG_MAX_NICS          4
#define VM_CONFIG_PATH_LEN          256
#define VM_CONFIG_BOOT_ORDER_LEN    16

/* Default configuration values */
#define VM_CONFIG_DEFAULT_VCPUS     1
#define VM_CONFIG_DEFAULT_MEMORY_MB 512
#define VM_CONFIG_MIN_VCPUS         1
#define VM_CONFIG_MAX_VCPUS         256
#define VM_CONFIG_MIN_MEMORY_MB     64
#define VM_CONFIG_MAX_MEMORY_MB     (1024 * 1024)   /* 1 TB */

/* ===========================================================================
 * Types
 * =========================================================================== */

/**
 * Disk configuration.
 */
typedef struct vm_disk_config {
    char        path[VM_CONFIG_PATH_LEN];   /* Disk image path */
    uint64_t    size_mb;                    /* Size in MB (0 = use file size) */
    bool        readonly;
    bool        active;
} vm_disk_config_t;

/**
 * NIC configuration.
 */
typedef struct vm_nic_config {
    uint8_t     mac[6];                     /* MAC address */
    char        bridge[VM_CONFIG_NAME_LEN]; /* Bridge device name */
    char        model[32];                  /* NIC model (e.g., "virtio") */
    bool        active;
} vm_nic_config_t;

/**
 * Complete VM configuration.
 */
typedef struct vm_config {
    char                name[VM_CONFIG_NAME_LEN];
    char                uuid[VM_CONFIG_UUID_LEN];
    uint32_t            vcpus;
    uint64_t            memory_mb;
    vm_disk_config_t    disks[VM_CONFIG_MAX_DISKS];
    uint32_t            nr_disks;
    vm_nic_config_t     nics[VM_CONFIG_MAX_NICS];
    uint32_t            nr_nics;
    char                boot_order[VM_CONFIG_BOOT_ORDER_LEN];
    bool                pqc_enabled;
    bool                valid;
} vm_config_t;

extern void *memset(void *s, int c, size_t n);
extern void *memcpy(void *dst, const void *src, size_t n);
extern int memcmp(const void *s1, const void *s2, size_t n);

/* ===========================================================================
 * String Helpers
 * =========================================================================== */

static void str_copy_cfg(char *dst, const char *src, size_t max)
{
    size_t i;
    for (i = 0; i < max - 1 && src[i] != '\0'; i++)
        dst[i] = src[i];
    dst[i] = '\0';
}

static size_t str_len(const char *s)
{
    size_t len = 0;
    while (s[len] != '\0')
        len++;
    return len;
}

static bool str_equal(const char *a, const char *b)
{
    while (*a && *b) {
        if (*a != *b)
            return false;
        a++;
        b++;
    }
    return *a == *b;
}

/**
 * parse_uint64 - Parse an unsigned integer from a string.
 * @s: Input string
 * @out: Output value
 *
 * Returns 0 on success, -EINVAL on parse failure.
 */
static int parse_uint64(const char *s, uint64_t *out)
{
    uint64_t val = 0;

    if (!s || !out || *s == '\0')
        return -EINVAL;

    while (*s) {
        if (*s < '0' || *s > '9')
            return -EINVAL;
        val = val * 10 + (uint64_t)(*s - '0');
        s++;
    }

    *out = val;
    return 0;
}

/**
 * skip_whitespace - Advance past whitespace characters.
 * @s: Input string
 *
 * Returns pointer to first non-whitespace character.
 */
static const char *skip_whitespace(const char *s)
{
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n')
        s++;
    return s;
}

/* ===========================================================================
 * Public API
 * =========================================================================== */

/**
 * vm_config_init - Initialize a VM config structure with defaults.
 * @config: Configuration to initialize
 *
 * Returns 0 on success, negative errno on failure.
 */
int vm_config_init(vm_config_t *config)
{
    if (!config)
        return -EINVAL;

    memset(config, 0, sizeof(vm_config_t));

    str_copy_cfg(config->name, "default-vm", VM_CONFIG_NAME_LEN);
    str_copy_cfg(config->uuid, "00000000-0000-0000-0000-000000000000",
                 VM_CONFIG_UUID_LEN);

    config->vcpus = VM_CONFIG_DEFAULT_VCPUS;
    config->memory_mb = VM_CONFIG_DEFAULT_MEMORY_MB;
    config->nr_disks = 0;
    config->nr_nics = 0;

    str_copy_cfg(config->boot_order, "cdn", VM_CONFIG_BOOT_ORDER_LEN);

    config->pqc_enabled = false;
    config->valid = true;

    return 0;
}

/**
 * vm_config_set_name - Set the VM name.
 * @config: Configuration
 * @name: New VM name
 *
 * Returns 0 on success, negative errno on failure.
 */
int vm_config_set_name(vm_config_t *config, const char *name)
{
    if (!config || !name)
        return -EINVAL;

    if (str_len(name) == 0 || str_len(name) >= VM_CONFIG_NAME_LEN)
        return -EINVAL;

    str_copy_cfg(config->name, name, VM_CONFIG_NAME_LEN);
    return 0;
}

/**
 * vm_config_set_uuid - Set the VM UUID.
 * @config: Configuration
 * @uuid: UUID string (36 characters + null)
 *
 * Returns 0 on success, negative errno on failure.
 */
int vm_config_set_uuid(vm_config_t *config, const char *uuid)
{
    if (!config || !uuid)
        return -EINVAL;

    if (str_len(uuid) != 36)
        return -EINVAL;

    str_copy_cfg(config->uuid, uuid, VM_CONFIG_UUID_LEN);
    return 0;
}

/**
 * vm_config_set_vcpus - Set the number of vCPUs.
 * @config: Configuration
 * @vcpus: Number of vCPUs
 *
 * Returns 0 on success, negative errno on failure.
 */
int vm_config_set_vcpus(vm_config_t *config, uint32_t vcpus)
{
    if (!config)
        return -EINVAL;

    if (vcpus < VM_CONFIG_MIN_VCPUS || vcpus > VM_CONFIG_MAX_VCPUS)
        return -ERANGE;

    config->vcpus = vcpus;
    return 0;
}

/**
 * vm_config_set_memory - Set the memory size in MB.
 * @config: Configuration
 * @memory_mb: Memory size in megabytes
 *
 * Returns 0 on success, negative errno on failure.
 */
int vm_config_set_memory(vm_config_t *config, uint64_t memory_mb)
{
    if (!config)
        return -EINVAL;

    if (memory_mb < VM_CONFIG_MIN_MEMORY_MB ||
        memory_mb > VM_CONFIG_MAX_MEMORY_MB)
        return -ERANGE;

    config->memory_mb = memory_mb;
    return 0;
}

/**
 * vm_config_add_disk - Add a disk to the VM configuration.
 * @config: Configuration
 * @path: Disk image file path
 * @size_mb: Disk size in MB (0 = use file size)
 * @readonly: Whether the disk is read-only
 *
 * Returns disk index on success, negative errno on failure.
 */
int vm_config_add_disk(vm_config_t *config, const char *path,
                       uint64_t size_mb, bool readonly)
{
    vm_disk_config_t *disk;

    if (!config || !path)
        return -EINVAL;

    if (config->nr_disks >= VM_CONFIG_MAX_DISKS)
        return -ENOSPC;

    disk = &config->disks[config->nr_disks];

    str_copy_cfg(disk->path, path, VM_CONFIG_PATH_LEN);
    disk->size_mb = size_mb;
    disk->readonly = readonly;
    disk->active = true;

    config->nr_disks++;

    return (int)(config->nr_disks - 1);
}

/**
 * vm_config_add_nic - Add a NIC to the VM configuration.
 * @config: Configuration
 * @mac: MAC address (6 bytes)
 * @bridge: Bridge device name (or NULL for default)
 * @model: NIC model string (or NULL for "virtio")
 *
 * Returns NIC index on success, negative errno on failure.
 */
int vm_config_add_nic(vm_config_t *config, const uint8_t *mac,
                      const char *bridge, const char *model)
{
    vm_nic_config_t *nic;

    if (!config)
        return -EINVAL;

    if (config->nr_nics >= VM_CONFIG_MAX_NICS)
        return -ENOSPC;

    nic = &config->nics[config->nr_nics];

    if (mac)
        memcpy(nic->mac, mac, 6);
    else
        memset(nic->mac, 0, 6);

    if (bridge)
        str_copy_cfg(nic->bridge, bridge, VM_CONFIG_NAME_LEN);
    else
        str_copy_cfg(nic->bridge, "br0", VM_CONFIG_NAME_LEN);

    if (model)
        str_copy_cfg(nic->model, model, 32);
    else
        str_copy_cfg(nic->model, "virtio", 32);

    nic->active = true;
    config->nr_nics++;

    return (int)(config->nr_nics - 1);
}

/**
 * vm_config_set_pqc - Enable or disable PQC for the VM.
 * @config: Configuration
 * @enabled: true to enable PQC
 */
void vm_config_set_pqc(vm_config_t *config, bool enabled)
{
    if (config)
        config->pqc_enabled = enabled;
}

/**
 * vm_config_validate - Validate the VM configuration.
 * @config: Configuration to validate
 *
 * Checks that all required fields are set and values are within
 * acceptable ranges.
 *
 * Returns 0 if valid, negative errno describing the first error found.
 */
int vm_config_validate(const vm_config_t *config)
{
    uint32_t i;

    if (!config)
        return -EINVAL;

    /* Check name */
    if (str_len(config->name) == 0) {
        pr_err("vm_config: name is empty");
        return -EINVAL;
    }

    /* Check vCPUs */
    if (config->vcpus < VM_CONFIG_MIN_VCPUS ||
        config->vcpus > VM_CONFIG_MAX_VCPUS) {
        pr_err("vm_config: vcpus %u out of range [%u, %u]",
               config->vcpus, VM_CONFIG_MIN_VCPUS, VM_CONFIG_MAX_VCPUS);
        return -ERANGE;
    }

    /* Check memory */
    if (config->memory_mb < VM_CONFIG_MIN_MEMORY_MB ||
        config->memory_mb > VM_CONFIG_MAX_MEMORY_MB) {
        pr_err("vm_config: memory %llu MB out of range [%u, %u]",
               config->memory_mb, VM_CONFIG_MIN_MEMORY_MB,
               VM_CONFIG_MAX_MEMORY_MB);
        return -ERANGE;
    }

    /* Validate disks */
    for (i = 0; i < config->nr_disks; i++) {
        if (!config->disks[i].active)
            continue;
        if (str_len(config->disks[i].path) == 0) {
            pr_err("vm_config: disk %u has empty path", i);
            return -EINVAL;
        }
    }

    /* Validate NICs */
    for (i = 0; i < config->nr_nics; i++) {
        if (!config->nics[i].active)
            continue;
        if (str_len(config->nics[i].model) == 0) {
            pr_err("vm_config: nic %u has empty model", i);
            return -EINVAL;
        }
    }

    return 0;
}

/**
 * vm_config_load - Parse a VM configuration from a key=value buffer.
 * @config: Output configuration
 * @buf: Input buffer containing "key=value\n" pairs
 * @buf_len: Length of the buffer
 *
 * Supported keys: name, uuid, vcpus, memory_mb, boot_order, pqc_enabled,
 * disk_path, nic_mac, nic_bridge, nic_model
 *
 * Returns 0 on success, negative errno on failure.
 */
int vm_config_load(vm_config_t *config, const char *buf, size_t buf_len)
{
    const char *pos;
    const char *end;

    if (!config || !buf || buf_len == 0)
        return -EINVAL;

    vm_config_init(config);

    pos = buf;
    end = buf + buf_len;

    while (pos < end) {
        const char *line_start;
        const char *eq;
        const char *line_end;
        char key[64];
        char val[VM_CONFIG_PATH_LEN];
        size_t key_len, val_len;

        pos = skip_whitespace(pos);
        if (pos >= end)
            break;

        /* Skip comments */
        if (*pos == '#' || *pos == ';') {
            while (pos < end && *pos != '\n')
                pos++;
            pos++;
            continue;
        }

        line_start = pos;

        /* Find end of line */
        line_end = pos;
        while (line_end < end && *line_end != '\n')
            line_end++;

        /* Find '=' separator */
        eq = pos;
        while (eq < line_end && *eq != '=')
            eq++;

        if (eq >= line_end || eq == pos) {
            pos = line_end + 1;
            continue;
        }

        /* Extract key */
        key_len = (size_t)(eq - line_start);
        if (key_len >= sizeof(key))
            key_len = sizeof(key) - 1;
        {
            size_t i;
            for (i = 0; i < key_len; i++)
                key[i] = line_start[i];
            key[key_len] = '\0';
        }

        /* Trim trailing whitespace from key */
        while (key_len > 0 && (key[key_len - 1] == ' ' ||
               key[key_len - 1] == '\t')) {
            key_len--;
            key[key_len] = '\0';
        }

        /* Extract value */
        eq++;   /* skip '=' */
        eq = skip_whitespace(eq);
        val_len = (size_t)(line_end - eq);
        if (val_len >= sizeof(val))
            val_len = sizeof(val) - 1;
        {
            size_t i;
            for (i = 0; i < val_len; i++)
                val[i] = eq[i];
            val[val_len] = '\0';
        }

        /* Trim trailing whitespace from value */
        while (val_len > 0 && (val[val_len - 1] == ' ' ||
               val[val_len - 1] == '\t' || val[val_len - 1] == '\r')) {
            val_len--;
            val[val_len] = '\0';
        }

        /* Process key=value */
        if (str_equal(key, "name")) {
            vm_config_set_name(config, val);
        } else if (str_equal(key, "uuid")) {
            vm_config_set_uuid(config, val);
        } else if (str_equal(key, "vcpus")) {
            uint64_t v;
            if (parse_uint64(val, &v) == 0)
                vm_config_set_vcpus(config, (uint32_t)v);
        } else if (str_equal(key, "memory_mb")) {
            uint64_t v;
            if (parse_uint64(val, &v) == 0)
                vm_config_set_memory(config, v);
        } else if (str_equal(key, "boot_order")) {
            str_copy_cfg(config->boot_order, val, VM_CONFIG_BOOT_ORDER_LEN);
        } else if (str_equal(key, "pqc_enabled")) {
            config->pqc_enabled = str_equal(val, "true") ||
                                  str_equal(val, "1");
        } else if (str_equal(key, "disk_path")) {
            vm_config_add_disk(config, val, 0, false);
        }

        pos = line_end + 1;
    }

    return vm_config_validate(config);
}

/**
 * vm_config_save - Serialize a VM configuration to a buffer.
 * @config: Configuration to serialize
 * @buf: Output buffer
 * @buf_size: Size of the output buffer
 *
 * Writes key=value pairs separated by newlines.
 *
 * Returns number of bytes written, or negative errno on failure.
 */
int vm_config_save(const vm_config_t *config, char *buf, size_t buf_size)
{
    size_t offset = 0;
    uint32_t i;

    if (!config || !buf || buf_size < 256)
        return -EINVAL;

    /* Helper macro for appending to buffer */
    #define APPEND(fmt_str) do { \
        const char *s = (fmt_str); \
        while (*s && offset < buf_size - 1) \
            buf[offset++] = *s++; \
    } while (0)

    APPEND("# QuantaVirt VM Configuration\n");
    APPEND("name=");
    APPEND(config->name);
    APPEND("\n");

    APPEND("uuid=");
    APPEND(config->uuid);
    APPEND("\n");

    /* Write numeric values as decimal strings */
    {
        char num_buf[32];
        uint64_t v;
        int pos;

        /* vcpus */
        APPEND("vcpus=");
        v = config->vcpus;
        pos = 0;
        if (v == 0) {
            num_buf[pos++] = '0';
        } else {
            char tmp[32];
            int tpos = 0;
            while (v > 0) {
                tmp[tpos++] = '0' + (char)(v % 10);
                v /= 10;
            }
            while (tpos > 0)
                num_buf[pos++] = tmp[--tpos];
        }
        num_buf[pos] = '\0';
        APPEND(num_buf);
        APPEND("\n");

        /* memory_mb */
        APPEND("memory_mb=");
        v = config->memory_mb;
        pos = 0;
        if (v == 0) {
            num_buf[pos++] = '0';
        } else {
            char tmp[32];
            int tpos = 0;
            while (v > 0) {
                tmp[tpos++] = '0' + (char)(v % 10);
                v /= 10;
            }
            while (tpos > 0)
                num_buf[pos++] = tmp[--tpos];
        }
        num_buf[pos] = '\0';
        APPEND(num_buf);
        APPEND("\n");
    }

    APPEND("boot_order=");
    APPEND(config->boot_order);
    APPEND("\n");

    APPEND("pqc_enabled=");
    APPEND(config->pqc_enabled ? "true" : "false");
    APPEND("\n");

    /* Disks */
    for (i = 0; i < config->nr_disks; i++) {
        if (!config->disks[i].active)
            continue;
        APPEND("disk_path=");
        APPEND(config->disks[i].path);
        APPEND("\n");
    }

    #undef APPEND

    buf[offset] = '\0';
    return (int)offset;
}

/**
 * vm_config_generate_default - Generate a default VM configuration.
 * @config: Output configuration
 * @name: VM name
 * @vcpus: Number of vCPUs
 * @memory_mb: Memory size in MB
 *
 * Returns 0 on success, negative errno on failure.
 */
int vm_config_generate_default(vm_config_t *config, const char *name,
                               uint32_t vcpus, uint64_t memory_mb)
{
    int ret;

    ret = vm_config_init(config);
    if (ret != 0)
        return ret;

    if (name)
        vm_config_set_name(config, name);

    ret = vm_config_set_vcpus(config, vcpus);
    if (ret != 0)
        return ret;

    ret = vm_config_set_memory(config, memory_mb);
    if (ret != 0)
        return ret;

    return vm_config_validate(config);
}
