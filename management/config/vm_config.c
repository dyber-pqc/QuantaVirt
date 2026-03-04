/* ===========================================================================
 * QuantaVirt Hypervisor - VM Configuration Validation
 * File: management/config/vm_config.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <stdint.h>
#include <stddef.h>
#include <ctype.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define VM_NAME_MAX_LEN         64
#define VM_MAX_VCPUS            256
#define VM_MIN_MEMORY_MB        64
#define VM_MAX_MEMORY_MB        (1024 * 1024)   /* 1 TB */
#define VM_MAX_DISKS            16
#define VM_MAX_NICS             8
#define VM_DISK_PATH_MAX        512
#define VM_NIC_MAC_LEN          18
#define VM_BOOT_ORDER_MAX       8
#define VM_UUID_LEN             37

/* ===========================================================================
 * Types
 * ===========================================================================
 */

typedef enum {
    VM_DISK_RAW = 0,
    VM_DISK_QCOW2,
    VM_DISK_NVME_PASSTHROUGH,
    VM_DISK_VIRTIO_BLK
} vm_disk_type_t;

typedef enum {
    VM_NIC_VIRTIO = 0,
    VM_NIC_E1000,
    VM_NIC_VHOST
} vm_nic_type_t;

typedef enum {
    VM_BOOT_DISK = 0,
    VM_BOOT_CDROM,
    VM_BOOT_NETWORK,
    VM_BOOT_UEFI
} vm_boot_device_t;

typedef enum {
    VM_PQC_NONE = 0,
    VM_PQC_MEMORY_ENCRYPT,
    VM_PQC_FULL
} vm_pqc_mode_t;

typedef struct {
    char            path[VM_DISK_PATH_MAX];
    vm_disk_type_t  type;
    uint64_t        size_mb;
    int             readonly;
    int             bootable;
    int             cache_writeback;
    char            serial[32];
} vm_disk_config_t;

typedef struct {
    vm_nic_type_t   type;
    char            mac[VM_NIC_MAC_LEN];
    char            bridge[64];
    int             vlan_id;
    uint64_t        rate_limit_mbps;
    int             multiqueue;
    int             queue_count;
} vm_nic_config_t;

typedef struct {
    vm_pqc_mode_t   mode;
    int             mlkem_variant;      /* 512, 768, 1024 */
    int             mldsa_variant;      /* 44, 65, 87 */
    int             use_quac100;
    int             memory_encryption;
    int             secure_boot;
    int             attestation;
} vm_pqc_config_t;

typedef struct {
    /* Basic settings */
    char                name[VM_NAME_MAX_LEN];
    char                uuid[VM_UUID_LEN];
    uint32_t            vcpu_count;
    uint64_t            memory_mb;

    /* Disks */
    vm_disk_config_t    disks[VM_MAX_DISKS];
    int                 disk_count;

    /* NICs */
    vm_nic_config_t     nics[VM_MAX_NICS];
    int                 nic_count;

    /* Boot */
    vm_boot_device_t    boot_order[VM_BOOT_ORDER_MAX];
    int                 boot_order_count;

    /* PQC settings */
    vm_pqc_config_t     pqc;

    /* Misc */
    int                 autostart;
    int                 hugepages;
    int                 numa_node;
    char                kernel_path[VM_DISK_PATH_MAX];
    char                initrd_path[VM_DISK_PATH_MAX];
    char                cmdline[1024];

    /* Validation state */
    int                 valid;
    char                error[256];
} vm_config_t;

/* JSON value type (from json_config.c) */
typedef struct json_value json_value_t;

extern json_value_t *json_parse(const char *input, char *error_buf,
                                int error_buf_size);
extern void          json_value_free(json_value_t *v);
extern const char   *json_get_string(const json_value_t *obj, const char *key,
                                     const char *def);
extern int           json_get_int(const json_value_t *obj, const char *key,
                                  int def);
extern double        json_get_number(const json_value_t *obj, const char *key,
                                     double def);
extern int           json_get_bool(const json_value_t *obj, const char *key,
                                   int def);
extern json_value_t *json_object_get(const json_value_t *obj, const char *key);
extern json_value_t *json_array_get(const json_value_t *arr, int index);
extern int           json_array_length(const json_value_t *arr);

/* ===========================================================================
 * Default Values
 * ===========================================================================
 */

static void vm_config_set_defaults(vm_config_t *cfg)
{
    memset(cfg, 0, sizeof(vm_config_t));

    strncpy(cfg->name, "unnamed-vm", VM_NAME_MAX_LEN - 1);
    cfg->vcpu_count = 1;
    cfg->memory_mb = 1024;  /* 1 GB default */

    cfg->boot_order[0] = VM_BOOT_DISK;
    cfg->boot_order_count = 1;

    cfg->pqc.mode = VM_PQC_NONE;
    cfg->pqc.mlkem_variant = 768;
    cfg->pqc.mldsa_variant = 65;
    cfg->pqc.use_quac100 = 1;

    cfg->autostart = 0;
    cfg->hugepages = 0;
    cfg->numa_node = -1;
}

/* ===========================================================================
 * Validation
 * ===========================================================================
 */

static int vm_config_validate_name(vm_config_t *cfg)
{
    int i;
    int len = (int)strlen(cfg->name);

    if (len == 0) {
        snprintf(cfg->error, sizeof(cfg->error), "VM name cannot be empty");
        return -EINVAL;
    }
    if (len >= VM_NAME_MAX_LEN) {
        snprintf(cfg->error, sizeof(cfg->error), "VM name too long (max %d)",
                 VM_NAME_MAX_LEN - 1);
        return -EINVAL;
    }

    /* Name must start with a letter */
    if (!isalpha((unsigned char)cfg->name[0])) {
        snprintf(cfg->error, sizeof(cfg->error),
                 "VM name must start with a letter");
        return -EINVAL;
    }

    /* Name must contain only alphanumeric, dash, underscore */
    for (i = 0; i < len; i++) {
        char c = cfg->name[i];
        if (!isalnum((unsigned char)c) && c != '-' && c != '_') {
            snprintf(cfg->error, sizeof(cfg->error),
                     "VM name contains invalid character '%c'", c);
            return -EINVAL;
        }
    }

    return 0;
}

static int vm_config_validate_resources(vm_config_t *cfg)
{
    if (cfg->vcpu_count == 0 || cfg->vcpu_count > VM_MAX_VCPUS) {
        snprintf(cfg->error, sizeof(cfg->error),
                 "vCPU count must be 1-%d (got %u)",
                 VM_MAX_VCPUS, cfg->vcpu_count);
        return -EINVAL;
    }

    if (cfg->memory_mb < VM_MIN_MEMORY_MB) {
        snprintf(cfg->error, sizeof(cfg->error),
                 "memory must be at least %d MB (got %lu)",
                 VM_MIN_MEMORY_MB, (unsigned long)cfg->memory_mb);
        return -EINVAL;
    }

    if (cfg->memory_mb > VM_MAX_MEMORY_MB) {
        snprintf(cfg->error, sizeof(cfg->error),
                 "memory exceeds maximum %d MB (got %lu)",
                 VM_MAX_MEMORY_MB, (unsigned long)cfg->memory_mb);
        return -EINVAL;
    }

    /* Memory should be a power of 2 or multiple of 256 MB for large values */
    if (cfg->memory_mb >= 1024 && (cfg->memory_mb % 256) != 0) {
        printf("[VM_CONFIG] Warning: memory size %lu MB is not a multiple "
               "of 256 MB\n", (unsigned long)cfg->memory_mb);
    }

    return 0;
}

static int vm_config_validate_disks(vm_config_t *cfg)
{
    int i;

    if (cfg->disk_count > VM_MAX_DISKS) {
        snprintf(cfg->error, sizeof(cfg->error),
                 "too many disks (max %d)", VM_MAX_DISKS);
        return -EINVAL;
    }

    for (i = 0; i < cfg->disk_count; i++) {
        vm_disk_config_t *disk = &cfg->disks[i];

        if (disk->path[0] == '\0' &&
            disk->type != VM_DISK_NVME_PASSTHROUGH) {
            snprintf(cfg->error, sizeof(cfg->error),
                     "disk %d: path is required", i);
            return -EINVAL;
        }

        if (disk->type < VM_DISK_RAW || disk->type > VM_DISK_VIRTIO_BLK) {
            snprintf(cfg->error, sizeof(cfg->error),
                     "disk %d: invalid type %d", i, disk->type);
            return -EINVAL;
        }
    }

    return 0;
}

static int vm_config_validate_nics(vm_config_t *cfg)
{
    int i;

    if (cfg->nic_count > VM_MAX_NICS) {
        snprintf(cfg->error, sizeof(cfg->error),
                 "too many NICs (max %d)", VM_MAX_NICS);
        return -EINVAL;
    }

    for (i = 0; i < cfg->nic_count; i++) {
        vm_nic_config_t *nic = &cfg->nics[i];

        if (nic->type < VM_NIC_VIRTIO || nic->type > VM_NIC_VHOST) {
            snprintf(cfg->error, sizeof(cfg->error),
                     "NIC %d: invalid type %d", i, nic->type);
            return -EINVAL;
        }

        if (nic->vlan_id < 0 || nic->vlan_id > 4094) {
            snprintf(cfg->error, sizeof(cfg->error),
                     "NIC %d: invalid VLAN ID %d", i, nic->vlan_id);
            return -EINVAL;
        }
    }

    return 0;
}

static int vm_config_validate_pqc(vm_config_t *cfg)
{
    vm_pqc_config_t *pqc = &cfg->pqc;

    if (pqc->mode == VM_PQC_NONE) {
        return 0;
    }

    /* Validate ML-KEM variant */
    if (pqc->mlkem_variant != 512 && pqc->mlkem_variant != 768 &&
        pqc->mlkem_variant != 1024) {
        snprintf(cfg->error, sizeof(cfg->error),
                 "invalid ML-KEM variant %d (must be 512, 768, or 1024)",
                 pqc->mlkem_variant);
        return -EINVAL;
    }

    /* Validate ML-DSA variant */
    if (pqc->mldsa_variant != 44 && pqc->mldsa_variant != 65 &&
        pqc->mldsa_variant != 87) {
        snprintf(cfg->error, sizeof(cfg->error),
                 "invalid ML-DSA variant %d (must be 44, 65, or 87)",
                 pqc->mldsa_variant);
        return -EINVAL;
    }

    return 0;
}

int vm_config_validate(vm_config_t *cfg)
{
    int ret;

    if (!cfg) {
        return -EINVAL;
    }

    cfg->error[0] = '\0';
    cfg->valid = 0;

    ret = vm_config_validate_name(cfg);
    if (ret < 0) return ret;

    ret = vm_config_validate_resources(cfg);
    if (ret < 0) return ret;

    ret = vm_config_validate_disks(cfg);
    if (ret < 0) return ret;

    ret = vm_config_validate_nics(cfg);
    if (ret < 0) return ret;

    ret = vm_config_validate_pqc(cfg);
    if (ret < 0) return ret;

    cfg->valid = 1;
    printf("[VM_CONFIG] Configuration validated: name=%s, vcpus=%u, "
           "memory=%lu MB, disks=%d, nics=%d\n",
           cfg->name, cfg->vcpu_count,
           (unsigned long)cfg->memory_mb,
           cfg->disk_count, cfg->nic_count);
    return 0;
}

/* ===========================================================================
 * Parsing from JSON
 * ===========================================================================
 */

static void vm_config_parse_disk(vm_disk_config_t *disk,
                                 const json_value_t *jdisk)
{
    const char *type_str;
    const char *path;

    path = json_get_string(jdisk, "path", "");
    strncpy(disk->path, path, VM_DISK_PATH_MAX - 1);

    type_str = json_get_string(jdisk, "type", "raw");
    if (strcmp(type_str, "raw") == 0) {
        disk->type = VM_DISK_RAW;
    } else if (strcmp(type_str, "qcow2") == 0) {
        disk->type = VM_DISK_QCOW2;
    } else if (strcmp(type_str, "nvme") == 0) {
        disk->type = VM_DISK_NVME_PASSTHROUGH;
    } else if (strcmp(type_str, "virtio") == 0) {
        disk->type = VM_DISK_VIRTIO_BLK;
    } else {
        disk->type = VM_DISK_RAW;
    }

    disk->size_mb = (uint64_t)json_get_int(jdisk, "size_mb", 0);
    disk->readonly = json_get_bool(jdisk, "readonly", 0);
    disk->bootable = json_get_bool(jdisk, "bootable", 0);
    disk->cache_writeback = json_get_bool(jdisk, "cache_writeback", 1);

    strncpy(disk->serial,
            json_get_string(jdisk, "serial", ""),
            sizeof(disk->serial) - 1);
}

static void vm_config_parse_nic(vm_nic_config_t *nic,
                                const json_value_t *jnic)
{
    const char *type_str;

    type_str = json_get_string(jnic, "type", "virtio");
    if (strcmp(type_str, "virtio") == 0) {
        nic->type = VM_NIC_VIRTIO;
    } else if (strcmp(type_str, "e1000") == 0) {
        nic->type = VM_NIC_E1000;
    } else if (strcmp(type_str, "vhost") == 0) {
        nic->type = VM_NIC_VHOST;
    } else {
        nic->type = VM_NIC_VIRTIO;
    }

    strncpy(nic->mac,
            json_get_string(jnic, "mac", ""),
            VM_NIC_MAC_LEN - 1);
    strncpy(nic->bridge,
            json_get_string(jnic, "bridge", ""),
            sizeof(nic->bridge) - 1);
    nic->vlan_id = json_get_int(jnic, "vlan_id", 0);
    nic->rate_limit_mbps = (uint64_t)json_get_int(jnic, "rate_limit_mbps", 0);
    nic->multiqueue = json_get_bool(jnic, "multiqueue", 0);
    nic->queue_count = json_get_int(jnic, "queue_count", 1);
}

static void vm_config_generate_mac(char *mac, int index)
{
    /* Generate a locally administered MAC address */
    snprintf(mac, VM_NIC_MAC_LEN, "52:54:00:12:34:%02x", index & 0xFF);
}

vm_config_t *vm_config_parse(const char *json_str)
{
    vm_config_t *cfg;
    json_value_t *root;
    json_value_t *arr;
    char error_buf[256];
    int i;

    if (!json_str) {
        return NULL;
    }

    cfg = calloc(1, sizeof(vm_config_t));
    if (!cfg) {
        return NULL;
    }

    vm_config_set_defaults(cfg);

    root = json_parse(json_str, error_buf, sizeof(error_buf));
    if (!root) {
        snprintf(cfg->error, sizeof(cfg->error), "JSON parse error: %.237s",
                 error_buf);
        return cfg;
    }

    /* Parse basic settings */
    strncpy(cfg->name,
            json_get_string(root, "name", "unnamed-vm"),
            VM_NAME_MAX_LEN - 1);
    strncpy(cfg->uuid,
            json_get_string(root, "uuid", ""),
            VM_UUID_LEN - 1);

    cfg->vcpu_count = (uint32_t)json_get_int(root, "vcpus", 1);
    cfg->memory_mb = (uint64_t)json_get_int(root, "memory_mb", 1024);

    /* Parse disks */
    arr = json_object_get(root, "disks");
    if (arr) {
        int count = json_array_length(arr);
        if (count > VM_MAX_DISKS) {
            count = VM_MAX_DISKS;
        }
        for (i = 0; i < count; i++) {
            json_value_t *jdisk = json_array_get(arr, i);
            if (jdisk) {
                vm_config_parse_disk(&cfg->disks[cfg->disk_count], jdisk);
                cfg->disk_count++;
            }
        }
    }

    /* Parse NICs */
    arr = json_object_get(root, "nics");
    if (arr) {
        int count = json_array_length(arr);
        if (count > VM_MAX_NICS) {
            count = VM_MAX_NICS;
        }
        for (i = 0; i < count; i++) {
            json_value_t *jnic = json_array_get(arr, i);
            if (jnic) {
                vm_config_parse_nic(&cfg->nics[cfg->nic_count], jnic);
                /* Generate MAC if not specified */
                if (cfg->nics[cfg->nic_count].mac[0] == '\0') {
                    vm_config_generate_mac(
                        cfg->nics[cfg->nic_count].mac, cfg->nic_count);
                }
                cfg->nic_count++;
            }
        }
    }

    /* Parse boot order */
    arr = json_object_get(root, "boot_order");
    if (arr) {
        int count = json_array_length(arr);
        if (count > VM_BOOT_ORDER_MAX) {
            count = VM_BOOT_ORDER_MAX;
        }
        cfg->boot_order_count = 0;
        for (i = 0; i < count; i++) {
            json_value_t *item = json_array_get(arr, i);
            if (item) {
                /* Access string value directly - type 3 means string */
                int *type_ptr = (int *)item;
                if (*type_ptr == 3) {
                    char **str_ptr = (char **)((char *)item + sizeof(int) +
                                              sizeof(char *));
                    const char *dev = *str_ptr;
                    if (dev) {
                        if (strcmp(dev, "disk") == 0) {
                            cfg->boot_order[cfg->boot_order_count++] =
                                VM_BOOT_DISK;
                        } else if (strcmp(dev, "cdrom") == 0) {
                            cfg->boot_order[cfg->boot_order_count++] =
                                VM_BOOT_CDROM;
                        } else if (strcmp(dev, "network") == 0) {
                            cfg->boot_order[cfg->boot_order_count++] =
                                VM_BOOT_NETWORK;
                        } else if (strcmp(dev, "uefi") == 0) {
                            cfg->boot_order[cfg->boot_order_count++] =
                                VM_BOOT_UEFI;
                        }
                    }
                }
            }
        }
    }

    /* Parse PQC settings */
    {
        json_value_t *jpqc = json_object_get(root, "pqc");
        if (jpqc) {
            const char *mode = json_get_string(jpqc, "mode", "none");
            if (strcmp(mode, "memory_encrypt") == 0) {
                cfg->pqc.mode = VM_PQC_MEMORY_ENCRYPT;
            } else if (strcmp(mode, "full") == 0) {
                cfg->pqc.mode = VM_PQC_FULL;
            } else {
                cfg->pqc.mode = VM_PQC_NONE;
            }

            cfg->pqc.mlkem_variant = json_get_int(jpqc, "mlkem_variant", 768);
            cfg->pqc.mldsa_variant = json_get_int(jpqc, "mldsa_variant", 65);
            cfg->pqc.use_quac100 = json_get_bool(jpqc, "use_quac100", 1);
            cfg->pqc.memory_encryption =
                json_get_bool(jpqc, "memory_encryption", 0);
            cfg->pqc.secure_boot = json_get_bool(jpqc, "secure_boot", 0);
            cfg->pqc.attestation = json_get_bool(jpqc, "attestation", 0);
        }
    }

    /* Parse misc settings */
    cfg->autostart = json_get_bool(root, "autostart", 0);
    cfg->hugepages = json_get_bool(root, "hugepages", 0);
    cfg->numa_node = json_get_int(root, "numa_node", -1);

    strncpy(cfg->kernel_path,
            json_get_string(root, "kernel", ""),
            VM_DISK_PATH_MAX - 1);
    strncpy(cfg->initrd_path,
            json_get_string(root, "initrd", ""),
            VM_DISK_PATH_MAX - 1);
    strncpy(cfg->cmdline,
            json_get_string(root, "cmdline", ""),
            sizeof(cfg->cmdline) - 1);

    json_value_free(root);

    /* Validate */
    vm_config_validate(cfg);

    return cfg;
}

vm_config_t *vm_config_parse_file(const char *filename)
{
    FILE *fp;
    long fsize;
    char *content;
    vm_config_t *cfg;

    if (!filename) {
        return NULL;
    }

    fp = fopen(filename, "r");
    if (!fp) {
        cfg = calloc(1, sizeof(vm_config_t));
        if (cfg) {
            snprintf(cfg->error, sizeof(cfg->error),
                     "failed to open %s: %s", filename, strerror(errno));
        }
        return cfg;
    }

    fseek(fp, 0, SEEK_END);
    fsize = ftell(fp);
    fseek(fp, 0, SEEK_SET);

    content = calloc(1, fsize + 1);
    if (!content) {
        fclose(fp);
        return NULL;
    }

    fread(content, 1, fsize, fp);
    fclose(fp);

    cfg = vm_config_parse(content);
    free(content);

    return cfg;
}

void vm_config_free(vm_config_t *cfg)
{
    free(cfg);
}

const char *vm_config_get_error(const vm_config_t *cfg)
{
    if (!cfg || cfg->error[0] == '\0') {
        return NULL;
    }
    return cfg->error;
}

int vm_config_is_valid(const vm_config_t *cfg)
{
    return cfg ? cfg->valid : 0;
}

void vm_config_dump(const vm_config_t *cfg)
{
    int i;

    if (!cfg) {
        return;
    }

    printf("[VM_CONFIG] VM Configuration:\n");
    printf("[VM_CONFIG]   name:    %s\n", cfg->name);
    printf("[VM_CONFIG]   uuid:    %s\n",
           cfg->uuid[0] ? cfg->uuid : "(auto)");
    printf("[VM_CONFIG]   vcpus:   %u\n", cfg->vcpu_count);
    printf("[VM_CONFIG]   memory:  %lu MB\n", (unsigned long)cfg->memory_mb);
    printf("[VM_CONFIG]   disks:   %d\n", cfg->disk_count);

    for (i = 0; i < cfg->disk_count; i++) {
        printf("[VM_CONFIG]     disk[%d]: %s (type=%d)\n",
               i, cfg->disks[i].path, cfg->disks[i].type);
    }

    printf("[VM_CONFIG]   nics:    %d\n", cfg->nic_count);
    for (i = 0; i < cfg->nic_count; i++) {
        printf("[VM_CONFIG]     nic[%d]: mac=%s bridge=%s\n",
               i, cfg->nics[i].mac, cfg->nics[i].bridge);
    }

    printf("[VM_CONFIG]   pqc:     mode=%d, mlkem=%d, mldsa=%d\n",
           cfg->pqc.mode, cfg->pqc.mlkem_variant, cfg->pqc.mldsa_variant);
    printf("[VM_CONFIG]   valid:   %s\n", cfg->valid ? "yes" : "no");

    if (cfg->error[0]) {
        printf("[VM_CONFIG]   error:   %s\n", cfg->error);
    }
}
