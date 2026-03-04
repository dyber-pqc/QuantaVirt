/* ===========================================================================
 * QuantaVirt Hypervisor - Configuration File Parser
 * File: management/config/config_parser.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <ctype.h>
#include <errno.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define CONFIG_MAX_LINE_LEN     4096
#define CONFIG_MAX_KEY_LEN      256
#define CONFIG_MAX_VALUE_LEN    4096
#define CONFIG_MAX_ENTRIES      512
#define CONFIG_MAX_SECTIONS     64
#define CONFIG_MAX_PATH_DEPTH   16
#define CONFIG_ERROR_BUF_SIZE   256

/* ===========================================================================
 * Types
 * ===========================================================================
 */

typedef enum {
    CONFIG_TYPE_STRING = 0,
    CONFIG_TYPE_INT,
    CONFIG_TYPE_FLOAT,
    CONFIG_TYPE_BOOL,
    CONFIG_TYPE_ARRAY,
    CONFIG_TYPE_OBJECT
} config_type_t;

typedef struct {
    char            key[CONFIG_MAX_KEY_LEN];
    char            section[CONFIG_MAX_KEY_LEN];
    config_type_t   type;
    union {
        char        str_val[CONFIG_MAX_VALUE_LEN];
        long        int_val;
        double      float_val;
        int         bool_val;
    };
    int             line_number;
} config_entry_t;

typedef struct {
    config_entry_t  entries[CONFIG_MAX_ENTRIES];
    int             entry_count;
    char            filename[512];
    char            error[CONFIG_ERROR_BUF_SIZE];
    int             error_line;
} config_t;

/* ===========================================================================
 * Forward Declarations (JSON parsing from json_config.c)
 * ===========================================================================
 */

typedef struct json_value json_value_t;

extern json_value_t *json_parse(const char *input, char *error_buf,
                                int error_buf_size);
extern void          json_value_free(json_value_t *v);

/* JSON type enum (must match json_config.c) */
#define JSON_TYPE_NULL   0
#define JSON_TYPE_BOOL   1
#define JSON_TYPE_NUMBER 2
#define JSON_TYPE_STRING 3
#define JSON_TYPE_ARRAY  4
#define JSON_TYPE_OBJECT 5

/* Access fields through known layout */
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
 * Internal Helpers
 * ===========================================================================
 */

static config_t *config_create(void)
{
    config_t *cfg = calloc(1, sizeof(config_t));
    return cfg;
}

static int config_add_entry(config_t *cfg, const char *section,
                            const char *key, config_type_t type,
                            const void *value, int line)
{
    config_entry_t *entry;

    if (cfg->entry_count >= CONFIG_MAX_ENTRIES) {
        snprintf(cfg->error, sizeof(cfg->error),
                 "maximum config entries exceeded");
        cfg->error_line = line;
        return -ENOMEM;
    }

    entry = &cfg->entries[cfg->entry_count];
    memset(entry, 0, sizeof(config_entry_t));

    if (section) {
        strncpy(entry->section, section, CONFIG_MAX_KEY_LEN - 1);
    }
    strncpy(entry->key, key, CONFIG_MAX_KEY_LEN - 1);
    entry->type = type;
    entry->line_number = line;

    switch (type) {
    case CONFIG_TYPE_STRING:
        strncpy(entry->str_val, (const char *)value, CONFIG_MAX_VALUE_LEN - 1);
        break;
    case CONFIG_TYPE_INT:
        entry->int_val = *(const long *)value;
        break;
    case CONFIG_TYPE_FLOAT:
        entry->float_val = *(const double *)value;
        break;
    case CONFIG_TYPE_BOOL:
        entry->bool_val = *(const int *)value;
        break;
    default:
        break;
    }

    cfg->entry_count++;
    return 0;
}

static void config_flatten_json(config_t *cfg, json_value_t *val,
                                const char *prefix, int depth)
{
    /* We rely on the known layout of json_value_t from json_config.c.
     * The struct has: type (int), key (char*), union, children, child_count.
     * We access via the extern functions instead. */

    /* Access type field at known offset */
    int *type_ptr = (int *)val;
    int type = *type_ptr;
    int i;

    if (depth > CONFIG_MAX_PATH_DEPTH) {
        return;
    }

    switch (type) {
    case JSON_TYPE_STRING: {
        /* str_val is at offset after key pointer and bool_val/num_val union */
        char **key_ptr = (char **)((char *)val + sizeof(int));
        char *str_ptr = *((char **)((char *)val + sizeof(int) + sizeof(char *)));
        (void)key_ptr;
        if (str_ptr) {
            config_add_entry(cfg, "", prefix, CONFIG_TYPE_STRING, str_ptr, 0);
        }
        break;
    }
    case JSON_TYPE_NUMBER: {
        double num = *((double *)((char *)val + sizeof(int) + sizeof(char *)));
        if (num == (long)num) {
            long lval = (long)num;
            config_add_entry(cfg, "", prefix, CONFIG_TYPE_INT, &lval, 0);
        } else {
            config_add_entry(cfg, "", prefix, CONFIG_TYPE_FLOAT, &num, 0);
        }
        break;
    }
    case JSON_TYPE_BOOL: {
        int bval = *((int *)((char *)val + sizeof(int) + sizeof(char *)));
        config_add_entry(cfg, "", prefix, CONFIG_TYPE_BOOL, &bval, 0);
        break;
    }
    case JSON_TYPE_OBJECT: {
        /* Access children array and count - at known offsets after the union */
        /* union is max(int, double, char*) = 8 bytes; then children pointer
         * and child_count */
        size_t children_offset = sizeof(int) + sizeof(char *) + sizeof(double);
        json_value_t ***children_ptr =
            (json_value_t ***)((char *)val + children_offset);
        int *count_ptr = (int *)((char *)val + children_offset +
                                 sizeof(json_value_t **));
        json_value_t **children = *children_ptr;
        int count = *count_ptr;

        for (i = 0; i < count; i++) {
            json_value_t *child = children[i];
            char **child_key = (char **)((char *)child + sizeof(int));
            char new_prefix[CONFIG_MAX_KEY_LEN];

            if (*child_key) {
                if (prefix[0]) {
                    snprintf(new_prefix, sizeof(new_prefix), "%s.%s",
                             prefix, *child_key);
                } else {
                    strncpy(new_prefix, *child_key, sizeof(new_prefix) - 1);
                    new_prefix[sizeof(new_prefix) - 1] = '\0';
                }
                config_flatten_json(cfg, child, new_prefix, depth + 1);
            }
        }
        break;
    }
    case JSON_TYPE_ARRAY: {
        size_t children_offset = sizeof(int) + sizeof(char *) + sizeof(double);
        json_value_t ***children_ptr =
            (json_value_t ***)((char *)val + children_offset);
        int *count_ptr = (int *)((char *)val + children_offset +
                                 sizeof(json_value_t **));
        json_value_t **children = *children_ptr;
        int count = *count_ptr;

        for (i = 0; i < count; i++) {
            char new_prefix[CONFIG_MAX_KEY_LEN];
            snprintf(new_prefix, sizeof(new_prefix), "%s[%d]", prefix, i);
            config_flatten_json(cfg, children[i], new_prefix, depth + 1);
        }
        break;
    }
    default:
        break;
    }
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

config_t *config_parse_file(const char *filename)
{
    config_t *cfg;
    FILE *fp;
    char *content;
    long fsize;
    json_value_t *root;
    char error_buf[CONFIG_ERROR_BUF_SIZE];

    if (!filename) {
        return NULL;
    }

    cfg = config_create();
    if (!cfg) {
        return NULL;
    }

    strncpy(cfg->filename, filename, sizeof(cfg->filename) - 1);

    fp = fopen(filename, "r");
    if (!fp) {
        snprintf(cfg->error, sizeof(cfg->error),
                 "failed to open file: %s", strerror(errno));
        return cfg;
    }

    /* Read entire file */
    fseek(fp, 0, SEEK_END);
    fsize = ftell(fp);
    fseek(fp, 0, SEEK_SET);

    if (fsize <= 0 || fsize > 10 * 1024 * 1024) {
        snprintf(cfg->error, sizeof(cfg->error),
                 "invalid file size: %ld", fsize);
        fclose(fp);
        return cfg;
    }

    content = calloc(1, fsize + 1);
    if (!content) {
        snprintf(cfg->error, sizeof(cfg->error), "out of memory");
        fclose(fp);
        return cfg;
    }

    if (fread(content, 1, fsize, fp) != (size_t)fsize) {
        snprintf(cfg->error, sizeof(cfg->error),
                 "failed to read file: %s", strerror(errno));
        free(content);
        fclose(fp);
        return cfg;
    }
    fclose(fp);

    /* Parse JSON content */
    root = json_parse(content, error_buf, sizeof(error_buf));
    if (!root) {
        snprintf(cfg->error, sizeof(cfg->error), "%s", error_buf);
        free(content);
        return cfg;
    }

    /* Flatten JSON into config entries */
    config_flatten_json(cfg, root, "", 0);

    json_value_free(root);
    free(content);

    printf("[CONFIG] Parsed %d entries from %s\n", cfg->entry_count, filename);
    return cfg;
}

config_t *config_parse_string(const char *json_str)
{
    config_t *cfg;
    json_value_t *root;
    char error_buf[CONFIG_ERROR_BUF_SIZE];

    if (!json_str) {
        return NULL;
    }

    cfg = config_create();
    if (!cfg) {
        return NULL;
    }

    root = json_parse(json_str, error_buf, sizeof(error_buf));
    if (!root) {
        snprintf(cfg->error, sizeof(cfg->error), "%s", error_buf);
        return cfg;
    }

    config_flatten_json(cfg, root, "", 0);
    json_value_free(root);

    return cfg;
}

void config_free(config_t *cfg)
{
    free(cfg);
}

const char *config_get_error(const config_t *cfg)
{
    if (!cfg || cfg->error[0] == '\0') {
        return NULL;
    }
    return cfg->error;
}

/* ===========================================================================
 * Type-Safe Value Extraction
 * ===========================================================================
 */

static config_entry_t *config_find_entry(const config_t *cfg, const char *key)
{
    int i;

    for (i = 0; i < cfg->entry_count; i++) {
        if (strcmp(cfg->entries[i].key, key) == 0) {
            return (config_entry_t *)&cfg->entries[i];
        }
    }
    return NULL;
}

const char *config_get_string(const config_t *cfg, const char *key,
                              const char *default_val)
{
    config_entry_t *entry;

    if (!cfg || !key) {
        return default_val;
    }

    entry = config_find_entry(cfg, key);
    if (!entry || entry->type != CONFIG_TYPE_STRING) {
        return default_val;
    }
    return entry->str_val;
}

long config_get_int(const config_t *cfg, const char *key, long default_val)
{
    config_entry_t *entry;

    if (!cfg || !key) {
        return default_val;
    }

    entry = config_find_entry(cfg, key);
    if (!entry) {
        return default_val;
    }

    if (entry->type == CONFIG_TYPE_INT) {
        return entry->int_val;
    }
    if (entry->type == CONFIG_TYPE_FLOAT) {
        return (long)entry->float_val;
    }
    if (entry->type == CONFIG_TYPE_STRING) {
        return strtol(entry->str_val, NULL, 0);
    }
    return default_val;
}

double config_get_float(const config_t *cfg, const char *key,
                        double default_val)
{
    config_entry_t *entry;

    if (!cfg || !key) {
        return default_val;
    }

    entry = config_find_entry(cfg, key);
    if (!entry) {
        return default_val;
    }

    if (entry->type == CONFIG_TYPE_FLOAT) {
        return entry->float_val;
    }
    if (entry->type == CONFIG_TYPE_INT) {
        return (double)entry->int_val;
    }
    if (entry->type == CONFIG_TYPE_STRING) {
        return strtod(entry->str_val, NULL);
    }
    return default_val;
}

int config_get_bool(const config_t *cfg, const char *key, int default_val)
{
    config_entry_t *entry;

    if (!cfg || !key) {
        return default_val;
    }

    entry = config_find_entry(cfg, key);
    if (!entry) {
        return default_val;
    }

    if (entry->type == CONFIG_TYPE_BOOL) {
        return entry->bool_val;
    }
    if (entry->type == CONFIG_TYPE_INT) {
        return entry->int_val != 0;
    }
    if (entry->type == CONFIG_TYPE_STRING) {
        return strcasecmp(entry->str_val, "true") == 0 ||
               strcasecmp(entry->str_val, "yes") == 0 ||
               strcasecmp(entry->str_val, "1") == 0;
    }
    return default_val;
}

int config_has_key(const config_t *cfg, const char *key)
{
    if (!cfg || !key) {
        return 0;
    }
    return config_find_entry(cfg, key) != NULL;
}

int config_get_entry_count(const config_t *cfg)
{
    if (!cfg) {
        return 0;
    }
    return cfg->entry_count;
}

void config_dump(const config_t *cfg)
{
    int i;

    if (!cfg) {
        return;
    }

    printf("[CONFIG] Configuration dump (%d entries):\n", cfg->entry_count);
    for (i = 0; i < cfg->entry_count; i++) {
        const config_entry_t *e = &cfg->entries[i];
        switch (e->type) {
        case CONFIG_TYPE_STRING:
            printf("[CONFIG]   %s = \"%s\"\n", e->key, e->str_val);
            break;
        case CONFIG_TYPE_INT:
            printf("[CONFIG]   %s = %ld\n", e->key, e->int_val);
            break;
        case CONFIG_TYPE_FLOAT:
            printf("[CONFIG]   %s = %f\n", e->key, e->float_val);
            break;
        case CONFIG_TYPE_BOOL:
            printf("[CONFIG]   %s = %s\n", e->key,
                   e->bool_val ? "true" : "false");
            break;
        default:
            printf("[CONFIG]   %s = (complex type)\n", e->key);
            break;
        }
    }
}
