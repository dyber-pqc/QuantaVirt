/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - Command Line Parser
 *
 * Parses the hypervisor boot command line for configuration options.
 * Supports key=value pairs, boolean flags, and quoted strings.
 */

#include <quantavirt/types.h>
#include <quantavirt/debug.h>

/* ===========================================================================
 * Command Line Constants
 * =========================================================================== */

#define CMDLINE_MAX_LEN     2048
#define CMDLINE_MAX_OPTS    64
#define CMDLINE_KEY_LEN     64
#define CMDLINE_VAL_LEN     256

/* ===========================================================================
 * Command Line Types
 * =========================================================================== */

typedef struct cmdline_option {
    char key[CMDLINE_KEY_LEN];
    char value[CMDLINE_VAL_LEN];
    bool present;               /* Was this option on the command line? */
} cmdline_option_t;

typedef struct cmdline_state {
    char raw[CMDLINE_MAX_LEN];  /* Raw command line copy */
    cmdline_option_t options[CMDLINE_MAX_OPTS];
    uint32_t count;
    bool parsed;
} cmdline_state_t;

static cmdline_state_t g_cmdline;

extern size_t qv_strlcpy(char *, const char *, size_t);
extern int qv_strcmp(const char *, const char *);
extern int qv_strncmp(const char *, const char *, size_t);
extern size_t qv_strlen(const char *);
extern uint64_t string_to_ulong(const char *, char **, int);

/* ===========================================================================
 * Command Line Parsing
 * =========================================================================== */

/**
 * cmdline_add_option - Add a parsed option to the options array
 * @key: Option key
 * @value: Option value (or empty string for boolean flags)
 */
static int cmdline_add_option(const char *key, const char *value)
{
    cmdline_option_t *opt;

    if (g_cmdline.count >= CMDLINE_MAX_OPTS)
        return -12; /* -ENOMEM */

    opt = &g_cmdline.options[g_cmdline.count];
    qv_strlcpy(opt->key, key, CMDLINE_KEY_LEN);
    qv_strlcpy(opt->value, value ? value : "", CMDLINE_VAL_LEN);
    opt->present = true;
    g_cmdline.count++;

    return 0;
}

/**
 * cmdline_parse - Parse the boot command line
 * @cmdline: Raw command line string
 *
 * Tokenizes the command line into key=value pairs.
 * Options are separated by whitespace.
 *
 * Examples:
 *   "sched=credit2 nr_cpus=4 verbose iommu=on"
 *
 * Returns 0 on success.
 */
int cmdline_parse(const char *cmdline)
{
    const char *p;
    char key[CMDLINE_KEY_LEN];
    char value[CMDLINE_VAL_LEN];
    int ki, vi;
    bool in_value;
    bool in_quote;

    if (!cmdline)
        return 0;

    qv_strlcpy(g_cmdline.raw, cmdline, CMDLINE_MAX_LEN);
    g_cmdline.count = 0;

    p = cmdline;
    ki = 0;
    vi = 0;
    in_value = false;
    in_quote = false;

    while (*p) {
        /* Skip leading whitespace */
        if ((*p == ' ' || *p == '\t') && !in_quote) {
            if (ki > 0 || vi > 0) {
                /* End of current option */
                key[ki] = '\0';
                value[vi] = '\0';
                cmdline_add_option(key, in_value ? value : "");
                ki = 0;
                vi = 0;
                in_value = false;
            }
            p++;
            continue;
        }

        /* Handle quotes */
        if (*p == '"') {
            in_quote = !in_quote;
            p++;
            continue;
        }

        /* Handle key=value separator */
        if (*p == '=' && !in_value && !in_quote) {
            key[ki] = '\0';
            in_value = true;
            p++;
            continue;
        }

        /* Accumulate characters */
        if (in_value) {
            if (vi < CMDLINE_VAL_LEN - 1)
                value[vi++] = *p;
        } else {
            if (ki < CMDLINE_KEY_LEN - 1)
                key[ki++] = *p;
        }

        p++;
    }

    /* Handle last option */
    if (ki > 0 || vi > 0) {
        key[ki] = '\0';
        value[vi] = '\0';
        cmdline_add_option(key, in_value ? value : "");
    }

    g_cmdline.parsed = true;

    pr_info("cmdline: parsed %u options from '%s'",
            g_cmdline.count, g_cmdline.raw);

    return 0;
}

/* ===========================================================================
 * Option Lookup
 * =========================================================================== */

/**
 * cmdline_get_value - Get the value of a command line option
 * @key: Option key to look up
 *
 * Returns the value string, or NULL if the option is not present.
 */
const char *cmdline_get_value(const char *key)
{
    uint32_t i;

    for (i = 0; i < g_cmdline.count; i++) {
        if (qv_strcmp(g_cmdline.options[i].key, key) == 0)
            return g_cmdline.options[i].value;
    }

    return NULL;
}

/**
 * cmdline_get_bool - Get a boolean command line option
 * @key: Option key
 * @default_val: Default value if option not present
 *
 * Returns true for "1", "yes", "on", "true", or bare flag.
 * Returns false for "0", "no", "off", "false".
 */
bool cmdline_get_bool(const char *key, bool default_val)
{
    const char *val = cmdline_get_value(key);

    if (!val) {
        /* Check if the key itself is present as a bare flag */
        uint32_t i;
        for (i = 0; i < g_cmdline.count; i++) {
            if (qv_strcmp(g_cmdline.options[i].key, key) == 0 &&
                g_cmdline.options[i].value[0] == '\0')
                return true;
        }
        return default_val;
    }

    if (qv_strcmp(val, "1") == 0 || qv_strcmp(val, "yes") == 0 ||
        qv_strcmp(val, "on") == 0 || qv_strcmp(val, "true") == 0)
        return true;

    if (qv_strcmp(val, "0") == 0 || qv_strcmp(val, "no") == 0 ||
        qv_strcmp(val, "off") == 0 || qv_strcmp(val, "false") == 0)
        return false;

    return default_val;
}

/**
 * cmdline_get_ulong - Get an unsigned integer command line option
 * @key: Option key
 * @default_val: Default value if option not present
 */
uint64_t cmdline_get_ulong(const char *key, uint64_t default_val)
{
    const char *val = cmdline_get_value(key);

    if (!val || val[0] == '\0')
        return default_val;

    return string_to_ulong(val, NULL, 0);
}

/**
 * cmdline_has_option - Check if an option is present
 * @key: Option key
 */
bool cmdline_has_option(const char *key)
{
    uint32_t i;

    for (i = 0; i < g_cmdline.count; i++) {
        if (qv_strcmp(g_cmdline.options[i].key, key) == 0)
            return true;
    }

    return false;
}

/**
 * cmdline_get_raw - Get the raw command line string
 */
const char *cmdline_get_raw(void)
{
    return g_cmdline.raw;
}

/**
 * cmdline_get_count - Get the number of parsed options
 */
uint32_t cmdline_get_count(void)
{
    return g_cmdline.count;
}
