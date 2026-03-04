/* ===========================================================================
 * QuantaVirt Hypervisor - JSON Serialization/Deserialization
 * File: management/config/json_config.c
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
#include <math.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define JSON_MAX_DEPTH          32
#define JSON_MAX_STRING_LEN     4096
#define JSON_MAX_CHILDREN       256
#define JSON_BUILDER_INIT_SIZE  4096

/* ===========================================================================
 * Types
 * ===========================================================================
 */

typedef enum {
    JSON_NULL = 0,
    JSON_BOOL,
    JSON_NUMBER,
    JSON_STRING,
    JSON_ARRAY,
    JSON_OBJECT
} json_type_t;

typedef struct json_value {
    json_type_t         type;
    char               *key;          /* Key name (if in object) */
    union {
        int             bool_val;
        double          num_val;
        char           *str_val;
    };
    struct json_value **children;     /* Array/object children */
    int                 child_count;
    int                 child_capacity;
} json_value_t;

typedef struct {
    const char *input;
    int         pos;
    int         len;
    int         line;
    int         col;
    char        error[256];
} json_parser_t;

typedef struct {
    char   *buf;
    int     len;
    int     capacity;
    int     indent;
    int     pretty;
} json_builder_t;

/* ===========================================================================
 * Parser - Internal Helpers
 * ===========================================================================
 */

static void json_parser_init(json_parser_t *p, const char *input)
{
    memset(p, 0, sizeof(json_parser_t));
    p->input = input;
    p->len = (int)strlen(input);
    p->pos = 0;
    p->line = 1;
    p->col = 1;
}

static void json_parser_error(json_parser_t *p, const char *msg)
{
    snprintf(p->error, sizeof(p->error),
             "JSON parse error at line %d, col %d: %s", p->line, p->col, msg);
}

static char json_parser_peek(json_parser_t *p)
{
    if (p->pos >= p->len) {
        return '\0';
    }
    return p->input[p->pos];
}

static char json_parser_advance(json_parser_t *p)
{
    char c;

    if (p->pos >= p->len) {
        return '\0';
    }
    c = p->input[p->pos++];
    if (c == '\n') {
        p->line++;
        p->col = 1;
    } else {
        p->col++;
    }
    return c;
}

static void json_parser_skip_whitespace(json_parser_t *p)
{
    while (p->pos < p->len && isspace((unsigned char)p->input[p->pos])) {
        json_parser_advance(p);
    }
}

static int json_parser_expect(json_parser_t *p, char c)
{
    json_parser_skip_whitespace(p);
    if (json_parser_peek(p) != c) {
        char msg[64];
        snprintf(msg, sizeof(msg), "expected '%c', got '%c'", c,
                 json_parser_peek(p));
        json_parser_error(p, msg);
        return -1;
    }
    json_parser_advance(p);
    return 0;
}

/* ===========================================================================
 * JSON Value Management
 * ===========================================================================
 */

static json_value_t *json_value_create(json_type_t type)
{
    json_value_t *v = calloc(1, sizeof(json_value_t));
    if (!v) {
        return NULL;
    }
    v->type = type;
    return v;
}

void json_value_free(json_value_t *v)
{
    int i;

    if (!v) {
        return;
    }

    free(v->key);

    if (v->type == JSON_STRING) {
        free(v->str_val);
    }

    if (v->children) {
        for (i = 0; i < v->child_count; i++) {
            json_value_free(v->children[i]);
        }
        free(v->children);
    }

    free(v);
}

static int json_value_add_child(json_value_t *parent, json_value_t *child)
{
    if (parent->child_count >= parent->child_capacity) {
        int new_cap = parent->child_capacity == 0 ? 8
                      : parent->child_capacity * 2;
        json_value_t **new_children;

        if (new_cap > JSON_MAX_CHILDREN) {
            return -ENOMEM;
        }
        new_children = realloc(parent->children,
                               new_cap * sizeof(json_value_t *));
        if (!new_children) {
            return -ENOMEM;
        }
        parent->children = new_children;
        parent->child_capacity = new_cap;
    }

    parent->children[parent->child_count++] = child;
    return 0;
}

/* ===========================================================================
 * Parser - Value Parsing
 * ===========================================================================
 */

static json_value_t *json_parse_value(json_parser_t *p, int depth);

static json_value_t *json_parse_string(json_parser_t *p)
{
    json_value_t *v;
    char buf[JSON_MAX_STRING_LEN];
    int i = 0;
    char c;

    if (json_parser_expect(p, '"') < 0) {
        return NULL;
    }

    while (p->pos < p->len) {
        c = json_parser_advance(p);
        if (c == '"') {
            buf[i] = '\0';
            v = json_value_create(JSON_STRING);
            if (!v) {
                return NULL;
            }
            v->str_val = strdup(buf);
            if (!v->str_val) {
                free(v);
                return NULL;
            }
            return v;
        }
        if (c == '\\') {
            c = json_parser_advance(p);
            switch (c) {
            case '"':  buf[i++] = '"';  break;
            case '\\': buf[i++] = '\\'; break;
            case '/':  buf[i++] = '/';  break;
            case 'b':  buf[i++] = '\b'; break;
            case 'f':  buf[i++] = '\f'; break;
            case 'n':  buf[i++] = '\n'; break;
            case 'r':  buf[i++] = '\r'; break;
            case 't':  buf[i++] = '\t'; break;
            case 'u':
                /* Skip unicode escapes for simplicity */
                json_parser_advance(p);
                json_parser_advance(p);
                json_parser_advance(p);
                json_parser_advance(p);
                buf[i++] = '?';
                break;
            default:
                buf[i++] = c;
                break;
            }
        } else {
            buf[i++] = c;
        }

        if (i >= JSON_MAX_STRING_LEN - 1) {
            json_parser_error(p, "string too long");
            return NULL;
        }
    }

    json_parser_error(p, "unterminated string");
    return NULL;
}

static char *json_parse_string_raw(json_parser_t *p)
{
    json_value_t *v = json_parse_string(p);
    char *str;

    if (!v) {
        return NULL;
    }
    str = v->str_val;
    v->str_val = NULL;
    free(v);
    return str;
}

static json_value_t *json_parse_number(json_parser_t *p)
{
    json_value_t *v;
    char buf[64];
    int i = 0;

    while (p->pos < p->len && i < 63) {
        char c = json_parser_peek(p);
        if (c == '-' || c == '+' || c == '.' || c == 'e' || c == 'E' ||
            isdigit((unsigned char)c)) {
            buf[i++] = c;
            json_parser_advance(p);
        } else {
            break;
        }
    }
    buf[i] = '\0';

    v = json_value_create(JSON_NUMBER);
    if (!v) {
        return NULL;
    }
    v->num_val = strtod(buf, NULL);
    return v;
}

static json_value_t *json_parse_literal(json_parser_t *p, const char *lit,
                                        json_type_t type, int bool_val)
{
    json_value_t *v;
    int len = (int)strlen(lit);

    if (p->pos + len > p->len ||
        strncmp(p->input + p->pos, lit, len) != 0) {
        json_parser_error(p, "invalid literal");
        return NULL;
    }

    p->pos += len;
    p->col += len;

    v = json_value_create(type);
    if (!v) {
        return NULL;
    }
    if (type == JSON_BOOL) {
        v->bool_val = bool_val;
    }
    return v;
}

static json_value_t *json_parse_array(json_parser_t *p, int depth)
{
    json_value_t *arr;
    json_value_t *item;

    if (json_parser_expect(p, '[') < 0) {
        return NULL;
    }

    arr = json_value_create(JSON_ARRAY);
    if (!arr) {
        return NULL;
    }

    json_parser_skip_whitespace(p);
    if (json_parser_peek(p) == ']') {
        json_parser_advance(p);
        return arr;
    }

    for (;;) {
        item = json_parse_value(p, depth + 1);
        if (!item) {
            json_value_free(arr);
            return NULL;
        }
        if (json_value_add_child(arr, item) < 0) {
            json_value_free(item);
            json_value_free(arr);
            return NULL;
        }

        json_parser_skip_whitespace(p);
        if (json_parser_peek(p) == ']') {
            json_parser_advance(p);
            return arr;
        }
        if (json_parser_expect(p, ',') < 0) {
            json_value_free(arr);
            return NULL;
        }
    }
}

static json_value_t *json_parse_object(json_parser_t *p, int depth)
{
    json_value_t *obj;

    if (json_parser_expect(p, '{') < 0) {
        return NULL;
    }

    obj = json_value_create(JSON_OBJECT);
    if (!obj) {
        return NULL;
    }

    json_parser_skip_whitespace(p);
    if (json_parser_peek(p) == '}') {
        json_parser_advance(p);
        return obj;
    }

    for (;;) {
        char *key;
        json_value_t *val;

        json_parser_skip_whitespace(p);
        key = json_parse_string_raw(p);
        if (!key) {
            json_value_free(obj);
            return NULL;
        }

        if (json_parser_expect(p, ':') < 0) {
            free(key);
            json_value_free(obj);
            return NULL;
        }

        val = json_parse_value(p, depth + 1);
        if (!val) {
            free(key);
            json_value_free(obj);
            return NULL;
        }
        val->key = key;

        if (json_value_add_child(obj, val) < 0) {
            json_value_free(val);
            json_value_free(obj);
            return NULL;
        }

        json_parser_skip_whitespace(p);
        if (json_parser_peek(p) == '}') {
            json_parser_advance(p);
            return obj;
        }
        if (json_parser_expect(p, ',') < 0) {
            json_value_free(obj);
            return NULL;
        }
    }
}

static json_value_t *json_parse_value(json_parser_t *p, int depth)
{
    char c;

    if (depth > JSON_MAX_DEPTH) {
        json_parser_error(p, "maximum nesting depth exceeded");
        return NULL;
    }

    json_parser_skip_whitespace(p);
    c = json_parser_peek(p);

    switch (c) {
    case '"':
        return json_parse_string(p);
    case '{':
        return json_parse_object(p, depth);
    case '[':
        return json_parse_array(p, depth);
    case 't':
        return json_parse_literal(p, "true", JSON_BOOL, 1);
    case 'f':
        return json_parse_literal(p, "false", JSON_BOOL, 0);
    case 'n':
        return json_parse_literal(p, "null", JSON_NULL, 0);
    default:
        if (c == '-' || isdigit((unsigned char)c)) {
            return json_parse_number(p);
        }
        json_parser_error(p, "unexpected character");
        return NULL;
    }
}

/* ===========================================================================
 * Public Parse API
 * ===========================================================================
 */

json_value_t *json_parse(const char *input, char *error_buf, int error_buf_size)
{
    json_parser_t parser;
    json_value_t *root;

    if (!input) {
        if (error_buf) {
            snprintf(error_buf, error_buf_size, "NULL input");
        }
        return NULL;
    }

    json_parser_init(&parser, input);
    root = json_parse_value(&parser, 0);

    if (!root && error_buf) {
        strncpy(error_buf, parser.error, error_buf_size - 1);
    }

    return root;
}

/* ===========================================================================
 * Value Accessors
 * ===========================================================================
 */

json_value_t *json_object_get(const json_value_t *obj, const char *key)
{
    int i;

    if (!obj || obj->type != JSON_OBJECT || !key) {
        return NULL;
    }

    for (i = 0; i < obj->child_count; i++) {
        if (obj->children[i]->key &&
            strcmp(obj->children[i]->key, key) == 0) {
            return obj->children[i];
        }
    }
    return NULL;
}

const char *json_get_string(const json_value_t *obj, const char *key,
                            const char *default_val)
{
    json_value_t *v = json_object_get(obj, key);
    if (!v || v->type != JSON_STRING) {
        return default_val;
    }
    return v->str_val;
}

double json_get_number(const json_value_t *obj, const char *key,
                       double default_val)
{
    json_value_t *v = json_object_get(obj, key);
    if (!v || v->type != JSON_NUMBER) {
        return default_val;
    }
    return v->num_val;
}

int json_get_int(const json_value_t *obj, const char *key, int default_val)
{
    json_value_t *v = json_object_get(obj, key);
    if (!v || v->type != JSON_NUMBER) {
        return default_val;
    }
    return (int)v->num_val;
}

int json_get_bool(const json_value_t *obj, const char *key, int default_val)
{
    json_value_t *v = json_object_get(obj, key);
    if (!v || v->type != JSON_BOOL) {
        return default_val;
    }
    return v->bool_val;
}

json_value_t *json_array_get(const json_value_t *arr, int index)
{
    if (!arr || arr->type != JSON_ARRAY) {
        return NULL;
    }
    if (index < 0 || index >= arr->child_count) {
        return NULL;
    }
    return arr->children[index];
}

int json_array_length(const json_value_t *arr)
{
    if (!arr || arr->type != JSON_ARRAY) {
        return 0;
    }
    return arr->child_count;
}

/* ===========================================================================
 * Builder - Internal Helpers
 * ===========================================================================
 */

static int json_builder_init(json_builder_t *b, int pretty)
{
    memset(b, 0, sizeof(json_builder_t));
    b->capacity = JSON_BUILDER_INIT_SIZE;
    b->buf = calloc(1, b->capacity);
    if (!b->buf) {
        return -ENOMEM;
    }
    b->pretty = pretty;
    return 0;
}

static int json_builder_ensure(json_builder_t *b, int needed)
{
    if (b->len + needed >= b->capacity) {
        int new_cap = b->capacity * 2;
        char *new_buf;

        while (new_cap < b->len + needed + 1) {
            new_cap *= 2;
        }
        new_buf = realloc(b->buf, new_cap);
        if (!new_buf) {
            return -ENOMEM;
        }
        b->buf = new_buf;
        b->capacity = new_cap;
    }
    return 0;
}

static int json_builder_append(json_builder_t *b, const char *str)
{
    int len = (int)strlen(str);
    if (json_builder_ensure(b, len) < 0) {
        return -ENOMEM;
    }
    memcpy(b->buf + b->len, str, len);
    b->len += len;
    b->buf[b->len] = '\0';
    return 0;
}

static int json_builder_append_char(json_builder_t *b, char c)
{
    if (json_builder_ensure(b, 1) < 0) {
        return -ENOMEM;
    }
    b->buf[b->len++] = c;
    b->buf[b->len] = '\0';
    return 0;
}

static int json_builder_newline(json_builder_t *b)
{
    int i;

    if (!b->pretty) {
        return 0;
    }
    json_builder_append_char(b, '\n');
    for (i = 0; i < b->indent; i++) {
        json_builder_append(b, "  ");
    }
    return 0;
}

static int json_builder_append_escaped(json_builder_t *b, const char *str)
{
    json_builder_append_char(b, '"');
    while (*str) {
        switch (*str) {
        case '"':  json_builder_append(b, "\\\""); break;
        case '\\': json_builder_append(b, "\\\\"); break;
        case '\b': json_builder_append(b, "\\b");  break;
        case '\f': json_builder_append(b, "\\f");  break;
        case '\n': json_builder_append(b, "\\n");  break;
        case '\r': json_builder_append(b, "\\r");  break;
        case '\t': json_builder_append(b, "\\t");  break;
        default:
            if ((unsigned char)*str < 0x20) {
                char esc[8];
                snprintf(esc, sizeof(esc), "\\u%04x", (unsigned char)*str);
                json_builder_append(b, esc);
            } else {
                json_builder_append_char(b, *str);
            }
            break;
        }
        str++;
    }
    json_builder_append_char(b, '"');
    return 0;
}

/* ===========================================================================
 * Serialization
 * ===========================================================================
 */

static int json_serialize_value(json_builder_t *b, const json_value_t *v)
{
    int i;
    char num_buf[64];

    if (!v) {
        return json_builder_append(b, "null");
    }

    switch (v->type) {
    case JSON_NULL:
        return json_builder_append(b, "null");

    case JSON_BOOL:
        return json_builder_append(b, v->bool_val ? "true" : "false");

    case JSON_NUMBER:
        if (v->num_val == (int64_t)v->num_val) {
            snprintf(num_buf, sizeof(num_buf), "%ld", (long)v->num_val);
        } else {
            snprintf(num_buf, sizeof(num_buf), "%.17g", v->num_val);
        }
        return json_builder_append(b, num_buf);

    case JSON_STRING:
        return json_builder_append_escaped(b, v->str_val ? v->str_val : "");

    case JSON_ARRAY:
        json_builder_append_char(b, '[');
        b->indent++;
        for (i = 0; i < v->child_count; i++) {
            if (i > 0) {
                json_builder_append_char(b, ',');
            }
            json_builder_newline(b);
            json_serialize_value(b, v->children[i]);
        }
        b->indent--;
        if (v->child_count > 0) {
            json_builder_newline(b);
        }
        json_builder_append_char(b, ']');
        return 0;

    case JSON_OBJECT:
        json_builder_append_char(b, '{');
        b->indent++;
        for (i = 0; i < v->child_count; i++) {
            if (i > 0) {
                json_builder_append_char(b, ',');
            }
            json_builder_newline(b);
            json_builder_append_escaped(b, v->children[i]->key
                                           ? v->children[i]->key : "");
            json_builder_append_char(b, ':');
            if (b->pretty) {
                json_builder_append_char(b, ' ');
            }
            json_serialize_value(b, v->children[i]);
        }
        b->indent--;
        if (v->child_count > 0) {
            json_builder_newline(b);
        }
        json_builder_append_char(b, '}');
        return 0;
    }

    return -EINVAL;
}

char *json_serialize(const json_value_t *v, int pretty)
{
    json_builder_t builder;
    char *result;

    if (json_builder_init(&builder, pretty) < 0) {
        return NULL;
    }

    if (json_serialize_value(&builder, v) < 0) {
        free(builder.buf);
        return NULL;
    }

    if (pretty) {
        json_builder_append_char(&builder, '\n');
    }

    result = builder.buf;
    return result;
}

/* ===========================================================================
 * Builder API - Programmatic JSON Construction
 * ===========================================================================
 */

json_value_t *json_create_object(void)
{
    return json_value_create(JSON_OBJECT);
}

json_value_t *json_create_array(void)
{
    return json_value_create(JSON_ARRAY);
}

json_value_t *json_create_string(const char *str)
{
    json_value_t *v = json_value_create(JSON_STRING);
    if (!v) {
        return NULL;
    }
    v->str_val = strdup(str ? str : "");
    if (!v->str_val) {
        free(v);
        return NULL;
    }
    return v;
}

json_value_t *json_create_number(double num)
{
    json_value_t *v = json_value_create(JSON_NUMBER);
    if (!v) {
        return NULL;
    }
    v->num_val = num;
    return v;
}

json_value_t *json_create_bool(int val)
{
    json_value_t *v = json_value_create(JSON_BOOL);
    if (!v) {
        return NULL;
    }
    v->bool_val = val ? 1 : 0;
    return v;
}

json_value_t *json_create_null(void)
{
    return json_value_create(JSON_NULL);
}

int json_object_set(json_value_t *obj, const char *key, json_value_t *val)
{
    int i;

    if (!obj || obj->type != JSON_OBJECT || !key || !val) {
        return -EINVAL;
    }

    /* Check for existing key and replace */
    for (i = 0; i < obj->child_count; i++) {
        if (obj->children[i]->key &&
            strcmp(obj->children[i]->key, key) == 0) {
            free(val->key);
            val->key = strdup(key);
            json_value_free(obj->children[i]);
            obj->children[i] = val;
            return 0;
        }
    }

    /* Add new key */
    val->key = strdup(key);
    if (!val->key) {
        return -ENOMEM;
    }
    return json_value_add_child(obj, val);
}

int json_object_set_string(json_value_t *obj, const char *key, const char *val)
{
    json_value_t *v = json_create_string(val);
    if (!v) {
        return -ENOMEM;
    }
    return json_object_set(obj, key, v);
}

int json_object_set_number(json_value_t *obj, const char *key, double val)
{
    json_value_t *v = json_create_number(val);
    if (!v) {
        return -ENOMEM;
    }
    return json_object_set(obj, key, v);
}

int json_object_set_int(json_value_t *obj, const char *key, int val)
{
    return json_object_set_number(obj, key, (double)val);
}

int json_object_set_bool(json_value_t *obj, const char *key, int val)
{
    json_value_t *v = json_create_bool(val);
    if (!v) {
        return -ENOMEM;
    }
    return json_object_set(obj, key, v);
}

int json_array_append(json_value_t *arr, json_value_t *val)
{
    if (!arr || arr->type != JSON_ARRAY || !val) {
        return -EINVAL;
    }
    return json_value_add_child(arr, val);
}
