/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - Formatted Output (printf family)
 *
 * Minimal printf implementation for kernel-mode logging. Supports
 * %d, %u, %x, %X, %p, %s, %c, %ld, %lu, %lx, %lld, %llu, %llx,
 * and width/zero-padding modifiers.
 */

#include <quantavirt/types.h>

/* Maximum buffer size for number conversion */
#define NUM_BUF_SIZE 24

/* Output callback type: write a single character */
typedef void (*putc_fn_t)(char c, void *ctx);

/* ===========================================================================
 * Internal Number Formatting
 * =========================================================================== */

/**
 * format_number - Convert an unsigned integer to a string representation
 * @buf: Output buffer (must be at least NUM_BUF_SIZE bytes)
 * @value: Value to convert
 * @base: Number base (10 or 16)
 * @uppercase: Use uppercase hex digits
 *
 * Returns the number of characters written (not including NUL).
 */
static int format_number(char *buf, uint64_t value, int base, bool uppercase)
{
    static const char lower_digits[] = "0123456789abcdef";
    static const char upper_digits[] = "0123456789ABCDEF";
    const char *digits = uppercase ? upper_digits : lower_digits;
    char tmp[NUM_BUF_SIZE];
    int i = 0;
    int len;

    if (value == 0) {
        buf[0] = '0';
        buf[1] = '\0';
        return 1;
    }

    while (value > 0 && i < NUM_BUF_SIZE - 1) {
        tmp[i++] = digits[value % base];
        value /= base;
    }

    /* Reverse into output buffer */
    len = i;
    while (i > 0)
        *buf++ = tmp[--i];

    *buf = '\0';
    return len;
}

/* ===========================================================================
 * Format String Parser
 * =========================================================================== */

/* Format state flags */
#define FMT_FLAG_ZERO   (1 << 0)
#define FMT_FLAG_LEFT   (1 << 1)
#define FMT_FLAG_PLUS   (1 << 2)
#define FMT_FLAG_SPACE  (1 << 3)
#define FMT_FLAG_HASH   (1 << 4)

typedef struct {
    int flags;
    int width;
    int precision;
    int length;    /* 0=int, 1=long, 2=long long */
} fmt_spec_t;

/**
 * emit_padded - Emit a string with padding
 */
static int emit_padded(putc_fn_t putc_fn, void *ctx, const char *str,
                       int len, const fmt_spec_t *spec)
{
    int pad = spec->width - len;
    int total = 0;
    char pad_char = (spec->flags & FMT_FLAG_ZERO) ? '0' : ' ';
    int i;

    /* Left-justify: no pre-padding */
    if (!(spec->flags & FMT_FLAG_LEFT)) {
        for (i = 0; i < pad; i++) {
            putc_fn(pad_char, ctx);
            total++;
        }
    }

    for (i = 0; i < len; i++) {
        putc_fn(str[i], ctx);
        total++;
    }

    if (spec->flags & FMT_FLAG_LEFT) {
        for (i = 0; i < pad; i++) {
            putc_fn(' ', ctx);
            total++;
        }
    }

    return total;
}

/**
 * format_core - Core formatting engine
 * @putc_fn: Character output callback
 * @ctx: Context pointer passed to callback
 * @fmt: Format string
 * @args: Variable argument list
 *
 * Returns the number of characters written.
 */
static int format_core(putc_fn_t putc_fn, void *ctx, const char *fmt,
                       __builtin_va_list args)
{
    int total = 0;
    char num_buf[NUM_BUF_SIZE];
    fmt_spec_t spec;

    while (*fmt) {
        if (*fmt != '%') {
            putc_fn(*fmt, ctx);
            total++;
            fmt++;
            continue;
        }

        fmt++; /* Skip '%' */

        /* Handle %% */
        if (*fmt == '%') {
            putc_fn('%', ctx);
            total++;
            fmt++;
            continue;
        }

        /* Parse format specifier */
        spec.flags = 0;
        spec.width = 0;
        spec.precision = -1;
        spec.length = 0;

        /* Parse flags */
        for (;;) {
            if (*fmt == '0')      { spec.flags |= FMT_FLAG_ZERO; fmt++; }
            else if (*fmt == '-') { spec.flags |= FMT_FLAG_LEFT; fmt++; }
            else if (*fmt == '+') { spec.flags |= FMT_FLAG_PLUS; fmt++; }
            else if (*fmt == ' ') { spec.flags |= FMT_FLAG_SPACE; fmt++; }
            else if (*fmt == '#') { spec.flags |= FMT_FLAG_HASH; fmt++; }
            else break;
        }

        /* Parse width */
        if (*fmt == '*') {
            spec.width = __builtin_va_arg(args, int);
            if (spec.width < 0) {
                spec.flags |= FMT_FLAG_LEFT;
                spec.width = -spec.width;
            }
            fmt++;
        } else {
            while (*fmt >= '0' && *fmt <= '9') {
                spec.width = spec.width * 10 + (*fmt - '0');
                fmt++;
            }
        }

        /* Parse precision */
        if (*fmt == '.') {
            fmt++;
            spec.precision = 0;
            if (*fmt == '*') {
                spec.precision = __builtin_va_arg(args, int);
                fmt++;
            } else {
                while (*fmt >= '0' && *fmt <= '9') {
                    spec.precision = spec.precision * 10 + (*fmt - '0');
                    fmt++;
                }
            }
        }

        /* Parse length modifier */
        if (*fmt == 'l') {
            spec.length = 1;
            fmt++;
            if (*fmt == 'l') {
                spec.length = 2;
                fmt++;
            }
        } else if (*fmt == 'z') {
            spec.length = 2; /* size_t is 64-bit on x86_64 */
            fmt++;
        }

        /* Parse conversion specifier */
        switch (*fmt) {
        case 'd':
        case 'i': {
            int64_t val;
            int len;
            char *p = num_buf;

            if (spec.length >= 2)
                val = __builtin_va_arg(args, int64_t);
            else if (spec.length == 1)
                val = __builtin_va_arg(args, long);
            else
                val = __builtin_va_arg(args, int);

            if (val < 0) {
                *p++ = '-';
                len = format_number(p, (uint64_t)(-val), 10, false) + 1;
            } else {
                if (spec.flags & FMT_FLAG_PLUS) {
                    *p++ = '+';
                    len = format_number(p, (uint64_t)val, 10, false) + 1;
                } else {
                    len = format_number(p, (uint64_t)val, 10, false);
                }
            }
            total += emit_padded(putc_fn, ctx, num_buf, len, &spec);
            break;
        }

        case 'u': {
            uint64_t val;
            int len;

            if (spec.length >= 2)
                val = __builtin_va_arg(args, uint64_t);
            else if (spec.length == 1)
                val = __builtin_va_arg(args, unsigned long);
            else
                val = __builtin_va_arg(args, unsigned int);

            len = format_number(num_buf, val, 10, false);
            total += emit_padded(putc_fn, ctx, num_buf, len, &spec);
            break;
        }

        case 'x':
        case 'X': {
            uint64_t val;
            int len;
            char *p = num_buf;
            bool upper = (*fmt == 'X');

            if (spec.length >= 2)
                val = __builtin_va_arg(args, uint64_t);
            else if (spec.length == 1)
                val = __builtin_va_arg(args, unsigned long);
            else
                val = __builtin_va_arg(args, unsigned int);

            if (spec.flags & FMT_FLAG_HASH && val != 0) {
                *p++ = '0';
                *p++ = upper ? 'X' : 'x';
                len = format_number(p, val, 16, upper) + 2;
            } else {
                len = format_number(p, val, 16, upper);
            }
            total += emit_padded(putc_fn, ctx, num_buf, len, &spec);
            break;
        }

        case 'p': {
            uintptr_t val = (uintptr_t)__builtin_va_arg(args, void *);
            int len;

            num_buf[0] = '0';
            num_buf[1] = 'x';
            len = format_number(num_buf + 2, (uint64_t)val, 16, false) + 2;
            total += emit_padded(putc_fn, ctx, num_buf, len, &spec);
            break;
        }

        case 's': {
            const char *str = __builtin_va_arg(args, const char *);
            int len;
            const char *p;

            if (!str)
                str = "(null)";

            /* Calculate length respecting precision */
            p = str;
            len = 0;
            while (*p && (spec.precision < 0 || len < spec.precision)) {
                len++;
                p++;
            }

            total += emit_padded(putc_fn, ctx, str, len, &spec);
            break;
        }

        case 'c': {
            char ch = (char)__builtin_va_arg(args, int);
            num_buf[0] = ch;
            total += emit_padded(putc_fn, ctx, num_buf, 1, &spec);
            break;
        }

        default:
            /* Unknown format specifier, output as-is */
            putc_fn('%', ctx);
            putc_fn(*fmt, ctx);
            total += 2;
            break;
        }

        fmt++;
    }

    return total;
}

/* ===========================================================================
 * String Buffer Output
 * =========================================================================== */

typedef struct {
    char *buf;
    size_t pos;
    size_t size;
} snprintf_ctx_t;

static void snprintf_putc(char c, void *ctx)
{
    snprintf_ctx_t *sctx = (snprintf_ctx_t *)ctx;

    if (sctx->pos < sctx->size - 1)
        sctx->buf[sctx->pos] = c;
    sctx->pos++;
}

/**
 * qv_vsnprintf - Format string into buffer with size limit
 * @buf: Output buffer
 * @size: Buffer size
 * @fmt: Format string
 * @args: Variable argument list
 *
 * Returns the number of characters that would have been written
 * (not including NUL), regardless of buffer size.
 */
int qv_vsnprintf(char *buf, size_t size, const char *fmt,
                 __builtin_va_list args)
{
    snprintf_ctx_t ctx;
    int ret;

    ctx.buf = buf;
    ctx.pos = 0;
    ctx.size = size;

    ret = format_core(snprintf_putc, &ctx, fmt, args);

    if (size > 0) {
        size_t nul_pos = (ctx.pos < size) ? ctx.pos : size - 1;
        buf[nul_pos] = '\0';
    }

    return ret;
}

/**
 * qv_snprintf - Format string into buffer with size limit
 * @buf: Output buffer
 * @size: Buffer size
 * @fmt: Format string
 *
 * Returns the number of characters that would have been written.
 */
int qv_snprintf(char *buf, size_t size, const char *fmt, ...)
{
    __builtin_va_list args;
    int ret;

    __builtin_va_start(args, fmt);
    ret = qv_vsnprintf(buf, size, fmt, args);
    __builtin_va_end(args);

    return ret;
}

/**
 * qv_sprintf - Format string into buffer (no size limit)
 * @buf: Output buffer (must be large enough)
 * @fmt: Format string
 *
 * WARNING: No bounds checking. Prefer qv_snprintf.
 */
int qv_sprintf(char *buf, const char *fmt, ...)
{
    __builtin_va_list args;
    int ret;

    __builtin_va_start(args, fmt);
    ret = qv_vsnprintf(buf, 4096, fmt, args);
    __builtin_va_end(args);

    return ret;
}

/* ===========================================================================
 * Console Output Support
 * =========================================================================== */

/* Serial port output (platform-specific, weak symbol for override) */
static void (*console_putchar)(char c) = NULL;

/**
 * printf_set_output - Set the console output function
 * @fn: Function pointer that writes a single character
 *
 * Must be called during early initialization before any pr_* output.
 */
void printf_set_output(void (*fn)(char c))
{
    console_putchar = fn;
}

static void console_putc(char c, void *ctx)
{
    (void)ctx;
    if (console_putchar)
        console_putchar(c);
}

/**
 * qv_printk - Kernel-level formatted output to console
 * @fmt: Format string
 *
 * Outputs directly to the console via the registered putchar function.
 * Returns the number of characters written.
 */
int qv_printk(const char *fmt, ...)
{
    __builtin_va_list args;
    int ret;

    __builtin_va_start(args, fmt);
    ret = format_core(console_putc, NULL, fmt, args);
    __builtin_va_end(args);

    return ret;
}

/* ===========================================================================
 * Logging Helpers (pr_info, pr_err, etc.)
 * =========================================================================== */

static const char *log_level_prefix[] = {
    "[DEBUG] ",
    "[INFO]  ",
    "[WARN]  ",
    "[ERROR] ",
};

#define LOG_LEVEL_DEBUG 0
#define LOG_LEVEL_INFO  1
#define LOG_LEVEL_WARN  2
#define LOG_LEVEL_ERR   3

static int current_log_level = LOG_LEVEL_INFO;

/**
 * printf_set_log_level - Set minimum log level for output
 * @level: Minimum level (0=debug, 1=info, 2=warn, 3=error)
 */
void printf_set_log_level(int level)
{
    if (level >= LOG_LEVEL_DEBUG && level <= LOG_LEVEL_ERR)
        current_log_level = level;
}

/**
 * qv_log - Internal logging function with level filtering
 * @level: Log level
 * @fmt: Format string
 * @args: Variable arguments
 */
int qv_log(int level, const char *fmt, ...)
{
    __builtin_va_list args;
    int ret = 0;

    if (level < current_log_level)
        return 0;

    if (level >= LOG_LEVEL_DEBUG && level <= LOG_LEVEL_ERR) {
        const char *prefix = log_level_prefix[level];
        while (*prefix) {
            console_putc(*prefix, NULL);
            prefix++;
            ret++;
        }
    }

    __builtin_va_start(args, fmt);
    ret += format_core(console_putc, NULL, fmt, args);
    __builtin_va_end(args);

    console_putc('\n', NULL);
    ret++;

    return ret;
}
