/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - String Utility Library
 *
 * Basic string and memory manipulation functions for the hypervisor
 * kernel environment. These mirror standard C library semantics but
 * are implemented without external dependencies.
 */

#include <quantavirt/types.h>

/* ===========================================================================
 * Memory Operations
 * =========================================================================== */

void *qv_memset(void *dest, int c, size_t n)
{
    unsigned char *d = (unsigned char *)dest;
    unsigned char val = (unsigned char)c;

    if (n >= 8) {
        uint64_t word = val;
        word |= word << 8;
        word |= word << 16;
        word |= word << 32;

        while ((uintptr_t)d & 7 && n > 0) {
            *d++ = val;
            n--;
        }

        uint64_t *dw = (uint64_t *)d;
        while (n >= 8) {
            *dw++ = word;
            n -= 8;
        }
        d = (unsigned char *)dw;
    }

    while (n > 0) {
        *d++ = val;
        n--;
    }

    return dest;
}

void *qv_memcpy(void *dest, const void *src, size_t n)
{
    unsigned char *d = (unsigned char *)dest;
    const unsigned char *s = (const unsigned char *)src;

    if (n >= 8 && ((uintptr_t)d & 7) == ((uintptr_t)s & 7)) {
        while ((uintptr_t)d & 7 && n > 0) {
            *d++ = *s++;
            n--;
        }

        uint64_t *dw = (uint64_t *)d;
        const uint64_t *sw = (const uint64_t *)s;
        while (n >= 8) {
            *dw++ = *sw++;
            n -= 8;
        }
        d = (unsigned char *)dw;
        s = (const unsigned char *)sw;
    }

    while (n > 0) {
        *d++ = *s++;
        n--;
    }

    return dest;
}

void *qv_memmove(void *dest, const void *src, size_t n)
{
    unsigned char *d = (unsigned char *)dest;
    const unsigned char *s = (const unsigned char *)src;

    if (d == s || n == 0)
        return dest;

    if (d < s) {
        while (n > 0) {
            *d++ = *s++;
            n--;
        }
    } else {
        d += n;
        s += n;
        while (n > 0) {
            *--d = *--s;
            n--;
        }
    }

    return dest;
}

int qv_memcmp(const void *s1, const void *s2, size_t n)
{
    const unsigned char *p1 = (const unsigned char *)s1;
    const unsigned char *p2 = (const unsigned char *)s2;

    while (n > 0) {
        if (*p1 != *p2)
            return *p1 - *p2;
        p1++;
        p2++;
        n--;
    }

    return 0;
}

void *qv_memchr(const void *s, int c, size_t n)
{
    const unsigned char *p = (const unsigned char *)s;
    unsigned char val = (unsigned char)c;

    while (n > 0) {
        if (*p == val)
            return (void *)p;
        p++;
        n--;
    }

    return NULL;
}

/* ===========================================================================
 * String Operations
 * =========================================================================== */

size_t qv_strlen(const char *s)
{
    const char *p = s;

    while (*p)
        p++;

    return (size_t)(p - s);
}

size_t qv_strnlen(const char *s, size_t maxlen)
{
    const char *p = s;

    while (maxlen > 0 && *p) {
        p++;
        maxlen--;
    }

    return (size_t)(p - s);
}

char *qv_strcpy(char *dest, const char *src)
{
    char *d = dest;

    while ((*d++ = *src++) != '\0')
        ;

    return dest;
}

char *qv_strncpy(char *dest, const char *src, size_t n)
{
    char *d = dest;

    while (n > 0 && *src) {
        *d++ = *src++;
        n--;
    }

    while (n > 0) {
        *d++ = '\0';
        n--;
    }

    return dest;
}

size_t qv_strlcpy(char *dest, const char *src, size_t size)
{
    size_t src_len = qv_strlen(src);

    if (size > 0) {
        size_t copy_len = (src_len >= size) ? size - 1 : src_len;
        qv_memcpy(dest, src, copy_len);
        dest[copy_len] = '\0';
    }

    return src_len;
}

int qv_strcmp(const char *s1, const char *s2)
{
    while (*s1 && *s1 == *s2) {
        s1++;
        s2++;
    }

    return (unsigned char)*s1 - (unsigned char)*s2;
}

int qv_strncmp(const char *s1, const char *s2, size_t n)
{
    while (n > 0 && *s1 && *s1 == *s2) {
        s1++;
        s2++;
        n--;
    }

    if (n == 0)
        return 0;

    return (unsigned char)*s1 - (unsigned char)*s2;
}

char *qv_strcat(char *dest, const char *src)
{
    char *d = dest;

    while (*d)
        d++;

    while ((*d++ = *src++) != '\0')
        ;

    return dest;
}

char *qv_strchr(const char *s, int c)
{
    char ch = (char)c;

    while (*s) {
        if (*s == ch)
            return (char *)s;
        s++;
    }

    return (ch == '\0') ? (char *)s : NULL;
}

char *qv_strrchr(const char *s, int c)
{
    const char *last = NULL;
    char ch = (char)c;

    while (*s) {
        if (*s == ch)
            last = s;
        s++;
    }

    if (ch == '\0')
        return (char *)s;

    return (char *)last;
}

char *qv_strstr(const char *haystack, const char *needle)
{
    size_t needle_len;

    if (!*needle)
        return (char *)haystack;

    needle_len = qv_strlen(needle);

    while (*haystack) {
        if (*haystack == *needle) {
            if (qv_strncmp(haystack, needle, needle_len) == 0)
                return (char *)haystack;
        }
        haystack++;
    }

    return NULL;
}

/* ===========================================================================
 * Number Conversion
 * =========================================================================== */

uint64_t string_to_ulong(const char *str, char **endp, int base)
{
    uint64_t result = 0;
    const char *p = str;
    int digit;

    while (*p == ' ' || *p == '\t')
        p++;

    if (base == 0) {
        if (*p == '0') {
            p++;
            if (*p == 'x' || *p == 'X') {
                base = 16;
                p++;
            } else {
                base = 8;
            }
        } else {
            base = 10;
        }
    } else if (base == 16 && *p == '0' && (p[1] == 'x' || p[1] == 'X')) {
        p += 2;
    }

    while (*p) {
        if (*p >= '0' && *p <= '9')
            digit = *p - '0';
        else if (*p >= 'a' && *p <= 'f')
            digit = *p - 'a' + 10;
        else if (*p >= 'A' && *p <= 'F')
            digit = *p - 'A' + 10;
        else
            break;

        if (digit >= base)
            break;

        if (result > (UINT64_MAX - digit) / (uint64_t)base) {
            result = UINT64_MAX;
            break;
        }

        result = result * (uint64_t)base + (uint64_t)digit;
        p++;
    }

    if (endp)
        *endp = (char *)p;

    return result;
}

int64_t string_to_long(const char *str, char **endp, int base)
{
    const char *p = str;
    bool negative = false;

    while (*p == ' ' || *p == '\t')
        p++;

    if (*p == '-') {
        negative = true;
        p++;
    } else if (*p == '+') {
        p++;
    }

    uint64_t val = string_to_ulong(p, endp, base);

    if (negative) {
        if (val > (uint64_t)INT64_MAX + 1)
            return INT64_MIN;
        return -(int64_t)val;
    }

    if (val > (uint64_t)INT64_MAX)
        return INT64_MAX;

    return (int64_t)val;
}
