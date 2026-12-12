/* ===========================================================================
 * QuantaVirt Hypervisor - String Utilities
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Standalone string manipulation functions for early boot environment.
 * No standard library dependencies.
 * ===========================================================================
 */

#include <boot/string.h>
#include <boot/memory.h>

/* ============================================================================
 * String Length Functions
 * ============================================================================
 */

/**
 * strlen - Calculate length of a string
 * @s: The string to measure
 *
 * Returns: Number of characters before the terminating null byte
 */
size_t strlen(const char *s) {
    const char *start = s;
    while (*s) {
        s++;
    }
    return s - start;
}

/**
 * strnlen - Calculate length of a string with maximum limit
 * @s: The string to measure
 * @maxlen: Maximum number of characters to check
 *
 * Returns: Length of string or maxlen, whichever is smaller
 */
size_t strnlen(const char *s, size_t maxlen) {
    size_t len = 0;
    while (len < maxlen && s[len]) {
        len++;
    }
    return len;
}

/* ============================================================================
 * String Copy Functions
 * ============================================================================
 */

/**
 * strcpy - Copy a string
 * @dest: Destination buffer
 * @src: Source string
 *
 * Returns: Pointer to destination buffer
 * Warning: No bounds checking - use strncpy for safety
 */
char *strcpy(char *dest, const char *src) {
    char *ret = dest;
    while ((*dest++ = *src++))
        ;
    return ret;
}

/**
 * strncpy - Copy a string with length limit
 * @dest: Destination buffer
 * @src: Source string
 * @n: Maximum number of characters to copy
 *
 * Returns: Pointer to destination buffer
 * Note: If src is shorter than n, dest is padded with null bytes
 */
char *strncpy(char *dest, const char *src, size_t n) {
    char *ret = dest;

    while (n > 0 && *src) {
        *dest++ = *src++;
        n--;
    }

    /* Pad with null bytes if src was shorter */
    while (n > 0) {
        *dest++ = '\0';
        n--;
    }

    return ret;
}

/**
 * strlcpy - Safe string copy with guaranteed null termination
 * @dest: Destination buffer
 * @src: Source string
 * @size: Size of destination buffer
 *
 * Returns: Total length of source string (for truncation detection)
 */
size_t strlcpy(char *dest, const char *src, size_t size) {
    size_t src_len = strlen(src);

    if (size > 0) {
        size_t copy_len = (src_len >= size) ? size - 1 : src_len;
        memcpy(dest, src, copy_len);
        dest[copy_len] = '\0';
    }

    return src_len;
}

/* ============================================================================
 * String Concatenation Functions
 * ============================================================================
 */

/**
 * strcat - Concatenate two strings
 * @dest: Destination buffer (must have enough space)
 * @src: Source string to append
 *
 * Returns: Pointer to destination buffer
 */
char *strcat(char *dest, const char *src) {
    char *ret = dest;

    /* Find end of dest */
    while (*dest) {
        dest++;
    }

    /* Copy src */
    while ((*dest++ = *src++))
        ;

    return ret;
}

/**
 * strncat - Concatenate strings with length limit
 * @dest: Destination buffer
 * @src: Source string to append
 * @n: Maximum characters to append
 *
 * Returns: Pointer to destination buffer
 */
char *strncat(char *dest, const char *src, size_t n) {
    char *ret = dest;

    /* Find end of dest */
    while (*dest) {
        dest++;
    }

    /* Copy at most n characters from src */
    while (n > 0 && *src) {
        *dest++ = *src++;
        n--;
    }

    *dest = '\0';
    return ret;
}

/* ============================================================================
 * String Comparison Functions
 * ============================================================================
 */

/**
 * strcmp - Compare two strings
 * @s1: First string
 * @s2: Second string
 *
 * Returns: 0 if equal, <0 if s1 < s2, >0 if s1 > s2
 */
int strcmp(const char *s1, const char *s2) {
    while (*s1 && (*s1 == *s2)) {
        s1++;
        s2++;
    }
    return (unsigned char)*s1 - (unsigned char)*s2;
}

/**
 * strncmp - Compare strings with length limit
 * @s1: First string
 * @s2: Second string
 * @n: Maximum characters to compare
 *
 * Returns: 0 if equal (up to n chars), <0 if s1 < s2, >0 if s1 > s2
 */
int strncmp(const char *s1, const char *s2, size_t n) {
    while (n > 0 && *s1 && (*s1 == *s2)) {
        s1++;
        s2++;
        n--;
    }

    if (n == 0) {
        return 0;
    }

    return (unsigned char)*s1 - (unsigned char)*s2;
}

bool cmdline_has_token(const char *cmdline, const char *token)
{
    size_t tlen = strlen(token);
    const char *p = cmdline;

    if (!cmdline)
        return false;
    while (*p) {
        while (*p == ' ' || *p == '\t')
            p++;
        const char *start = p;
        while (*p && *p != ' ' && *p != '\t')
            p++;
        if ((size_t)(p - start) == tlen && strncmp(start, token, tlen) == 0)
            return true;
    }
    return false;
}

/**
 * strcasecmp - Case-insensitive string comparison
 * @s1: First string
 * @s2: Second string
 *
 * Returns: 0 if equal (ignoring case), <0 if s1 < s2, >0 if s1 > s2
 */
int strcasecmp(const char *s1, const char *s2) {
    while (*s1 && *s2) {
        char c1 = *s1;
        char c2 = *s2;

        /* Convert to lowercase */
        if (c1 >= 'A' && c1 <= 'Z')
            c1 += 32;
        if (c2 >= 'A' && c2 <= 'Z')
            c2 += 32;

        if (c1 != c2) {
            return (unsigned char)c1 - (unsigned char)c2;
        }

        s1++;
        s2++;
    }

    return (unsigned char)*s1 - (unsigned char)*s2;
}

/* ============================================================================
 * String Search Functions
 * ============================================================================
 */

/**
 * strchr - Find first occurrence of character in string
 * @s: String to search
 * @c: Character to find
 *
 * Returns: Pointer to first occurrence, or NULL if not found
 */
char *strchr(const char *s, int c) {
    while (*s) {
        if (*s == (char)c) {
            return (char *)s;
        }
        s++;
    }

    /* Check for null terminator */
    if (c == '\0') {
        return (char *)s;
    }

    return NULL;
}

/**
 * strrchr - Find last occurrence of character in string
 * @s: String to search
 * @c: Character to find
 *
 * Returns: Pointer to last occurrence, or NULL if not found
 */
char *strrchr(const char *s, int c) {
    const char *last = NULL;

    while (*s) {
        if (*s == (char)c) {
            last = s;
        }
        s++;
    }

    /* Check for null terminator */
    if (c == '\0') {
        return (char *)s;
    }

    return (char *)last;
}

/**
 * strstr - Find substring in string
 * @haystack: String to search in
 * @needle: Substring to find
 *
 * Returns: Pointer to first occurrence of needle, or NULL if not found
 */
char *strstr(const char *haystack, const char *needle) {
    if (!*needle) {
        return (char *)haystack;
    }

    while (*haystack) {
        const char *h = haystack;
        const char *n = needle;

        while (*h && *n && (*h == *n)) {
            h++;
            n++;
        }

        if (!*n) {
            return (char *)haystack;
        }

        haystack++;
    }

    return NULL;
}

/* ============================================================================
 * String Conversion Functions
 * ============================================================================
 */

/**
 * atoi - Convert string to integer
 * @s: String to convert
 *
 * Returns: Integer value, or 0 on error
 */
int atoi(const char *s) {
    int result = 0;
    int sign = 1;

    /* Skip whitespace */
    while (*s == ' ' || *s == '\t' || *s == '\n') {
        s++;
    }

    /* Handle sign */
    if (*s == '-') {
        sign = -1;
        s++;
    } else if (*s == '+') {
        s++;
    }

    /* Convert digits */
    while (*s >= '0' && *s <= '9') {
        result = result * 10 + (*s - '0');
        s++;
    }

    return result * sign;
}

/**
 * atol - Convert string to long integer
 * @s: String to convert
 *
 * Returns: Long integer value, or 0 on error
 */
long atol(const char *s) {
    long result = 0;
    int sign = 1;

    /* Skip whitespace */
    while (*s == ' ' || *s == '\t' || *s == '\n') {
        s++;
    }

    /* Handle sign */
    if (*s == '-') {
        sign = -1;
        s++;
    } else if (*s == '+') {
        s++;
    }

    /* Convert digits */
    while (*s >= '0' && *s <= '9') {
        result = result * 10 + (*s - '0');
        s++;
    }

    return result * sign;
}

/**
 * strtoul - Convert string to unsigned long with base detection
 * @s: String to convert
 * @endptr: Pointer to store address of first invalid character (or NULL)
 * @base: Number base (0 for auto-detect, 2-36 for specific base)
 *
 * Returns: Converted value
 */
unsigned long strtoul(const char *s, char **endptr, int base) {
    unsigned long result = 0;

    /* Skip whitespace */
    while (*s == ' ' || *s == '\t' || *s == '\n') {
        s++;
    }

    /* Auto-detect base */
    if (base == 0) {
        if (*s == '0') {
            s++;
            if (*s == 'x' || *s == 'X') {
                base = 16;
                s++;
            } else {
                base = 8;
            }
        } else {
            base = 10;
        }
    } else if (base == 16) {
        /* Skip optional 0x prefix */
        if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
            s += 2;
        }
    }

    /* Convert digits */
    while (*s) {
        int digit;

        if (*s >= '0' && *s <= '9') {
            digit = *s - '0';
        } else if (*s >= 'a' && *s <= 'z') {
            digit = *s - 'a' + 10;
        } else if (*s >= 'A' && *s <= 'Z') {
            digit = *s - 'A' + 10;
        } else {
            break;
        }

        if (digit >= base) {
            break;
        }

        result = result * base + digit;
        s++;
    }

    if (endptr) {
        *endptr = (char *)s;
    }

    return result;
}

/**
 * itoa - Convert integer to string
 * @value: Integer to convert
 * @buf: Buffer to store result
 * @base: Number base (2-36)
 *
 * Returns: Pointer to buffer
 */
char *itoa(int value, char *buf, int base) {
    char *ptr = buf;
    char *start;
    int negative = 0;

    /* Handle negative numbers for base 10 */
    if (value < 0 && base == 10) {
        negative = 1;
        value = -value;
    }

    /* Convert to string (reversed) */
    start = ptr;
    do {
        int digit = value % base;
        *ptr++ = (digit < 10) ? ('0' + digit) : ('a' + digit - 10);
        value /= base;
    } while (value > 0);

    /* Add negative sign */
    if (negative) {
        *ptr++ = '-';
    }

    *ptr = '\0';

    /* Reverse the string */
    ptr--;
    while (start < ptr) {
        char tmp = *start;
        *start = *ptr;
        *ptr = tmp;
        start++;
        ptr--;
    }

    return buf;
}

/* ============================================================================
 * Character Classification Functions
 * ============================================================================
 * Note: These are defined as static inline functions in boot/string.h
 * No implementations needed here - the header provides them.
 * ============================================================================
 */
