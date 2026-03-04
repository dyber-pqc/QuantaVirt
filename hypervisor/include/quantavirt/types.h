/* ===========================================================================
 * QuantaVirt Hypervisor - Core Type Definitions
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Core types for the QuantaVirt hypervisor kernel.
 * Freestanding environment - no standard library dependencies.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_TYPES_H
#define QUANTAVIRT_TYPES_H

/* QuantaVirt Version */
#define QUANTAVIRT_VERSION "0.1.0"
#define QUANTAVIRT_VERSION_MAJOR 0
#define QUANTAVIRT_VERSION_MINOR 1
#define QUANTAVIRT_VERSION_PATCH 0

/* ===========================================================================
 * Fixed-Width Integer Types
 * ===========================================================================
 */

/*
 * Use system stdint.h/stddef.h when available:
 *   - Hosted environment (userspace)
 *   - Kernel build (GCC/Clang freestanding still provides stdint.h)
 * Only fall back to custom types for true bare-metal without any headers.
 */
#if defined(__STDC_HOSTED__) && __STDC_HOSTED__ == 1
#include <stdint.h>
#include <stddef.h>
#elif defined(__GNUC__) || defined(__clang__)
#include <stdint.h>
#include <stddef.h>
#else
/* Only define base integer types if system stdint.h hasn't already */
#if !defined(_STDINT_H) && !defined(_STDINT_H_) && !defined(__STDINT_H) && \
    !defined(__STDINT_H__) && !defined(_STDINT)
typedef signed char         int8_t;
typedef unsigned char       uint8_t;
typedef signed short        int16_t;
typedef unsigned short      uint16_t;
typedef signed int          int32_t;
typedef unsigned int        uint32_t;
typedef signed long long    int64_t;
typedef unsigned long long  uint64_t;

typedef int64_t             intptr_t;
typedef uint64_t            uintptr_t;
#endif

#if !defined(_STDDEF_H) && !defined(_STDDEF_H_) && !defined(__STDDEF_H) && \
    !defined(__STDDEF_H__)
typedef unsigned long       size_t;
typedef long                ssize_t;
typedef long                ptrdiff_t;
#endif
#endif /* __STDC_HOSTED__ */

/* ===========================================================================
 * Boolean Type
 * ===========================================================================
 */

#ifndef __bool_true_false_are_defined
typedef _Bool               bool;
#define true                1
#define false               0
#define __bool_true_false_are_defined 1
#endif

/* ===========================================================================
 * NULL and Utility Macros
 * ===========================================================================
 */

#ifndef NULL
#define NULL                ((void *)0)
#endif

#ifndef offsetof
#define offsetof(type, member)  __builtin_offsetof(type, member)
#endif

#define container_of(ptr, type, member) \
    ((type *)((char *)(ptr) - offsetof(type, member)))

/* ===========================================================================
 * Bit Manipulation
 * ===========================================================================
 */

#define BIT(n)              (1ULL << (n))
#define BITS(h, l)          ((BIT((h) - (l) + 1) - 1) << (l))
#define GENMASK(h, l)       BITS(h, l)

#define FIELD_GET(mask, val) \
    (((val) & (mask)) >> (__builtin_ctzll(mask)))

#define FIELD_SET(mask, val) \
    (((val) << (__builtin_ctzll(mask))) & (mask))

/* ===========================================================================
 * Min / Max / Clamp / Array Size
 * ===========================================================================
 */

#define MIN(a, b)           ((a) < (b) ? (a) : (b))
#define MAX(a, b)           ((a) > (b) ? (a) : (b))
#define CLAMP(val, lo, hi)  MIN(MAX(val, lo), hi)
#define ARRAY_SIZE(arr)     (sizeof(arr) / sizeof((arr)[0]))

/* ===========================================================================
 * Alignment Helpers
 * ===========================================================================
 */

#define ALIGN_UP(x, a)      (((x) + ((a) - 1)) & ~((a) - 1))
#define ALIGN_DOWN(x, a)    ((x) & ~((a) - 1))
#define IS_ALIGNED(x, a)    (((x) & ((a) - 1)) == 0)

/* ===========================================================================
 * Architecture Constants
 * ===========================================================================
 */

#define PAGE_SIZE           4096ULL
#define PAGE_SHIFT          12
#define PAGE_MASK           (~(PAGE_SIZE - 1))

#define PAGE_ALIGN(x)       ALIGN_UP(x, PAGE_SIZE)
#define PAGE_ALIGN_DOWN(x)  ALIGN_DOWN(x, PAGE_SIZE)
#define IS_PAGE_ALIGNED(x)  IS_ALIGNED(x, PAGE_SIZE)

#define ARCH_X86_64         1
#define ARCH_AARCH64        2

/* ===========================================================================
 * Integer Limits
 * ===========================================================================
 */

#ifndef INT8_MIN
#define INT8_MIN            (-128)
#endif
#ifndef INT8_MAX
#define INT8_MAX            127
#endif
#ifndef UINT8_MAX
#define UINT8_MAX           255U
#endif
#ifndef INT16_MIN
#define INT16_MIN           (-32768)
#endif
#ifndef INT16_MAX
#define INT16_MAX           32767
#endif
#ifndef UINT16_MAX
#define UINT16_MAX          65535U
#endif
#ifndef INT32_MIN
#define INT32_MIN           (-2147483647 - 1)
#endif
#ifndef INT32_MAX
#define INT32_MAX           2147483647
#endif
#ifndef UINT32_MAX
#define UINT32_MAX          4294967295U
#endif
#ifndef INT64_MIN
#define INT64_MIN           (-9223372036854775807LL - 1)
#endif
#ifndef INT64_MAX
#define INT64_MAX           9223372036854775807LL
#endif
#ifndef UINT64_MAX
#define UINT64_MAX          18446744073709551615ULL
#endif
#ifndef SIZE_MAX
#define SIZE_MAX            UINT64_MAX
#endif

/* ===========================================================================
 * Likely / Unlikely Branch Hints
 * ===========================================================================
 */

#define likely(x)           __builtin_expect(!!(x), 1)
#define unlikely(x)         __builtin_expect(!!(x), 0)

/* ===========================================================================
 * Address Types
 * ===========================================================================
 */

typedef uint64_t            phys_addr_t;
typedef uint64_t            virt_addr_t;
typedef uint64_t            gpa_t;
typedef uint64_t            gva_t;
typedef uint64_t            hpa_t;
typedef uint64_t            hva_t;
typedef uint64_t            pfn_t;

/* ===========================================================================
 * QuantaVirt Identifiers
 * ===========================================================================
 */

typedef uint32_t            vmid_t;
typedef uint32_t            vcpuid_t;

/* ===========================================================================
 * Compile-Time Assert
 * ===========================================================================
 */

#define STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)

#endif /* QUANTAVIRT_TYPES_H */
