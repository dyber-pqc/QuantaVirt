/* ===========================================================================
 * QuantaVirt Hypervisor - Boot Type Definitions
 * File: boot/include/boot/types.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Basic type definitions for the QuantaVirt boot components.
 * Freestanding environment - no standard library dependencies.
 *
 * QuantaVirt is a standalone Type 1 hypervisor that can optionally leverage
 * the QUAC100 PQC accelerator for enhanced cryptographic performance.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_BOOT_TYPES_H
#define QUANTAVIRT_BOOT_TYPES_H

/* ===========================================================================
 * Fixed-Width Integer Types
 * ===========================================================================
 */

/*
 * Use system stdint.h/stddef.h when available:
 *   - Hosted environment (userspace)
 *   - Kernel build (GCC freestanding still provides stdint.h)
 * Only fall back to custom types for true bare-metal bootloader builds
 * where no system headers are available at all.
 */
#if defined(__STDC_HOSTED__) && __STDC_HOSTED__ == 1
#include <stdint.h>
#include <stddef.h>
#elif defined(__GNUC__) || defined(__clang__)
/* GCC/Clang freestanding mode still provides stdint.h and stddef.h */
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

/* Pointer-sized integers */
typedef int64_t             intptr_t;
typedef uint64_t            uintptr_t;
#endif

/* Size types */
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
 * Null Pointer
 * ===========================================================================
 */

#ifndef NULL
#define NULL                ((void *)0)
#endif

/* ===========================================================================
 * Limits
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
#ifndef SSIZE_MAX
#define SSIZE_MAX           INT64_MAX
#endif

/* ===========================================================================
 * Alignment and Attributes
 * ===========================================================================
 */

#define PACKED              __attribute__((packed))
#define ALIGNED(x)          __attribute__((aligned(x)))
#define SECTION(x)          __attribute__((section(x)))
#define UNUSED              __attribute__((unused))
#define NORETURN            __attribute__((noreturn))
#define ALWAYS_INLINE       __attribute__((always_inline)) inline
#define NOINLINE            __attribute__((noinline))
#define WEAK                __attribute__((weak))

/* Cache line alignment (64 bytes on most x86-64) */
#define CACHE_ALIGNED       ALIGNED(64)

/* Page alignment (4KB) */
#define PAGE_ALIGNED        ALIGNED(4096)

/* ===========================================================================
 * Memory Barrier Macros
 * ===========================================================================
 */

#define barrier()           __asm__ __volatile__("" ::: "memory")
#define mb()                __asm__ __volatile__("mfence" ::: "memory")
#define rmb()               __asm__ __volatile__("lfence" ::: "memory")
#define wmb()               __asm__ __volatile__("sfence" ::: "memory")

/* ===========================================================================
 * Bit Manipulation
 * ===========================================================================
 */

#define BIT(n)              (1ULL << (n))
#define BITS(h, l)          ((BIT((h) - (l) + 1) - 1) << (l))
#define GENMASK(h, l)       BITS(h, l)

/* Extract bits [h:l] from value */
#define FIELD_GET(mask, val) \
    (((val) & (mask)) >> (__builtin_ctzll(mask)))

/* Set bits [h:l] in value */
#define FIELD_SET(mask, val) \
    (((val) << (__builtin_ctzll(mask))) & (mask))

/* ===========================================================================
 * Min/Max/Clamp
 * ===========================================================================
 */

#define MIN(a, b)           ((a) < (b) ? (a) : (b))
#define MAX(a, b)           ((a) > (b) ? (a) : (b))
#define CLAMP(val, lo, hi)  MIN(MAX(val, lo), hi)

/* ===========================================================================
 * Array Size
 * ===========================================================================
 */

#define ARRAY_SIZE(arr)     (sizeof(arr) / sizeof((arr)[0]))

/* ===========================================================================
 * Alignment Helpers
 * ===========================================================================
 */

#define ALIGN_UP(x, a)      (((x) + ((a) - 1)) & ~((a) - 1))
#define ALIGN_DOWN(x, a)    ((x) & ~((a) - 1))
#define IS_ALIGNED(x, a)    (((x) & ((a) - 1)) == 0)

/* Page alignment (4KB pages) */
#define PAGE_SIZE           4096ULL
#define PAGE_SHIFT          12
#define PAGE_MASK           (~(PAGE_SIZE - 1))

#define PAGE_ALIGN(x)       ALIGN_UP(x, PAGE_SIZE)
#define PAGE_ALIGN_DOWN(x)  ALIGN_DOWN(x, PAGE_SIZE)
#define IS_PAGE_ALIGNED(x)  IS_ALIGNED(x, PAGE_SIZE)

/* ===========================================================================
 * Container Of
 * ===========================================================================
 */

#define container_of(ptr, type, member) \
    ((type *)((char *)(ptr) - offsetof(type, member)))

#ifndef offsetof
#define offsetof(type, member) \
    __builtin_offsetof(type, member)
#endif

/* ===========================================================================
 * Likely/Unlikely Branch Hints
 * ===========================================================================
 */

#define likely(x)           __builtin_expect(!!(x), 1)
#define unlikely(x)         __builtin_expect(!!(x), 0)

/* ===========================================================================
 * Physical and Virtual Address Types
 * ===========================================================================
 */

typedef uint64_t            phys_addr_t;
typedef uint64_t            virt_addr_t;

#define PHYS_ADDR_MAX       UINT64_MAX
#define VIRT_ADDR_MAX       UINT64_MAX

/* ===========================================================================
 * Error Codes
 * ===========================================================================
 */

/* Error codes - guarded to avoid conflicts with quantavirt/errno.h */
#ifndef ESUCCESS
#define ESUCCESS            0       /* Success */
#endif
#ifndef EFAIL
#define EFAIL               1       /* Generic failure */
#endif
#ifndef ENOMEM
#define ENOMEM              2       /* Out of memory */
#endif
#ifndef EINVAL
#define EINVAL              3       /* Invalid argument */
#endif
#ifndef ENOENT
#define ENOENT              4       /* Entry not found */
#endif
#ifndef EBUSY
#define EBUSY               5       /* Resource busy */
#endif
#ifndef EIO
#define EIO                 6       /* I/O error */
#endif
#ifndef ENOSYS
#define ENOSYS              7       /* Function not implemented */
#endif
#ifndef EPERM
#define EPERM               8       /* Permission denied */
#endif
#ifndef EAGAIN
#define EAGAIN              9       /* Try again */
#endif
#ifndef ETIMEDOUT
#define ETIMEDOUT           10      /* Operation timed out */
#endif
#ifndef ENODEV
#define ENODEV              11      /* No such device */
#endif
#ifndef EEXIST
#define EEXIST              12      /* Already exists */
#endif
#ifndef ERANGE
#define ERANGE              13      /* Out of range */
#endif
#ifndef ENOTSUP
#define ENOTSUP             14      /* Not supported */
#endif
#ifndef EFAULT
#define EFAULT              15      /* Bad address */
#endif

/* ===========================================================================
 * QuantaVirt-Specific Types
 * ===========================================================================
 */

/* VM identifier */
typedef uint32_t            vmid_t;

/* vCPU identifier */
typedef uint32_t            vcpuid_t;

/* Page frame number */
typedef uint64_t            pfn_t;

/* Guest physical address */
typedef uint64_t            gpa_t;

/* Guest virtual address */
typedef uint64_t            gva_t;

/* Host physical address */
typedef uint64_t            hpa_t;

/* Host virtual address */
typedef uint64_t            hva_t;

/* ===========================================================================
 * Register Types (x86-64)
 * ===========================================================================
 */

/* Control registers */
typedef uint64_t            cr0_t;
typedef uint64_t            cr2_t;
typedef uint64_t            cr3_t;
typedef uint64_t            cr4_t;
typedef uint64_t            cr8_t;

/* Extended feature enable register */
typedef uint64_t            efer_t;

/* ===========================================================================
 * Compile-Time Assertions
 * ===========================================================================
 */

#define STATIC_ASSERT(cond, msg) \
    _Static_assert(cond, msg)

/* Verify type sizes */
STATIC_ASSERT(sizeof(int8_t) == 1, "int8_t must be 1 byte");
STATIC_ASSERT(sizeof(int16_t) == 2, "int16_t must be 2 bytes");
STATIC_ASSERT(sizeof(int32_t) == 4, "int32_t must be 4 bytes");
STATIC_ASSERT(sizeof(int64_t) == 8, "int64_t must be 8 bytes");
STATIC_ASSERT(sizeof(void *) == 8, "Pointers must be 8 bytes (64-bit)");

#endif /* QUANTAVIRT_BOOT_TYPES_H */
