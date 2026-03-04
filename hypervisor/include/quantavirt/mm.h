/* ===========================================================================
 * QuantaVirt Hypervisor - Memory Management API
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Public API for memory allocation, page management, and address mapping.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_MM_H
#define QUANTAVIRT_MM_H

#include <quantavirt/types.h>

/* ===========================================================================
 * Allocation Flags
 * ===========================================================================
 */

#define GFP_KERNEL          0x00    /* Normal kernel allocation, may sleep */
#define GFP_ATOMIC          0x01    /* Allocation in interrupt context */
#define GFP_ZERO            0x02    /* Zero the returned memory */
#define GFP_DMA             0x04    /* DMA-suitable memory (below 16MB) */
#define GFP_DMA32           0x08    /* 32-bit addressable memory */

/* ===========================================================================
 * Memory Permission Flags
 * ===========================================================================
 */

#define MEM_PERM_READ       (1 << 0)
#define MEM_PERM_WRITE      (1 << 1)
#define MEM_PERM_EXEC       (1 << 2)
#define MEM_PERM_RW         (MEM_PERM_READ | MEM_PERM_WRITE)
#define MEM_PERM_RWX        (MEM_PERM_READ | MEM_PERM_WRITE | MEM_PERM_EXEC)

/* ===========================================================================
 * Memory Type (Cacheability)
 * ===========================================================================
 */

#define MEM_TYPE_UC         0       /* Uncacheable */
#define MEM_TYPE_WC         1       /* Write-combining */
#define MEM_TYPE_WT         4       /* Write-through */
#define MEM_TYPE_WP         5       /* Write-protect */
#define MEM_TYPE_WB         6       /* Write-back (normal) */

/* ===========================================================================
 * Heap Allocator API
 * ===========================================================================
 */

/**
 * Allocate zeroed memory from the kernel heap.
 * @param size   Number of bytes to allocate
 * @return       Pointer to allocated memory, or NULL on failure
 */
void *_kzalloc(size_t size);

/* Support both kzalloc(size) and kzalloc(size, flags) calling conventions */
#define _KZALLOC_1(size)        _kzalloc(size)
#define _KZALLOC_2(size, flags) _kzalloc(size)
#define _KZALLOC_NARGS_(_2, _1, N, ...) N
#define _KZALLOC_NARGS(...)     _KZALLOC_NARGS_(__VA_ARGS__, _KZALLOC_2, _KZALLOC_1)
#define kzalloc(...)            _KZALLOC_NARGS(__VA_ARGS__)(__VA_ARGS__)

/**
 * Allocate memory from the kernel heap.
 * @param size   Number of bytes to allocate
 * @param flags  GFP_* allocation flags
 * @return       Pointer to allocated memory, or NULL on failure
 */
void *kmalloc(size_t size, unsigned int flags);

/**
 * Free memory previously allocated by kmalloc/kzalloc.
 * @param ptr    Pointer to memory to free (NULL is safe)
 */
void kfree(void *ptr);

/**
 * Reallocate memory to a new size.
 * @param ptr    Existing allocation (or NULL for new)
 * @param size   New size in bytes
 * @param flags  GFP_* allocation flags
 * @return       Pointer to resized memory, or NULL on failure
 */
void *krealloc(void *ptr, size_t size, unsigned int flags);

/* ===========================================================================
 * Page Allocator API
 * ===========================================================================
 */

/**
 * Allocate a single physical page (4KB, zeroed).
 * @return  Virtual address of page, or NULL on failure
 */
void *page_alloc(void);

/**
 * Free a single physical page.
 * @param addr  Address returned by page_alloc()
 */
void page_free(void *addr);

/**
 * Allocate contiguous physical pages.
 * @param count  Number of pages to allocate
 * @return       Virtual address of first page, or NULL on failure
 */
void *page_alloc_contiguous(size_t count);

/**
 * Free contiguous physical pages.
 * @param addr   Address returned by page_alloc_contiguous()
 * @param count  Number of pages to free
 */
void page_free_contiguous(void *addr, size_t count);

/* ===========================================================================
 * Memory Subsystem Init / Shutdown
 * ===========================================================================
 */

int  mm_phys_init(phys_addr_t mem_start, size_t mem_size);
int  mm_virt_init(void);
int  mm_slab_init(void);
void mm_shutdown(void);

/* ===========================================================================
 * Utility
 * ===========================================================================
 */

void *memset(void *s, int c, size_t n);
void *memcpy(void *dst, const void *src, size_t n);
void *memmove(void *dst, const void *src, size_t n);
int   memcmp(const void *s1, const void *s2, size_t n);

/* String functions */
size_t strlen(const char *s);
char  *strncpy(char *dst, const char *src, size_t n);
int    strcmp(const char *s1, const char *s2);
int    strncmp(const char *s1, const char *s2, size_t n);
char  *strchr(const char *s, int c);
char  *strrchr(const char *s, int c);
char  *strstr(const char *haystack, const char *needle);

/* Formatted output (kernel-internal implementations) */
int snprintf(char *buf, size_t size, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));
int vsnprintf(char *buf, size_t size, const char *fmt, __builtin_va_list ap)
    __attribute__((format(printf, 3, 0)));

#endif /* QUANTAVIRT_MM_H */
