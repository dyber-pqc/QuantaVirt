/* ===========================================================================
 * QuantaVirt Hypervisor - Boot Memory Functions
 * File: boot/include/boot/memory.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Memory manipulation and early boot memory management functions.
 * Freestanding implementation - no libc dependency.
 *
 * QuantaVirt is a standalone Type 1 hypervisor that can optionally leverage
 * the QUAC100 PQC accelerator for enhanced cryptographic performance.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_BOOT_MEMORY_H
#define QUANTAVIRT_BOOT_MEMORY_H

#include <boot/types.h>

/* ===========================================================================
 * Memory Copy Functions
 * ===========================================================================
 */

/**
 * Copy memory region
 * 
 * @param dest      Destination address
 * @param src       Source address
 * @param n         Number of bytes to copy
 * @return          Pointer to destination
 * 
 * Note: Regions must not overlap. Use memmove for overlapping regions.
 */
void *memcpy(void *dest, const void *src, size_t n);

/**
 * Copy memory region (handles overlapping regions)
 * 
 * @param dest      Destination address
 * @param src       Source address
 * @param n         Number of bytes to copy
 * @return          Pointer to destination
 */
void *memmove(void *dest, const void *src, size_t n);

/* ===========================================================================
 * Memory Set Functions
 * ===========================================================================
 */

/**
 * Fill memory with a constant byte
 * 
 * @param s         Memory region to fill
 * @param c         Value to set (converted to unsigned char)
 * @param n         Number of bytes to fill
 * @return          Pointer to memory region
 */
void *memset(void *s, int c, size_t n);

/**
 * Fill memory with zeros
 * 
 * @param s         Memory region to zero
 * @param n         Number of bytes to zero
 * @return          Pointer to memory region
 */
static inline void *memzero(void *s, size_t n)
{
    return memset(s, 0, n);
}

/* ===========================================================================
 * Memory Comparison Functions
 * ===========================================================================
 */

/**
 * Compare memory regions
 * 
 * @param s1        First memory region
 * @param s2        Second memory region
 * @param n         Number of bytes to compare
 * @return          < 0 if s1 < s2, 0 if equal, > 0 if s1 > s2
 */
int memcmp(const void *s1, const void *s2, size_t n);

/**
 * Find byte in memory region
 * 
 * @param s         Memory region to search
 * @param c         Byte value to find
 * @param n         Number of bytes to search
 * @return          Pointer to first occurrence, or NULL if not found
 */
void *memchr(const void *s, int c, size_t n);

/**
 * Find byte in memory region (reverse search)
 * 
 * @param s         Memory region to search
 * @param c         Byte value to find
 * @param n         Number of bytes to search
 * @return          Pointer to last occurrence, or NULL if not found
 */
void *memrchr(const void *s, int c, size_t n);

/* ===========================================================================
 * Optimized Memory Operations
 * ===========================================================================
 */

/**
 * Fast memory copy using 64-bit operations
 * 
 * @param dest      Destination (must be 8-byte aligned)
 * @param src       Source (must be 8-byte aligned)
 * @param n         Number of bytes (must be multiple of 8)
 */
void memcpy_64(void *dest, const void *src, size_t n);

/**
 * Fast memory set using 64-bit operations
 * 
 * @param dest      Destination (must be 8-byte aligned)
 * @param val       64-bit value to set
 * @param n         Number of bytes (must be multiple of 8)
 */
void memset_64(void *dest, uint64_t val, size_t n);

/**
 * Page-sized memory copy
 * 
 * @param dest      Destination (must be page-aligned)
 * @param src       Source (must be page-aligned)
 * @param npages    Number of pages to copy
 */
void memcpy_page(void *dest, const void *src, size_t npages);

/**
 * Page-sized memory zero
 * 
 * @param dest      Destination (must be page-aligned)
 * @param npages    Number of pages to zero
 */
void memzero_page(void *dest, size_t npages);

/* ===========================================================================
 * Early Boot Memory Allocator
 * ===========================================================================
 */

/**
 * Initialize the early boot allocator
 * 
 * @param heap_start    Start of heap region
 * @param heap_size     Size of heap region in bytes
 */
void early_alloc_init(void *heap_start, size_t heap_size);

/**
 * Allocate memory from early boot heap
 * 
 * @param size          Number of bytes to allocate
 * @return              Pointer to allocated memory, or NULL if out of memory
 * 
 * Note: Memory is zeroed before return.
 */
void *early_alloc(size_t size);

/**
 * Allocate aligned memory from early boot heap
 * 
 * @param size          Number of bytes to allocate
 * @param alignment     Required alignment (must be power of 2)
 * @return              Pointer to allocated memory, or NULL if out of memory
 */
void *early_alloc_aligned(size_t size, size_t alignment);

/**
 * Allocate page-aligned memory
 * 
 * @param npages        Number of pages to allocate
 * @return              Pointer to allocated pages, or NULL if out of memory
 */
void *early_alloc_pages(size_t npages);

/**
 * Get remaining heap space
 * 
 * @return              Number of bytes remaining in heap
 */
size_t early_alloc_remaining(void);

/**
 * Get total heap size
 * 
 * @return              Total heap size in bytes
 */
size_t early_alloc_total(void);

/**
 * Get the start address of the early heap
 *
 * @return              Address passed to early_alloc_init()
 */
uintptr_t early_alloc_base(void);

/**
 * Get heap usage
 * 
 * @return              Number of bytes allocated from heap
 */
size_t early_alloc_used(void);

/* ===========================================================================
 * Memory Region Tracking
 * ===========================================================================
 */

/* Memory region types (compatible with multiboot/e820) */
#define MEMORY_TYPE_USABLE          1   /* Available RAM */
#define MEMORY_TYPE_RESERVED        2   /* Reserved by system */
#define MEMORY_TYPE_ACPI_RECLAIM    3   /* ACPI reclaimable */
#define MEMORY_TYPE_ACPI_NVS        4   /* ACPI NVS */
#define MEMORY_TYPE_BAD             5   /* Bad memory */
#define MEMORY_TYPE_PERSISTENT      7   /* Persistent memory */

/* QuantaVirt-specific memory types */
#define MEMORY_TYPE_HYPERVISOR      0x100   /* Hypervisor code/data */
#define MEMORY_TYPE_GUEST           0x101   /* Guest memory */
#define MEMORY_TYPE_QUAC100         0x102   /* QUAC100 DMA buffer */
#define MEMORY_TYPE_PAGE_TABLES     0x103   /* Page table memory */

/* Maximum number of memory regions */
#define MAX_MEMORY_REGIONS          128

/**
 * Memory region descriptor
 */
typedef struct memory_region {
    uint64_t    base;           /* Physical base address */
    uint64_t    length;         /* Region length in bytes */
    uint32_t    type;           /* Memory type */
    uint32_t    attributes;     /* Additional attributes */
} PACKED memory_region_t;

/**
 * Memory map structure
 */
typedef struct memory_map {
    uint32_t            count;                      /* Number of regions */
    uint32_t            reserved;                   /* Padding */
    memory_region_t     regions[MAX_MEMORY_REGIONS];
} memory_map_t;

/**
 * Initialize memory map
 * 
 * @param map           Memory map structure to initialize
 */
void memmap_init(memory_map_t *map);

/**
 * Add a region to memory map
 * 
 * @param map           Memory map
 * @param base          Physical base address
 * @param length        Region length
 * @param type          Memory type
 * @return              0 on success, -1 if map is full
 */
int memmap_add_region(memory_map_t *map, uint64_t base, uint64_t length, uint32_t type);

/**
 * Find a region by address
 * 
 * @param map           Memory map
 * @param addr          Address to find
 * @return              Pointer to region, or NULL if not found
 */
memory_region_t *memmap_find(memory_map_t *map, uint64_t addr);

/**
 * Get total usable memory
 * 
 * @param map           Memory map
 * @return              Total usable RAM in bytes
 */
uint64_t memmap_total_usable(const memory_map_t *map);

/**
 * Sort memory map by base address
 * 
 * @param map           Memory map to sort
 */
void memmap_sort(memory_map_t *map);

/**
 * Merge adjacent regions of same type
 * 
 * @param map           Memory map to compact
 */
void memmap_compact(memory_map_t *map);

/**
 * Print memory map (for debugging)
 * 
 * @param map           Memory map to print
 */
void memmap_dump(const memory_map_t *map);

/* ===========================================================================
 * Physical Memory Management (Early Boot)
 * ===========================================================================
 */

/**
 * Find a free physical memory region
 * 
 * @param map           Memory map
 * @param size          Required size in bytes
 * @param alignment     Required alignment
 * @param below         Must be below this address (0 for any)
 * @return              Physical address, or 0 if not found
 */
uint64_t find_free_memory(const memory_map_t *map, uint64_t size, 
                          uint64_t alignment, uint64_t below);

/**
 * Reserve a physical memory region
 * 
 * @param map           Memory map
 * @param base          Physical base address
 * @param size          Region size
 * @param type          Memory type to assign
 * @return              0 on success, -1 on error
 */
int reserve_memory(memory_map_t *map, uint64_t base, uint64_t size, uint32_t type);

/* ===========================================================================
 * Memory Debugging
 * ===========================================================================
 */

/**
 * Verify memory by writing and reading pattern
 * 
 * @param addr          Start address
 * @param size          Size to verify
 * @return              0 on success, -1 on memory error
 */
int memory_verify(void *addr, size_t size);

/**
 * Fill memory with a test pattern
 * 
 * @param addr          Start address
 * @param size          Size to fill
 * @param pattern       32-bit pattern to use
 */
void memory_fill_pattern(void *addr, size_t size, uint32_t pattern);

/**
 * Check if memory contains expected pattern
 * 
 * @param addr          Start address
 * @param size          Size to check
 * @param pattern       Expected 32-bit pattern
 * @return              0 if matches, offset of first mismatch otherwise
 */
size_t memory_check_pattern(const void *addr, size_t size, uint32_t pattern);

/* ===========================================================================
 * Secure Memory Operations
 * ===========================================================================
 */

/**
 * Secure memory zero (won't be optimized away)
 * 
 * @param s             Memory region to zero
 * @param n             Number of bytes
 */
void secure_zero(void *s, size_t n);

/**
 * Compare memory in constant time (for cryptographic use)
 * 
 * @param s1            First memory region
 * @param s2            Second memory region  
 * @param n             Number of bytes to compare
 * @return              0 if equal, non-zero if different
 */
int secure_memcmp(const void *s1, const void *s2, size_t n);

#endif /* QUANTAVIRT_BOOT_MEMORY_H */
