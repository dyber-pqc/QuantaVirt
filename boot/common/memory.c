/* ===========================================================================
 * QuantaVirt Hypervisor - Early Memory Functions
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Low-level memory manipulation functions for early boot environment.
 * Optimized implementations with no standard library dependencies.
 * ===========================================================================
 */

#include <boot/memory.h>

/* ============================================================================
 * Basic Memory Functions
 * ============================================================================
 */

/**
 * memset - Fill memory with a constant byte
 * @dest: Pointer to memory area
 * @c: Byte value to fill
 * @n: Number of bytes to fill
 *
 * Returns: Pointer to memory area
 */
void *memset(void *dest, int c, size_t n) {
    unsigned char *d = (unsigned char *)dest;
    unsigned char val = (unsigned char)c;

    /* Handle small sizes byte by byte */
    if (n < 8) {
        while (n--) {
            *d++ = val;
        }
        return dest;
    }

    /* Align to 8-byte boundary */
    while ((uintptr_t)d & 7) {
        *d++ = val;
        n--;
    }

    /* Fill 8 bytes at a time */
    uint64_t val64 = val;
    val64 |= val64 << 8;
    val64 |= val64 << 16;
    val64 |= val64 << 32;

    uint64_t *d64 = (uint64_t *)d;
    while (n >= 8) {
        *d64++ = val64;
        n -= 8;
    }

    /* Handle remaining bytes */
    d = (unsigned char *)d64;
    while (n--) {
        *d++ = val;
    }

    return dest;
}

/**
 * memcpy - Copy memory area
 * @dest: Destination pointer
 * @src: Source pointer
 * @n: Number of bytes to copy
 *
 * Returns: Pointer to destination
 * Note: Areas must not overlap (use memmove for overlapping)
 */
void *memcpy(void *dest, const void *src, size_t n) {
    unsigned char *d = (unsigned char *)dest;
    const unsigned char *s = (const unsigned char *)src;

    /* Handle small sizes byte by byte */
    if (n < 8) {
        while (n--) {
            *d++ = *s++;
        }
        return dest;
    }

    /* Check if we can use aligned copies */
    if (((uintptr_t)d & 7) == ((uintptr_t)s & 7)) {
        /* Align to 8-byte boundary */
        while ((uintptr_t)d & 7) {
            *d++ = *s++;
            n--;
        }

        /* Copy 8 bytes at a time */
        uint64_t *d64 = (uint64_t *)d;
        const uint64_t *s64 = (const uint64_t *)s;
        while (n >= 8) {
            *d64++ = *s64++;
            n -= 8;
        }

        d = (unsigned char *)d64;
        s = (const unsigned char *)s64;
    }

    /* Handle remaining bytes */
    while (n--) {
        *d++ = *s++;
    }

    return dest;
}

/**
 * memmove - Copy memory area (handles overlapping)
 * @dest: Destination pointer
 * @src: Source pointer
 * @n: Number of bytes to copy
 *
 * Returns: Pointer to destination
 */
void *memmove(void *dest, const void *src, size_t n) {
    unsigned char *d = (unsigned char *)dest;
    const unsigned char *s = (const unsigned char *)src;

    if (d == s || n == 0) {
        return dest;
    }

    /* If dest is before src, copy forward */
    if (d < s) {
        return memcpy(dest, src, n);
    }

    /* If dest is after src, copy backward to handle overlap */
    d += n;
    s += n;

    /* Handle small sizes byte by byte */
    if (n < 8) {
        while (n--) {
            *--d = *--s;
        }
        return dest;
    }

    /* Align to 8-byte boundary */
    while ((uintptr_t)d & 7) {
        *--d = *--s;
        n--;
    }

    /* Copy 8 bytes at a time (backward) */
    uint64_t *d64 = (uint64_t *)d;
    const uint64_t *s64 = (const uint64_t *)s;
    while (n >= 8) {
        *--d64 = *--s64;
        n -= 8;
    }

    /* Handle remaining bytes */
    d = (unsigned char *)d64;
    s = (const unsigned char *)s64;
    while (n--) {
        *--d = *--s;
    }

    return dest;
}

/**
 * memcmp - Compare memory areas
 * @s1: First memory area
 * @s2: Second memory area
 * @n: Number of bytes to compare
 *
 * Returns: 0 if equal, <0 if s1 < s2, >0 if s1 > s2
 */
int memcmp(const void *s1, const void *s2, size_t n) {
    const unsigned char *p1 = (const unsigned char *)s1;
    const unsigned char *p2 = (const unsigned char *)s2;

    while (n--) {
        if (*p1 != *p2) {
            return *p1 - *p2;
        }
        p1++;
        p2++;
    }

    return 0;
}

/**
 * memchr - Find byte in memory area
 * @s: Memory area to search
 * @c: Byte to find
 * @n: Size of memory area
 *
 * Returns: Pointer to first occurrence, or NULL if not found
 */
void *memchr(const void *s, int c, size_t n) {
    const unsigned char *p = (const unsigned char *)s;
    unsigned char val = (unsigned char)c;

    while (n--) {
        if (*p == val) {
            return (void *)p;
        }
        p++;
    }

    return NULL;
}

/* ============================================================================
 * Early Boot Memory Allocator
 * ============================================================================
 */

/* Simple bump allocator for early boot */
static uintptr_t early_heap_start = 0;
static uintptr_t early_heap_end = 0;
static uintptr_t early_heap_current = 0;

/**
 * early_alloc_init - Initialize early memory allocator
 * @heap_start: Start address of heap region
 * @heap_size: Size of heap region
 * 
 * This function initializes the early boot bump allocator used before
 * the page allocator and heap are available.
 */
void early_alloc_init(void *heap_start, size_t heap_size) {
    early_heap_start = (uintptr_t)heap_start;
    early_heap_current = (uintptr_t)heap_start;
    early_heap_end = (uintptr_t)heap_start + heap_size;
}

/**
 * early_alloc - Allocate memory from early heap
 * @size: Number of bytes to allocate
 *
 * Returns: Pointer to allocated memory, or NULL if out of memory
 */
void *early_alloc(size_t size) {
    /* Align to 16 bytes */
    size = (size + 15) & ~15;

    if (early_heap_current + size > early_heap_end) {
        return NULL;
    }

    void *ptr = (void *)early_heap_current;
    early_heap_current += size;

    /* Zero the memory */
    memzero(ptr, size);

    return ptr;
}

/**
 * early_alloc_aligned - Allocate aligned memory from early heap
 * @size: Number of bytes to allocate
 * @alignment: Required alignment (must be power of 2)
 *
 * Returns: Pointer to allocated memory, or NULL if out of memory
 */
void *early_alloc_aligned(size_t size, size_t alignment) {
    /* Align current pointer */
    uintptr_t aligned = (early_heap_current + alignment - 1) & ~(alignment - 1);

    if (aligned + size > early_heap_end) {
        return NULL;
    }

    early_heap_current = aligned + size;

    /* Zero the memory */
    memzero((void *)aligned, size);

    return (void *)aligned;
}

/**
 * early_alloc_pages - Allocate page-aligned memory
 * @npages: Number of 4KB pages to allocate
 *
 * Returns: Pointer to allocated pages, or NULL if out of memory
 */
void *early_alloc_pages(size_t npages) {
    return early_alloc_aligned(npages * PAGE_SIZE, PAGE_SIZE);
}

/**
 * early_alloc_remaining - Get remaining heap space
 *
 * Returns: Number of bytes remaining in heap
 */
size_t early_alloc_remaining(void) { 
    return early_heap_end - early_heap_current; 
}

/**
 * early_alloc_total - Get total heap size
 *
 * Returns: Total heap size in bytes
 */
size_t early_alloc_total(void) { 
    return early_heap_end - early_heap_start; 
}

/**
 * early_alloc_base - Get the physical start of the early heap
 *
 * Returns: Start address passed to early_alloc_init()
 */
uintptr_t early_alloc_base(void) {
    return early_heap_start;
}

/**
 * early_alloc_used - Get heap usage
 *
 * Returns: Number of bytes allocated from heap
 */
size_t early_alloc_used(void) { 
    return early_heap_current - early_heap_start; 
}

/* ============================================================================
 * Memory Map Parsing (E820)
 * ============================================================================
 */

/* E820 memory types */
#define E820_TYPE_USABLE 1
#define E820_TYPE_RESERVED 2
#define E820_TYPE_ACPI_RECLAIM 3
#define E820_TYPE_ACPI_NVS 4
#define E820_TYPE_BAD 5

/* E820 entry structure */
struct e820_entry {
    uint64_t base;
    uint64_t length;
    uint32_t type;
    uint32_t acpi_extended;
} __attribute__((packed));

/* Global memory map */
#define MAX_E820_ENTRIES 64
static struct e820_entry memory_map[MAX_E820_ENTRIES];
static int memory_map_count = 0;
static uint64_t total_memory = 0;
static uint64_t usable_memory = 0;

/**
 * parse_memory_map - Parse E820 memory map from bootloader
 * @entries: Pointer to E820 entries
 * @count: Number of entries
 */
void parse_memory_map(void *entries, int count) {
    struct e820_entry *e820 = (struct e820_entry *)entries;

    memory_map_count = (count > MAX_E820_ENTRIES) ? MAX_E820_ENTRIES : count;
    total_memory = 0;
    usable_memory = 0;

    for (int i = 0; i < memory_map_count; i++) {
        memory_map[i] = e820[i];

        uint64_t end = e820[i].base + e820[i].length;
        if (end > total_memory) {
            total_memory = end;
        }

        if (e820[i].type == E820_TYPE_USABLE) {
            usable_memory += e820[i].length;
        }
    }
}

/**
 * get_total_memory - Get total physical memory
 *
 * Returns: Total memory in bytes
 */
uint64_t get_total_memory(void) { return total_memory; }

/**
 * get_usable_memory - Get total usable memory
 *
 * Returns: Usable memory in bytes
 */
uint64_t get_usable_memory(void) { return usable_memory; }

/**
 * get_memory_region - Get a memory region by index
 * @index: Region index
 * @base: Output for base address
 * @length: Output for length
 * @type: Output for type
 *
 * Returns: 0 on success, -1 if index out of range
 */
int get_memory_region(int index, uint64_t *base, uint64_t *length,
                      uint32_t *type) {
    if (index < 0 || index >= memory_map_count) {
        return -1;
    }

    *base = memory_map[index].base;
    *length = memory_map[index].length;
    *type = memory_map[index].type;

    return 0;
}

/**
 * memory_type_string - Get string description of memory type
 * @type: E820 memory type
 *
 * Returns: String describing the memory type
 */
const char *memory_type_string(uint32_t type) {
    switch (type) {
    case E820_TYPE_USABLE:
        return "Usable";
    case E820_TYPE_RESERVED:
        return "Reserved";
    case E820_TYPE_ACPI_RECLAIM:
        return "ACPI Reclaimable";
    case E820_TYPE_ACPI_NVS:
        return "ACPI NVS";
    case E820_TYPE_BAD:
        return "Bad Memory";
    default:
        return "Unknown";
    }
}

/**
 * find_usable_region - Find a usable memory region of given size
 * @min_size: Minimum size required
 * @alignment: Required alignment
 *
 * Returns: Base address of suitable region, or 0 if none found
 */
uint64_t find_usable_region(uint64_t min_size, uint64_t alignment) {
    for (int i = 0; i < memory_map_count; i++) {
        if (memory_map[i].type != E820_TYPE_USABLE) {
            continue;
        }

        /* Align base address */
        uint64_t aligned_base =
            (memory_map[i].base + alignment - 1) & ~(alignment - 1);
        uint64_t end = memory_map[i].base + memory_map[i].length;

        if (aligned_base + min_size <= end) {
            return aligned_base;
        }
    }

    return 0;
}
