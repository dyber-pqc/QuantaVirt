/* ===========================================================================
 * QuantaVirt Hypervisor - Boot Memory Manager
 * File: boot/include/boot/mm.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Early memory management interface for the QuantaVirt boot sequence.
 * Covers physical page allocator, virtual memory mapping, and slab allocator
 * initialization.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_BOOT_MM_H
#define QUANTAVIRT_BOOT_MM_H

#include <boot/types.h>

/* ===========================================================================
 * Function Declarations
 * ===========================================================================
 */

/**
 * mm_phys_init - Initialize the physical page allocator
 * @mmap_addr:    Address of the memory map (e.g. from multiboot or EFI)
 * @mmap_entries: Number of entries in the memory map
 *
 * Parses the memory map and builds the free page bitmap/buddy lists.
 * Returns 0 on success, negative errno on failure.
 */
int mm_phys_init(uint64_t mmap_addr, uint32_t mmap_entries);

/**
 * mm_virt_init - Initialize virtual memory and page tables
 *
 * Sets up identity mapping and hypervisor address space.
 * Returns 0 on success, negative errno on failure.
 */
int mm_virt_init(void);

/**
 * mm_slab_init - Initialize the slab allocator for small allocations
 *
 * Creates slab caches for common allocation sizes.
 * Returns 0 on success, negative errno on failure.
 */
int mm_slab_init(void);

/**
 * mm_alloc_page - Allocate a single physical page (4KB)
 *
 * Returns a pointer to the page, or NULL on failure.
 */
void *mm_alloc_page(void);

/**
 * mm_free_page - Free a previously allocated physical page
 * @page: Pointer to the page to free (must have been returned by mm_alloc_page)
 */
void mm_free_page(void *page);

/* ===========================================================================
 * Address Conversion (Identity Mapped)
 * ===========================================================================
 * In the QuantaVirt hypervisor, early boot and core regions use identity
 * mapping (virtual address == physical address).
 */

#ifndef phys_addr_t
typedef uint64_t phys_addr_t;
#endif

/**
 * virt_to_phys - Convert virtual address to physical address
 * @vaddr: Virtual address (identity mapped)
 *
 * Returns the physical address. Assumes identity mapping.
 */
static inline phys_addr_t virt_to_phys(void *vaddr)
{
    return (phys_addr_t)(uint64_t)vaddr;
}

/**
 * phys_to_virt - Convert physical address to virtual address
 * @paddr: Physical address
 *
 * Returns a virtual pointer. Assumes identity mapping.
 */
static inline void *phys_to_virt(phys_addr_t paddr)
{
    return (void *)(uint64_t)paddr;
}

#endif /* QUANTAVIRT_BOOT_MM_H */
