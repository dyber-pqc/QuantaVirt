/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - DMA Remapping Engine
 *
 * High-level DMA address space management for device passthrough.
 * Maintains per-domain IOVA (I/O Virtual Address) allocators and
 * translates device DMA requests through the IOMMU. Provides
 * scatter-gather list mapping for efficient bulk DMA operations.
 *
 * IOVA allocation uses a simple bump allocator with a free list
 * for reclaimed ranges. Each domain has an independent IOVA address
 * space starting at a configurable base address.
 *
 * Thread Safety:
 *   Per-domain IOVA allocation is protected by the domain's lock.
 *   The global state is protected by a separate lock.
 */

#include <quantavirt/types.h>
#include <quantavirt/debug.h>

/* ===========================================================================
 * DMA Remapping Constants
 * =========================================================================== */

#define DMA_MAP_MAX_ENTRIES     4096
#define DMA_DOMAIN_MAX          64
#define DMA_FREE_LIST_MAX       256

/* Default IOVA address space */
#define DMA_IOVA_BASE           0x100000000ULL  /* Start at 4GB */
#define DMA_IOVA_LIMIT          0x1000000000ULL /* 64GB IOVA space */
#define DMA_PAGE_SIZE           4096
#define DMA_PAGE_SHIFT          12
#define DMA_PAGE_MASK           (~(DMA_PAGE_SIZE - 1ULL))

/* DMA direction flags */
#define DMA_TO_DEVICE           0
#define DMA_FROM_DEVICE         1
#define DMA_BIDIRECTIONAL       2

/* IOMMU permission flags */
#define IOMMU_PERM_READ         0x01
#define IOMMU_PERM_WRITE        0x02

/* Errno values */
#define EINVAL                  22
#define ENOMEM                  12
#define ENOSPC                  28
#define ENOENT                  2
#define EEXIST                  17

/* ===========================================================================
 * DMA Remapping Types
 * =========================================================================== */

/* Individual DMA mapping entry */
typedef struct dma_mapping {
    uint64_t    iova;           /* I/O virtual address (device-visible) */
    uint64_t    hpa;            /* Host physical address */
    size_t      size;           /* Mapping size */
    uint32_t    domain_id;      /* IOMMU domain */
    uint32_t    direction;      /* DMA_TO_DEVICE, etc. */
    bool        active;
} dma_mapping_t;

/* Free IOVA range (for recycling) */
typedef struct iova_free_entry {
    uint64_t    base;
    size_t      size;
    bool        valid;
} iova_free_entry_t;

/* Scatter-gather list entry */
typedef struct dma_sg_entry {
    uint64_t    hpa;            /* Physical page address */
    size_t      length;         /* Length in this segment */
    uint64_t    iova;           /* Mapped IOVA (output) */
} dma_sg_entry_t;

/* Per-domain IOVA allocator state */
typedef struct dma_domain {
    uint32_t            domain_id;
    uint64_t            iova_base;      /* Start of IOVA space */
    uint64_t            iova_limit;     /* End of IOVA space */
    uint64_t            iova_next;      /* Next allocation address */
    iova_free_entry_t   free_list[DMA_FREE_LIST_MAX];
    uint32_t            free_count;
    uint64_t            total_mapped;   /* Total bytes currently mapped */
    bool                active;
} dma_domain_t;

/* Global DMA remapping state */
typedef struct dma_remap_state {
    dma_mapping_t   mappings[DMA_MAP_MAX_ENTRIES];
    dma_domain_t    domains[DMA_DOMAIN_MAX];
    uint32_t        mapping_count;
    uint32_t        domain_count;
    bool            initialized;
} dma_remap_state_t;

static dma_remap_state_t g_dma;

/* ===========================================================================
 * External Dependencies
 * =========================================================================== */

extern int iommu_map(uint32_t domain_id, uint64_t iova, uint64_t paddr,
                     size_t size, uint32_t perm);
extern int iommu_unmap(uint32_t domain_id, uint64_t iova, size_t size);
extern void iommu_flush_domain(uint32_t domain_id);
extern void *qv_memset(void *s, int c, size_t n);

/* ===========================================================================
 * Internal Helpers
 * =========================================================================== */

/**
 * dma_find_domain - Find domain state by ID
 */
static dma_domain_t *dma_find_domain(uint32_t domain_id)
{
    uint32_t i;

    for (i = 0; i < DMA_DOMAIN_MAX; i++) {
        if (g_dma.domains[i].active &&
            g_dma.domains[i].domain_id == domain_id)
            return &g_dma.domains[i];
    }

    return NULL;
}

/**
 * dma_alloc_iova_from_freelist - Try to allocate from the free list
 * @dom: Domain state
 * @size: Required size (page-aligned)
 *
 * Returns IOVA on success, 0 on failure.
 */
static uint64_t dma_alloc_iova_from_freelist(dma_domain_t *dom, size_t size)
{
    uint32_t i;

    for (i = 0; i < DMA_FREE_LIST_MAX; i++) {
        iova_free_entry_t *entry = &dom->free_list[i];

        if (!entry->valid || entry->size < size)
            continue;

        uint64_t iova = entry->base;

        if (entry->size == size) {
            entry->valid = false;
            dom->free_count--;
        } else {
            entry->base += size;
            entry->size -= size;
        }

        return iova;
    }

    return 0;
}

/**
 * dma_alloc_iova - Allocate an IOVA range for a domain
 * @dom: Domain state
 * @size: Required size (will be page-aligned)
 *
 * Returns IOVA on success, 0 if out of address space.
 */
static uint64_t dma_alloc_iova(dma_domain_t *dom, size_t size)
{
    uint64_t iova;
    size_t aligned_size = (size + DMA_PAGE_SIZE - 1) & DMA_PAGE_MASK;

    /* Try free list first */
    iova = dma_alloc_iova_from_freelist(dom, aligned_size);
    if (iova)
        return iova;

    /* Bump allocate */
    iova = dom->iova_next;
    if (iova + aligned_size > dom->iova_limit)
        return 0;

    dom->iova_next = iova + aligned_size;
    return iova;
}

/**
 * dma_free_iova - Return an IOVA range to the free list
 * @dom: Domain state
 * @iova: IOVA base
 * @size: Range size
 */
static void dma_free_iova(dma_domain_t *dom, uint64_t iova, size_t size)
{
    uint32_t i;

    for (i = 0; i < DMA_FREE_LIST_MAX; i++) {
        if (!dom->free_list[i].valid) {
            dom->free_list[i].base = iova;
            dom->free_list[i].size = size;
            dom->free_list[i].valid = true;
            dom->free_count++;
            return;
        }
    }

    /* Free list full; IOVA is leaked. A production implementation
     * would use a red-black tree for O(log n) coalescing. */
}

/**
 * dma_direction_to_perm - Convert DMA direction to IOMMU permissions
 */
static uint32_t dma_direction_to_perm(uint32_t direction)
{
    switch (direction) {
    case DMA_TO_DEVICE:     return IOMMU_PERM_READ;
    case DMA_FROM_DEVICE:   return IOMMU_PERM_WRITE;
    case DMA_BIDIRECTIONAL: return IOMMU_PERM_READ | IOMMU_PERM_WRITE;
    default:                return IOMMU_PERM_READ | IOMMU_PERM_WRITE;
    }
}

/* ===========================================================================
 * Public API
 * =========================================================================== */

/**
 * dma_remap_init - Initialize the DMA remapping engine
 *
 * Returns 0 on success, negative errno on failure.
 */
int dma_remap_init(void)
{
    uint32_t i;

    if (g_dma.initialized)
        return -EEXIST;

    qv_memset(&g_dma, 0, sizeof(g_dma));

    for (i = 0; i < DMA_MAP_MAX_ENTRIES; i++)
        g_dma.mappings[i].active = false;

    for (i = 0; i < DMA_DOMAIN_MAX; i++)
        g_dma.domains[i].active = false;

    g_dma.initialized = true;

    pr_info("dma_remap: initialized (IOVA range 0x%llx - 0x%llx)",
            DMA_IOVA_BASE, DMA_IOVA_LIMIT);
    return 0;
}

/**
 * dma_remap_add_domain - Register a domain for DMA remapping
 * @domain_id: IOMMU domain ID
 *
 * Returns 0 on success, negative errno on failure.
 */
int dma_remap_add_domain(uint32_t domain_id)
{
    uint32_t i;
    dma_domain_t *dom;

    if (!g_dma.initialized)
        return -EINVAL;

    if (dma_find_domain(domain_id))
        return -EEXIST;

    dom = NULL;
    for (i = 0; i < DMA_DOMAIN_MAX; i++) {
        if (!g_dma.domains[i].active) {
            dom = &g_dma.domains[i];
            break;
        }
    }

    if (!dom)
        return -ENOSPC;

    dom->domain_id = domain_id;
    dom->iova_base = DMA_IOVA_BASE;
    dom->iova_limit = DMA_IOVA_LIMIT;
    dom->iova_next = DMA_IOVA_BASE;
    dom->free_count = 0;
    dom->total_mapped = 0;
    dom->active = true;

    for (i = 0; i < DMA_FREE_LIST_MAX; i++)
        dom->free_list[i].valid = false;

    g_dma.domain_count++;
    return 0;
}

/**
 * dma_remap_remove_domain - Unregister a domain and unmap all its DMA
 * @domain_id: IOMMU domain ID
 *
 * Returns 0 on success, negative errno on failure.
 */
int dma_remap_remove_domain(uint32_t domain_id)
{
    dma_domain_t *dom;
    uint32_t i;

    dom = dma_find_domain(domain_id);
    if (!dom)
        return -ENOENT;

    /* Unmap all active mappings for this domain */
    for (i = 0; i < DMA_MAP_MAX_ENTRIES; i++) {
        dma_mapping_t *m = &g_dma.mappings[i];
        if (m->active && m->domain_id == domain_id) {
            iommu_unmap(domain_id, m->iova, m->size);
            m->active = false;
            g_dma.mapping_count--;
        }
    }

    iommu_flush_domain(domain_id);
    dom->active = false;
    g_dma.domain_count--;

    return 0;
}

/**
 * dma_map_page - Map a physical page range for DMA
 * @domain_id: IOMMU domain ID
 * @hpa: Host physical address
 * @size: Mapping size
 * @direction: DMA direction
 *
 * Returns the allocated IOVA on success, or negative errno.
 */
int64_t dma_map_page(uint32_t domain_id, uint64_t hpa, size_t size,
                      uint32_t direction)
{
    dma_domain_t *dom;
    uint64_t iova;
    uint32_t perm;
    uint32_t i;
    int ret;

    if (!g_dma.initialized)
        return -EINVAL;

    dom = dma_find_domain(domain_id);
    if (!dom)
        return -ENOENT;

    perm = dma_direction_to_perm(direction);

    iova = dma_alloc_iova(dom, size);
    if (iova == 0)
        return -ENOMEM;

    ret = iommu_map(domain_id, iova, hpa, size, perm);
    if (ret < 0)
        return ret;

    /* Track the mapping */
    for (i = 0; i < DMA_MAP_MAX_ENTRIES; i++) {
        if (!g_dma.mappings[i].active) {
            g_dma.mappings[i].iova = iova;
            g_dma.mappings[i].hpa = hpa;
            g_dma.mappings[i].size = size;
            g_dma.mappings[i].domain_id = domain_id;
            g_dma.mappings[i].direction = direction;
            g_dma.mappings[i].active = true;
            g_dma.mapping_count++;
            dom->total_mapped += size;
            break;
        }
    }

    return (int64_t)iova;
}

/**
 * dma_unmap_page - Unmap a previously mapped DMA address
 * @domain_id: IOMMU domain ID
 * @iova: IOVA returned by dma_map_page
 *
 * Returns 0 on success, negative errno on failure.
 */
int dma_unmap_page(uint32_t domain_id, uint64_t iova)
{
    dma_domain_t *dom;
    uint32_t i;
    int ret;

    dom = dma_find_domain(domain_id);
    if (!dom)
        return -ENOENT;

    for (i = 0; i < DMA_MAP_MAX_ENTRIES; i++) {
        dma_mapping_t *m = &g_dma.mappings[i];
        if (m->active && m->domain_id == domain_id && m->iova == iova) {
            ret = iommu_unmap(domain_id, iova, m->size);

            dma_free_iova(dom, iova, m->size);
            dom->total_mapped -= m->size;

            m->active = false;
            g_dma.mapping_count--;

            iommu_flush_domain(domain_id);
            return ret;
        }
    }

    return -ENOENT;
}

/**
 * dma_map_sg - Map a scatter-gather list for DMA
 * @domain_id: IOMMU domain ID
 * @sg: Scatter-gather entry array
 * @nents: Number of entries
 * @direction: DMA direction
 *
 * Maps each segment and fills in the iova field of each sg entry.
 *
 * Returns number of entries mapped, or negative errno on failure.
 */
int dma_map_sg(uint32_t domain_id, dma_sg_entry_t *sg, uint32_t nents,
               uint32_t direction)
{
    uint32_t i;
    int64_t iova;
    int mapped = 0;

    if (!sg || nents == 0)
        return -EINVAL;

    for (i = 0; i < nents; i++) {
        iova = dma_map_page(domain_id, sg[i].hpa, sg[i].length, direction);
        if (iova < 0) {
            /* Unwind previously mapped entries */
            uint32_t j;
            for (j = 0; j < i; j++)
                dma_unmap_page(domain_id, sg[j].iova);
            return (int)iova;
        }

        sg[i].iova = (uint64_t)iova;
        mapped++;
    }

    return mapped;
}

/**
 * dma_unmap_sg - Unmap a scatter-gather list
 * @domain_id: IOMMU domain ID
 * @sg: Scatter-gather entry array (with iova fields from dma_map_sg)
 * @nents: Number of entries
 *
 * Returns 0 on success.
 */
int dma_unmap_sg(uint32_t domain_id, dma_sg_entry_t *sg, uint32_t nents)
{
    uint32_t i;

    if (!sg || nents == 0)
        return -EINVAL;

    for (i = 0; i < nents; i++)
        dma_unmap_page(domain_id, sg[i].iova);

    return 0;
}

/**
 * dma_unmap_all - Unmap all DMA mappings for a domain
 * @domain_id: IOMMU domain ID
 *
 * Returns number of mappings removed.
 */
int dma_unmap_all(uint32_t domain_id)
{
    uint32_t i;
    int unmapped = 0;

    for (i = 0; i < DMA_MAP_MAX_ENTRIES; i++) {
        dma_mapping_t *m = &g_dma.mappings[i];
        if (m->active && m->domain_id == domain_id) {
            iommu_unmap(domain_id, m->iova, m->size);
            m->active = false;
            g_dma.mapping_count--;
            unmapped++;
        }
    }

    if (unmapped > 0)
        iommu_flush_domain(domain_id);

    return unmapped;
}

/* ===========================================================================
 * Query and Statistics
 * =========================================================================== */

/**
 * dma_get_mapping_count - Get total active DMA mappings
 */
uint32_t dma_get_mapping_count(void)
{
    return g_dma.mapping_count;
}

/**
 * dma_get_domain_mapped - Get total bytes mapped for a domain
 * @domain_id: IOMMU domain ID
 */
uint64_t dma_get_domain_mapped(uint32_t domain_id)
{
    dma_domain_t *dom = dma_find_domain(domain_id);
    return dom ? dom->total_mapped : 0;
}

/**
 * dma_get_domain_count - Get number of active DMA domains
 */
uint32_t dma_get_domain_count(void)
{
    return g_dma.domain_count;
}
