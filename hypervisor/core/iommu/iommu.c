/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - Generic IOMMU Framework
 *
 * Hardware-agnostic IOMMU abstraction layer. Dispatches to Intel VT-d
 * or AMD IOMMU backends. Provides DMA remapping and interrupt remapping
 * for device isolation in virtualized environments.
 */

#include <quantavirt/types.h>
#include <quantavirt/debug.h>

#define IOMMU_MAX_DOMAINS   256
#define IOMMU_MAX_UNITS     8

typedef enum {
    IOMMU_TYPE_NONE = 0,
    IOMMU_TYPE_INTEL_VTD,
    IOMMU_TYPE_AMD_VI,
} iommu_type_t;

typedef struct iommu_domain {
    uint32_t id;
    uint64_t *page_table_root;
    uint32_t vm_id;
    uint32_t device_count;
    bool active;
} iommu_domain_t;

typedef struct iommu_ops {
    const char *name;
    iommu_type_t type;
    int (*init)(void);
    void (*shutdown)(void);
    int (*domain_create)(iommu_domain_t *domain);
    void (*domain_destroy)(iommu_domain_t *domain);
    int (*map)(iommu_domain_t *domain, uint64_t iova, uint64_t paddr,
              size_t size, uint32_t perm);
    int (*unmap)(iommu_domain_t *domain, uint64_t iova, size_t size);
    int (*attach_device)(iommu_domain_t *domain, uint16_t bdf);
    int (*detach_device)(iommu_domain_t *domain, uint16_t bdf);
    void (*flush_tlb)(iommu_domain_t *domain);
    bool (*is_supported)(void);
} iommu_ops_t;

typedef struct iommu_state {
    iommu_ops_t *ops;
    iommu_domain_t domains[IOMMU_MAX_DOMAINS];
    uint32_t domain_count;
    uint32_t next_domain_id;
    iommu_type_t type;
    bool enabled;
    bool initialized;
} iommu_state_t;

static iommu_state_t g_iommu;

/* External backends */
extern iommu_ops_t intel_vtd_ops;
extern iommu_ops_t amd_iommu_ops;

int iommu_init(void)
{
    int ret;
    uint32_t i;

    g_iommu.domain_count = 0;
    g_iommu.next_domain_id = 1;
    g_iommu.enabled = false;
    g_iommu.ops = NULL;

    for (i = 0; i < IOMMU_MAX_DOMAINS; i++) {
        g_iommu.domains[i].active = false;
        g_iommu.domains[i].id = 0;
    }

    /* Try Intel VT-d first */
    if (intel_vtd_ops.is_supported && intel_vtd_ops.is_supported()) {
        g_iommu.ops = &intel_vtd_ops;
        g_iommu.type = IOMMU_TYPE_INTEL_VTD;
    } else if (amd_iommu_ops.is_supported && amd_iommu_ops.is_supported()) {
        g_iommu.ops = &amd_iommu_ops;
        g_iommu.type = IOMMU_TYPE_AMD_VI;
    } else {
        pr_warn("iommu: no IOMMU hardware detected");
        g_iommu.initialized = true;
        return 0;
    }

    ret = g_iommu.ops->init();
    if (ret < 0) {
        pr_err("iommu: %s init failed: %d", g_iommu.ops->name, ret);
        return ret;
    }

    g_iommu.enabled = true;
    g_iommu.initialized = true;
    pr_info("iommu: %s initialized", g_iommu.ops->name);
    return 0;
}

void iommu_shutdown(void)
{
    if (g_iommu.ops && g_iommu.ops->shutdown)
        g_iommu.ops->shutdown();
    g_iommu.enabled = false;
}

int iommu_domain_create(uint32_t vm_id)
{
    uint32_t i;
    iommu_domain_t *domain = NULL;
    int ret;

    if (!g_iommu.enabled)
        return -19; /* -ENODEV */

    for (i = 0; i < IOMMU_MAX_DOMAINS; i++) {
        if (!g_iommu.domains[i].active) {
            domain = &g_iommu.domains[i];
            break;
        }
    }

    if (!domain)
        return -12;

    domain->id = g_iommu.next_domain_id++;
    domain->vm_id = vm_id;
    domain->device_count = 0;
    domain->active = true;

    if (g_iommu.ops->domain_create) {
        ret = g_iommu.ops->domain_create(domain);
        if (ret < 0) {
            domain->active = false;
            return ret;
        }
    }

    g_iommu.domain_count++;
    return (int)domain->id;
}

int iommu_domain_destroy(uint32_t domain_id)
{
    uint32_t i;

    for (i = 0; i < IOMMU_MAX_DOMAINS; i++) {
        if (g_iommu.domains[i].active && g_iommu.domains[i].id == domain_id) {
            if (g_iommu.ops->domain_destroy)
                g_iommu.ops->domain_destroy(&g_iommu.domains[i]);
            g_iommu.domains[i].active = false;
            g_iommu.domain_count--;
            return 0;
        }
    }

    return -2; /* -ENOENT */
}

int iommu_map(uint32_t domain_id, uint64_t iova, uint64_t paddr,
              size_t size, uint32_t perm)
{
    uint32_t i;

    if (!g_iommu.enabled || !g_iommu.ops->map)
        return -19;

    for (i = 0; i < IOMMU_MAX_DOMAINS; i++) {
        if (g_iommu.domains[i].active && g_iommu.domains[i].id == domain_id)
            return g_iommu.ops->map(&g_iommu.domains[i], iova, paddr, size, perm);
    }

    return -2;
}

int iommu_unmap(uint32_t domain_id, uint64_t iova, size_t size)
{
    uint32_t i;

    if (!g_iommu.enabled || !g_iommu.ops->unmap)
        return -19;

    for (i = 0; i < IOMMU_MAX_DOMAINS; i++) {
        if (g_iommu.domains[i].active && g_iommu.domains[i].id == domain_id)
            return g_iommu.ops->unmap(&g_iommu.domains[i], iova, size);
    }

    return -2;
}

int iommu_attach_device(uint32_t domain_id, uint16_t bdf)
{
    uint32_t i;

    if (!g_iommu.enabled || !g_iommu.ops->attach_device)
        return -19;

    for (i = 0; i < IOMMU_MAX_DOMAINS; i++) {
        if (g_iommu.domains[i].active && g_iommu.domains[i].id == domain_id) {
            int ret = g_iommu.ops->attach_device(&g_iommu.domains[i], bdf);
            if (ret == 0)
                g_iommu.domains[i].device_count++;
            return ret;
        }
    }

    return -2;
}

int iommu_detach_device(uint32_t domain_id, uint16_t bdf)
{
    uint32_t i;

    if (!g_iommu.enabled || !g_iommu.ops->detach_device)
        return -19;

    for (i = 0; i < IOMMU_MAX_DOMAINS; i++) {
        if (g_iommu.domains[i].active && g_iommu.domains[i].id == domain_id) {
            int ret = g_iommu.ops->detach_device(&g_iommu.domains[i], bdf);
            if (ret == 0 && g_iommu.domains[i].device_count > 0)
                g_iommu.domains[i].device_count--;
            return ret;
        }
    }

    return -2;
}

void iommu_flush_domain(uint32_t domain_id)
{
    uint32_t i;

    if (!g_iommu.enabled || !g_iommu.ops->flush_tlb)
        return;

    for (i = 0; i < IOMMU_MAX_DOMAINS; i++) {
        if (g_iommu.domains[i].active && g_iommu.domains[i].id == domain_id) {
            g_iommu.ops->flush_tlb(&g_iommu.domains[i]);
            return;
        }
    }
}

bool iommu_is_enabled(void)
{
    return g_iommu.enabled;
}

iommu_type_t iommu_get_type(void)
{
    return g_iommu.type;
}
