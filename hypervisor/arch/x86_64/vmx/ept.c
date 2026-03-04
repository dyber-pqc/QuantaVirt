/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - EPT Implementation
 * 
 * Copyright (c) 2024 Dyber, Inc.
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/vcpu_types.h>
#include <quantavirt/vm.h>
#include <quantavirt/debug.h>
#include <asm/x86_64/msr.h>
#include "ept.h"
#include "vmcs_fields.h"

/* Identity-mapped: virtual address == physical address */
#define phys_to_virt(pa)    ((void *)(uintptr_t)(pa))

/* Global EPT capabilities */
static struct {
    bool initialized;
    uint64_t capabilities;
    bool exec_only_supported;
    bool large_pages_2mb;
    bool large_pages_1gb;
    bool ad_supported;
} ept_caps;

/* Read EPT capabilities from MSR */
int ept_init_global(void)
{
    if (ept_caps.initialized)
        return 0;
    
    /* Read IA32_VMX_EPT_VPID_CAP */
    ept_caps.capabilities = rdmsr(MSR_IA32_VMX_EPT_VPID_CAP);
    
    ept_caps.exec_only_supported = !!(ept_caps.capabilities & EPT_CAP_EXEC_ONLY);
    ept_caps.large_pages_2mb = !!(ept_caps.capabilities & EPT_CAP_2MB);
    ept_caps.large_pages_1gb = !!(ept_caps.capabilities & EPT_CAP_1GB);
    ept_caps.ad_supported = !!(ept_caps.capabilities & EPT_CAP_AD);
    
    ept_caps.initialized = true;
    
    pr_info("EPT: Capabilities: exec_only=%d 2MB=%d 1GB=%d A/D=%d\n",
            ept_caps.exec_only_supported, ept_caps.large_pages_2mb,
            ept_caps.large_pages_1gb, ept_caps.ad_supported);
    
    return 0;
}

/* Create EPT context for a VM */
int ept_create_context(struct vm *vm)
{
    struct ept_context *ctx;
    void *pml4;

    ctx = kzalloc(sizeof(*ctx));
    if (!ctx)
        return -ENOMEM;

    /* Allocate PML4 table (zeroed, identity-mapped) */
    pml4 = page_alloc();
    if (!pml4) {
        kfree(ctx);
        return -ENOMEM;
    }

    ctx->pml4_base = pml4;
    ctx->pml4_pa = (uint64_t)pml4;  /* Identity-mapped */
    
    /* Build EPTP */
    ctx->eptp = EPTP_BUILD(ctx->pml4_pa, EPT_MT_WB, 3, ept_caps.ad_supported);
    ctx->ad_enabled = ept_caps.ad_supported;
    ctx->large_pages_2mb = ept_caps.large_pages_2mb;
    ctx->large_pages_1gb = ept_caps.large_pages_1gb;
    
    vm->memory.ept_root = ctx;
    
    pr_debug("EPT: Created context for VM %u, EPTP=0x%016lx\n",
             vm->vmid, ctx->eptp);
    
    return 0;
}

/* Destroy EPT context */
void ept_destroy_context(struct ept_context *ctx)
{
    if (!ctx)
        return;
    
    /* Free all page tables */
    if (ctx->pml4_base) {
        /* TODO: Walk and free all levels */
        page_free(ctx->pml4_base);
    }

    kfree(ctx);
}

/* Map GPA to HPA in EPT */
int ept_map_page(struct ept_context *ctx, uint64_t gpa, uint64_t hpa,
                 uint64_t flags)
{
    uint64_t *pml4, *pdpt, *pd, *pt;
    uint64_t pml4_idx, pdpt_idx, pd_idx, pt_idx;
    void *new_page;

    /* Extract indices */
    pml4_idx = (gpa >> 39) & 0x1FF;
    pdpt_idx = (gpa >> 30) & 0x1FF;
    pd_idx = (gpa >> 21) & 0x1FF;
    pt_idx = (gpa >> 12) & 0x1FF;

    pml4 = (uint64_t *)ctx->pml4_base;

    /* PML4 -> PDPT */
    if (!(pml4[pml4_idx] & EPT_READ)) {
        new_page = page_alloc();
        if (!new_page)
            return -ENOMEM;
        pml4[pml4_idx] = (uint64_t)new_page | EPT_READ | EPT_WRITE | EPT_EXEC;
    }
    pdpt = (uint64_t *)phys_to_virt(pml4[pml4_idx] & ~0xFFFUL);

    /* PDPT -> PD */
    if (!(pdpt[pdpt_idx] & EPT_READ)) {
        new_page = page_alloc();
        if (!new_page)
            return -ENOMEM;
        pdpt[pdpt_idx] = (uint64_t)new_page | EPT_READ | EPT_WRITE | EPT_EXEC;
    }
    pd = (uint64_t *)phys_to_virt(pdpt[pdpt_idx] & ~0xFFFUL);

    /* PD -> PT */
    if (!(pd[pd_idx] & EPT_READ)) {
        new_page = page_alloc();
        if (!new_page)
            return -ENOMEM;
        pd[pd_idx] = (uint64_t)new_page | EPT_READ | EPT_WRITE | EPT_EXEC;
    }
    pt = (uint64_t *)phys_to_virt(pd[pd_idx] & ~0xFFFUL);
    
    /* Map the page */
    pt[pt_idx] = (hpa & ~0xFFFUL) | flags;
    
    return 0;
}

/* Unmap GPA from EPT */
int ept_unmap_page(struct ept_context *ctx, uint64_t gpa)
{
    /* TODO: Implement */
    return -ENOSYS;
}

/* Get HPA for GPA */
int ept_get_mapping(struct ept_context *ctx, uint64_t gpa, uint64_t *hpa)
{
    /* TODO: Implement */
    return -ENOSYS;
}

/* INVEPT - Invalidate EPT mappings */
static inline void __invept(uint64_t type, uint64_t eptp)
{
    struct {
        uint64_t eptp;
        uint64_t reserved;
    } operand = { eptp, 0 };
    
    asm volatile("invept %0, %1"
                 : : "m"(operand), "r"(type)
                 : "cc", "memory");
}

void ept_invept_single(uint64_t eptp)
{
    __invept(INVEPT_SINGLE_CONTEXT, eptp);
}

void ept_invept_all(void)
{
    __invept(INVEPT_ALL_CONTEXTS, 0);
}

/* Handle EPT violation */
int ept_handle_violation(struct vcpu *vcpu)
{
    uint64_t gpa, qual;
    
    gpa = vmcs_read64(VMCS_RO_GUEST_PHYSICAL_ADDRESS);
    qual = vmcs_readl(VMCS_RO_EXIT_QUALIFICATION);

    pr_debug("EPT violation: GPA=0x%lx qual=0x%lx\n", gpa, qual);
    (void)gpa;
    (void)qual;
    
    /* TODO: Handle page fault, allocate backing page */
    
    return -EFAULT;
}

/* Handle EPT misconfiguration */
int ept_handle_misconfig(struct vcpu *vcpu)
{
    uint64_t gpa = vmcs_read64(VMCS_RO_GUEST_PHYSICAL_ADDRESS);
    
    pr_err("EPT misconfiguration at GPA=0x%lx\n", gpa);
    
    return -EFAULT;
}
