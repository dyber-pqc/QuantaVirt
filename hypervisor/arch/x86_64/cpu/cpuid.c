// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - CPUID Emulation
 * File: hypervisor/arch/x86_64/cpu/cpuid.c
 *
 * Handles CPUID instruction virtualization for guest VMs.  When a guest
 * executes CPUID the VM exit handler calls cpuid_emulate() which returns
 * appropriately masked and emulated values.
 *
 * Features:
 *   - Host CPUID leaf probing and caching
 *   - Per-VM CPUID policy for feature masking
 *   - Standard leaves 0x0-0xD
 *   - Extended leaves 0x80000000-0x80000008
 *   - Hypervisor leaves 0x40000000-0x40000005
 *   - Vendor string, brand string, cache topology emulation
 *
 * Reference: Intel 64 and IA-32 Architectures Software Developer's Manual
 *            Volume 2A: Instruction Set Reference, A-L  (CPUID)
 *            AMD64 Architecture Programmer's Manual, Volume 3
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/debug.h>
#include <quantavirt/compiler.h>
#include <asm/x86_64/cpu.h>
#include <asm/x86_64/msr.h>
#include <quantavirt/cpuid_defs.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define MAX_STD_LEAF            0x20
#define MAX_EXT_LEAF            0x20
#define MAX_HV_LEAF             0x10
#define MAX_SUBLEAVES           8

/* QuantaVirt hypervisor CPUID signature */
#define QV_CPUID_SIGNATURE_EBX  0x746E6175  /* "uant" (little-endian "Quan") */
#define QV_CPUID_SIGNATURE_ECX  0x72695661  /* "aVir"                        */
#define QV_CPUID_SIGNATURE_EDX  0x00000074  /* "t\0\0\0"                     */
#define QV_MAX_HV_LEAF          0x40000005

/* CPUID topology leaf identifiers */
#define CPUID_TOPOLOGY_LEAF     0x0B
#define CPUID_V2_TOPOLOGY_LEAF  0x1F

/* ===========================================================================
 * Cached CPUID Leaf Entry
 * ===========================================================================
 */

typedef struct {
    uint32_t    eax;
    uint32_t    ebx;
    uint32_t    ecx;
    uint32_t    edx;
    bool        valid;
} cpuid_leaf_t;

typedef struct {
    cpuid_leaf_t subleaves[MAX_SUBLEAVES];
    uint32_t     nr_subleaves;
} cpuid_leaf_entry_t;

/* ===========================================================================
 * Host CPUID Cache
 * ===========================================================================
 */

typedef struct {
    cpuid_leaf_entry_t std_leaves[MAX_STD_LEAF];
    cpuid_leaf_entry_t ext_leaves[MAX_EXT_LEAF];
    uint32_t           max_std_leaf;
    uint32_t           max_ext_leaf;
    cpu_vendor_t       vendor;
    bool               initialized;
} host_cpuid_cache_t;

static host_cpuid_cache_t g_host_cpuid;

/* ===========================================================================
 * Per-VM CPUID Policy
 * ===========================================================================
 */

typedef struct {
    /* Feature masks: bits set to 1 are exposed to the guest */
    uint32_t    mask_01_ecx;
    uint32_t    mask_01_edx;
    uint32_t    mask_07_ebx;
    uint32_t    mask_07_ecx;
    uint32_t    mask_07_edx;
    uint32_t    mask_ext01_ecx;
    uint32_t    mask_ext01_edx;

    /* Override values: if override bit set, use override value */
    uint32_t    override_01_ecx;
    uint32_t    override_01_edx;

    /* Topology overrides */
    uint32_t    threads_per_core;
    uint32_t    cores_per_package;
    uint32_t    max_vcpus;

    /* XSAVE component mask */
    uint64_t    xsave_mask;

    bool        hide_vmx;
    bool        hide_svm;
    bool        expose_hypervisor;
    bool        initialized;
} cpuid_policy_t;

/* Default global policy (used when no per-VM policy is set) */
static cpuid_policy_t g_default_policy;

/* ===========================================================================
 * Forward Declarations
 * ===========================================================================
 */

static void cpuid_cache_std_leaves(void);
static void cpuid_cache_ext_leaves(void);
static void cpuid_init_default_policy(void);
static void cpuid_emulate_vendor(const cpuid_policy_t *policy,
                                 uint32_t *eax, uint32_t *ebx,
                                 uint32_t *ecx, uint32_t *edx);
static void cpuid_emulate_features(const cpuid_policy_t *policy,
                                   uint32_t *eax, uint32_t *ebx,
                                   uint32_t *ecx, uint32_t *edx);
static void cpuid_emulate_cache_tlb(uint32_t *eax, uint32_t *ebx,
                                    uint32_t *ecx, uint32_t *edx);
static void cpuid_emulate_cache_params(uint32_t subleaf,
                                       uint32_t *eax, uint32_t *ebx,
                                       uint32_t *ecx, uint32_t *edx);
static void cpuid_emulate_thermal_power(uint32_t *eax, uint32_t *ebx,
                                        uint32_t *ecx, uint32_t *edx);
static void cpuid_emulate_struct_ext(const cpuid_policy_t *policy,
                                     uint32_t subleaf,
                                     uint32_t *eax, uint32_t *ebx,
                                     uint32_t *ecx, uint32_t *edx);
static void cpuid_emulate_xsave(const cpuid_policy_t *policy,
                                uint32_t subleaf,
                                uint32_t *eax, uint32_t *ebx,
                                uint32_t *ecx, uint32_t *edx);
static void cpuid_emulate_topology(const cpuid_policy_t *policy,
                                   uint32_t subleaf,
                                   uint32_t *eax, uint32_t *ebx,
                                   uint32_t *ecx, uint32_t *edx);
static void cpuid_emulate_hv_leaves(uint32_t leaf,
                                    uint32_t *eax, uint32_t *ebx,
                                    uint32_t *ecx, uint32_t *edx);
static void cpuid_emulate_ext_features(const cpuid_policy_t *policy,
                                       uint32_t *eax, uint32_t *ebx,
                                       uint32_t *ecx, uint32_t *edx);
static void cpuid_emulate_brand_string(uint32_t leaf,
                                       uint32_t *eax, uint32_t *ebx,
                                       uint32_t *ecx, uint32_t *edx);
static void cpuid_emulate_addr_size(uint32_t *eax, uint32_t *ebx,
                                    uint32_t *ecx, uint32_t *edx);

/* ===========================================================================
 * Host CPUID Caching
 * ===========================================================================
 */

/**
 * cpuid_cache_std_leaves - Probe and cache standard CPUID leaves
 *
 * Reads leaves 0x0 through max_std_leaf from hardware and stores
 * the results in the global host cache.
 */
static void cpuid_cache_std_leaves(void)
{
    cpuid_regs_t regs;
    uint32_t leaf, sub;
    uint32_t max_leaf;

    /* Leaf 0: vendor string and max standard leaf */
    cpuid(0, 0, &regs);
    max_leaf = regs.eax;
    if (max_leaf >= MAX_STD_LEAF)
        max_leaf = MAX_STD_LEAF - 1;
    g_host_cpuid.max_std_leaf = max_leaf;

    /* Detect vendor */
    if (regs.ebx == 0x756E6547 && regs.edx == 0x49656E69 &&
        regs.ecx == 0x6C65746E) {
        g_host_cpuid.vendor = CPU_VENDOR_INTEL;
    } else if (regs.ebx == 0x68747541 && regs.edx == 0x69746E65 &&
               regs.ecx == 0x444D4163) {
        g_host_cpuid.vendor = CPU_VENDOR_AMD;
    } else {
        g_host_cpuid.vendor = CPU_VENDOR_OTHER;
    }

    /* Cache all standard leaves */
    for (leaf = 0; leaf <= max_leaf; leaf++) {
        cpuid_leaf_entry_t *entry = &g_host_cpuid.std_leaves[leaf];

        /* Leaves with subleaves */
        if (leaf == 0x04 || leaf == 0x07 || leaf == 0x0B ||
            leaf == 0x0D || leaf == 0x1F) {
            entry->nr_subleaves = 0;
            for (sub = 0; sub < MAX_SUBLEAVES; sub++) {
                cpuid(leaf, sub, &regs);

                /* Leaf 4: cache info, terminate when type == 0 */
                if (leaf == 0x04 && (regs.eax & 0x1F) == 0 && sub > 0)
                    break;

                /* Leaf 0xB/0x1F: topology, terminate when level_type == 0 */
                if ((leaf == 0x0B || leaf == 0x1F) &&
                    ((regs.ecx >> 8) & 0xFF) == 0 && sub > 0)
                    break;

                entry->subleaves[sub].eax   = regs.eax;
                entry->subleaves[sub].ebx   = regs.ebx;
                entry->subleaves[sub].ecx   = regs.ecx;
                entry->subleaves[sub].edx   = regs.edx;
                entry->subleaves[sub].valid  = true;
                entry->nr_subleaves = sub + 1;
            }
        } else {
            cpuid(leaf, 0, &regs);
            entry->subleaves[0].eax   = regs.eax;
            entry->subleaves[0].ebx   = regs.ebx;
            entry->subleaves[0].ecx   = regs.ecx;
            entry->subleaves[0].edx   = regs.edx;
            entry->subleaves[0].valid  = true;
            entry->nr_subleaves = 1;
        }
    }
}

/**
 * cpuid_cache_ext_leaves - Probe and cache extended CPUID leaves
 *
 * Reads leaves 0x80000000 through max_ext_leaf from hardware.
 */
static void cpuid_cache_ext_leaves(void)
{
    cpuid_regs_t regs;
    uint32_t leaf;
    uint32_t max_leaf;

    cpuid(0x80000000, 0, &regs);
    max_leaf = regs.eax;
    if (max_leaf < 0x80000000)
        max_leaf = 0x80000000;
    if ((max_leaf - 0x80000000) >= MAX_EXT_LEAF)
        max_leaf = 0x80000000 + MAX_EXT_LEAF - 1;
    g_host_cpuid.max_ext_leaf = max_leaf;

    for (leaf = 0x80000000; leaf <= max_leaf; leaf++) {
        uint32_t idx = leaf - 0x80000000;
        cpuid_leaf_entry_t *entry = &g_host_cpuid.ext_leaves[idx];

        cpuid(leaf, 0, &regs);
        entry->subleaves[0].eax   = regs.eax;
        entry->subleaves[0].ebx   = regs.ebx;
        entry->subleaves[0].ecx   = regs.ecx;
        entry->subleaves[0].edx   = regs.edx;
        entry->subleaves[0].valid  = true;
        entry->nr_subleaves = 1;
    }
}

/* ===========================================================================
 * Default Policy
 * ===========================================================================
 */

/**
 * cpuid_init_default_policy - Initialize the default CPUID feature policy
 *
 * The default policy passes through most host features but hides
 * virtualization-related bits (VMX/SVM) and sets the hypervisor-present
 * bit to indicate to the guest that it runs under a hypervisor.
 */
static void cpuid_init_default_policy(void)
{
    cpuid_policy_t *p = &g_default_policy;

    memset(p, 0, sizeof(*p));

    /* Start with all host features exposed */
    if (g_host_cpuid.std_leaves[1].subleaves[0].valid) {
        p->mask_01_ecx = g_host_cpuid.std_leaves[1].subleaves[0].ecx;
        p->mask_01_edx = g_host_cpuid.std_leaves[1].subleaves[0].edx;
    }

    if (g_host_cpuid.max_std_leaf >= 0x07 &&
        g_host_cpuid.std_leaves[7].subleaves[0].valid) {
        p->mask_07_ebx = g_host_cpuid.std_leaves[7].subleaves[0].ebx;
        p->mask_07_ecx = g_host_cpuid.std_leaves[7].subleaves[0].ecx;
        p->mask_07_edx = g_host_cpuid.std_leaves[7].subleaves[0].edx;
    }

    if (g_host_cpuid.max_ext_leaf >= 0x80000001 &&
        g_host_cpuid.ext_leaves[1].subleaves[0].valid) {
        p->mask_ext01_ecx = g_host_cpuid.ext_leaves[1].subleaves[0].ecx;
        p->mask_ext01_edx = g_host_cpuid.ext_leaves[1].subleaves[0].edx;
    }

    /* Hide VMX and SVM from guests by default */
    p->mask_01_ecx &= ~CPUID_01_ECX_VMX;
    p->hide_vmx = true;
    p->hide_svm = true;

    /* Hide MONITOR/MWAIT - not emulated */
    p->mask_01_ecx &= ~CPUID_01_ECX_MONITOR;

    /* Force hypervisor-present bit */
    p->override_01_ecx = CPUID_01_ECX_HYPERVISOR;
    p->expose_hypervisor = true;

    /* Default topology: 1 thread/core, 1 core/package */
    p->threads_per_core  = 1;
    p->cores_per_package = 1;
    p->max_vcpus         = 1;

    /* Default XSAVE: allow x87 + SSE + AVX */
    p->xsave_mask = 0x07;

    p->initialized = true;
}

/* ===========================================================================
 * CPUID Leaf Emulation Helpers
 * ===========================================================================
 */

/**
 * cpuid_emulate_vendor - Emulate leaf 0x0 (vendor ID and max leaf)
 */
static void cpuid_emulate_vendor(const cpuid_policy_t *policy __unused,
                                 uint32_t *eax, uint32_t *ebx,
                                 uint32_t *ecx, uint32_t *edx)
{
    cpuid_leaf_t *leaf = &g_host_cpuid.std_leaves[0].subleaves[0];

    *eax = g_host_cpuid.max_std_leaf;
    *ebx = leaf->ebx;
    *ecx = leaf->ecx;
    *edx = leaf->edx;
}

/**
 * cpuid_emulate_features - Emulate leaf 0x1 (feature information)
 */
static void cpuid_emulate_features(const cpuid_policy_t *policy,
                                   uint32_t *eax, uint32_t *ebx,
                                   uint32_t *ecx, uint32_t *edx)
{
    cpuid_leaf_t *leaf = &g_host_cpuid.std_leaves[1].subleaves[0];

    if (!leaf->valid) {
        *eax = *ebx = *ecx = *edx = 0;
        return;
    }

    /* EAX: version info (family/model/stepping) - pass through */
    *eax = leaf->eax;

    /* EBX: brand index, CLFLUSH size, max APIC IDs, initial APIC ID */
    *ebx = leaf->ebx;

    /* Adjust max logical processors in EBX[23:16] */
    *ebx = (*ebx & 0xFF00FFFF) | ((policy->max_vcpus & 0xFF) << 16);

    /* ECX: feature flags with policy masking */
    *ecx = leaf->ecx & policy->mask_01_ecx;
    *ecx |= policy->override_01_ecx;

    /* EDX: feature flags with policy masking */
    *edx = leaf->edx & policy->mask_01_edx;
}

/**
 * cpuid_emulate_cache_tlb - Emulate leaf 0x2 (cache and TLB info)
 */
static void cpuid_emulate_cache_tlb(uint32_t *eax, uint32_t *ebx,
                                    uint32_t *ecx, uint32_t *edx)
{
    cpuid_leaf_t *leaf = &g_host_cpuid.std_leaves[2].subleaves[0];

    if (!leaf->valid) {
        *eax = 0x00000001;  /* 1 call needed */
        *ebx = *ecx = *edx = 0;
        return;
    }

    *eax = leaf->eax;
    *ebx = leaf->ebx;
    *ecx = leaf->ecx;
    *edx = leaf->edx;
}

/**
 * cpuid_emulate_cache_params - Emulate leaf 0x4 (deterministic cache params)
 */
static void cpuid_emulate_cache_params(uint32_t subleaf,
                                       uint32_t *eax, uint32_t *ebx,
                                       uint32_t *ecx, uint32_t *edx)
{
    cpuid_leaf_entry_t *entry = &g_host_cpuid.std_leaves[4];

    if (subleaf < entry->nr_subleaves && entry->subleaves[subleaf].valid) {
        *eax = entry->subleaves[subleaf].eax;
        *ebx = entry->subleaves[subleaf].ebx;
        *ecx = entry->subleaves[subleaf].ecx;
        *edx = entry->subleaves[subleaf].edx;
    } else {
        /* Signal end of cache descriptors */
        *eax = *ebx = *ecx = *edx = 0;
    }
}

/**
 * cpuid_emulate_thermal_power - Emulate leaf 0x6 (thermal and power)
 */
static void cpuid_emulate_thermal_power(uint32_t *eax, uint32_t *ebx,
                                        uint32_t *ecx, uint32_t *edx)
{
    /* Hide most thermal/power features from guests */
    *eax = 0;
    *ebx = 0;
    *ecx = 0;
    *edx = 0;
}

/**
 * cpuid_emulate_struct_ext - Emulate leaf 0x7 (structured extended features)
 */
static void cpuid_emulate_struct_ext(const cpuid_policy_t *policy,
                                     uint32_t subleaf,
                                     uint32_t *eax, uint32_t *ebx,
                                     uint32_t *ecx, uint32_t *edx)
{
    cpuid_leaf_entry_t *entry = &g_host_cpuid.std_leaves[7];

    if (subleaf == 0 && entry->nr_subleaves > 0 &&
        entry->subleaves[0].valid) {
        *eax = entry->subleaves[0].eax;
        *ebx = entry->subleaves[0].ebx & policy->mask_07_ebx;
        *ecx = entry->subleaves[0].ecx & policy->mask_07_ecx;
        *edx = entry->subleaves[0].edx & policy->mask_07_edx;
    } else if (subleaf < entry->nr_subleaves &&
               entry->subleaves[subleaf].valid) {
        *eax = entry->subleaves[subleaf].eax;
        *ebx = entry->subleaves[subleaf].ebx;
        *ecx = entry->subleaves[subleaf].ecx;
        *edx = entry->subleaves[subleaf].edx;
    } else {
        *eax = *ebx = *ecx = *edx = 0;
    }
}

/**
 * cpuid_emulate_xsave - Emulate leaf 0xD (XSAVE enumeration)
 */
static void cpuid_emulate_xsave(const cpuid_policy_t *policy,
                                uint32_t subleaf,
                                uint32_t *eax, uint32_t *ebx,
                                uint32_t *ecx, uint32_t *edx)
{
    cpuid_leaf_entry_t *entry = &g_host_cpuid.std_leaves[0x0D];

    if (entry->nr_subleaves == 0 || !entry->subleaves[0].valid) {
        *eax = *ebx = *ecx = *edx = 0;
        return;
    }

    if (subleaf == 0) {
        /* Subleaf 0: supported XSAVE components (XCR0) */
        uint64_t host_mask = ((uint64_t)entry->subleaves[0].edx << 32) |
                             entry->subleaves[0].eax;
        uint64_t guest_mask = host_mask & policy->xsave_mask;

        *eax = (uint32_t)(guest_mask);
        *edx = (uint32_t)(guest_mask >> 32);

        /* EBX: max size for enabled components, ECX: max for all */
        *ebx = entry->subleaves[0].ebx;
        *ecx = entry->subleaves[0].ecx;
    } else if (subleaf == 1) {
        /* Subleaf 1: XSAVE features (XSAVEOPT, XSAVEC, XSAVES, etc.) */
        if (entry->nr_subleaves > 1 && entry->subleaves[1].valid) {
            *eax = entry->subleaves[1].eax;
            *ebx = entry->subleaves[1].ebx;
            *ecx = entry->subleaves[1].ecx;
            *edx = entry->subleaves[1].edx;
        } else {
            *eax = *ebx = *ecx = *edx = 0;
        }
    } else if (subleaf < entry->nr_subleaves &&
               entry->subleaves[subleaf].valid) {
        /* Subleaf 2+: individual component sizes and offsets */
        uint64_t component_bit = (uint64_t)1 << subleaf;
        if (policy->xsave_mask & component_bit) {
            *eax = entry->subleaves[subleaf].eax;  /* Size */
            *ebx = entry->subleaves[subleaf].ebx;  /* Offset */
            *ecx = entry->subleaves[subleaf].ecx;
            *edx = entry->subleaves[subleaf].edx;
        } else {
            *eax = *ebx = *ecx = *edx = 0;
        }
    } else {
        *eax = *ebx = *ecx = *edx = 0;
    }
}

/**
 * cpuid_emulate_topology - Emulate leaf 0xB (extended topology enumeration)
 */
static void cpuid_emulate_topology(const cpuid_policy_t *policy,
                                   uint32_t subleaf,
                                   uint32_t *eax, uint32_t *ebx,
                                   uint32_t *ecx, uint32_t *edx)
{
    /*
     * Topology levels:
     *   subleaf 0 = SMT level  (thread within core)
     *   subleaf 1 = Core level (core within package)
     *   subleaf 2 = end (level_type = 0)
     */
    switch (subleaf) {
    case 0: /* SMT level */
        /* EAX[4:0]: bits to shift right for next level ID */
        if (policy->threads_per_core > 1)
            *eax = 1;  /* 1 bit for 2 threads */
        else
            *eax = 0;
        /* EBX[15:0]: number of logical processors at this level */
        *ebx = policy->threads_per_core & 0xFFFF;
        /* ECX[15:8]: level type = 1 (SMT), ECX[7:0]: level number */
        *ecx = (1 << 8) | (subleaf & 0xFF);
        /* EDX: x2APIC ID of current logical processor */
        *edx = 0;
        break;

    case 1: /* Core level */
        {
            uint32_t total = policy->threads_per_core *
                             policy->cores_per_package;
            /* Bits to shift: enough to encode all logical CPUs */
            uint32_t shift = 0;
            uint32_t temp = total - 1;
            while (temp > 0) {
                shift++;
                temp >>= 1;
            }
            *eax = shift;
            *ebx = total & 0xFFFF;
            /* ECX[15:8]: level type = 2 (Core) */
            *ecx = (2 << 8) | (subleaf & 0xFF);
            *edx = 0;
        }
        break;

    default:
        /* Invalid level: signal end of enumeration */
        *eax = 0;
        *ebx = 0;
        *ecx = subleaf & 0xFF;  /* level number, type = 0 (invalid) */
        *edx = 0;
        break;
    }
}

/**
 * cpuid_emulate_hv_leaves - Emulate hypervisor information leaves
 */
static void cpuid_emulate_hv_leaves(uint32_t leaf,
                                    uint32_t *eax, uint32_t *ebx,
                                    uint32_t *ecx, uint32_t *edx)
{
    switch (leaf) {
    case 0x40000000:
        /* Hypervisor vendor leaf */
        *eax = QV_MAX_HV_LEAF;
        *ebx = QV_CPUID_SIGNATURE_EBX;
        *ecx = QV_CPUID_SIGNATURE_ECX;
        *edx = QV_CPUID_SIGNATURE_EDX;
        break;

    case 0x40000001:
        /* Hypervisor interface ID */
        *eax = 0x31237648;  /* "Hv#1" - Hyper-V compatible interface */
        *ebx = *ecx = *edx = 0;
        break;

    case 0x40000002:
        /* Hypervisor version: major.minor.build */
        *eax = 0x00010000;  /* Version 1.0 */
        *ebx = 0x00000001;  /* Build 1 */
        *ecx = 0;
        *edx = 0;
        break;

    case 0x40000003:
        /* Hypervisor feature identification */
        *eax = BIT(0);     /* VP runtime MSR available */
        *ebx = 0;
        *ecx = 0;
        *edx = 0;
        break;

    case 0x40000004:
        /* Implementation recommendations */
        *eax = BIT(0);     /* Hypercall for address space switches */
        *ebx = 0;
        *ecx = 0;
        *edx = 0;
        break;

    case 0x40000005:
        /* Hypervisor implementation limits */
        *eax = 256;        /* Max virtual processors */
        *ebx = 64;         /* Max logical processors */
        *ecx = 0;
        *edx = 0;
        break;

    default:
        *eax = *ebx = *ecx = *edx = 0;
        break;
    }
}

/**
 * cpuid_emulate_ext_features - Emulate leaf 0x80000001 (extended features)
 */
static void cpuid_emulate_ext_features(const cpuid_policy_t *policy,
                                       uint32_t *eax, uint32_t *ebx,
                                       uint32_t *ecx, uint32_t *edx)
{
    cpuid_leaf_t *leaf = &g_host_cpuid.ext_leaves[1].subleaves[0];

    if (!leaf->valid) {
        *eax = *ebx = *ecx = *edx = 0;
        return;
    }

    *eax = leaf->eax;
    *ebx = leaf->ebx;
    *ecx = leaf->ecx & policy->mask_ext01_ecx;
    *edx = leaf->edx & policy->mask_ext01_edx;

    /* Hide SVM if policy says so */
    if (policy->hide_svm) {
        *ecx &= ~BIT(2);  /* SVM bit in 80000001.ECX */
    }
}

/**
 * cpuid_emulate_brand_string - Emulate leaves 0x80000002-0x80000004
 */
static void cpuid_emulate_brand_string(uint32_t leaf,
                                       uint32_t *eax, uint32_t *ebx,
                                       uint32_t *ecx, uint32_t *edx)
{
    uint32_t idx = leaf - 0x80000000;

    if (idx < MAX_EXT_LEAF && g_host_cpuid.ext_leaves[idx].subleaves[0].valid) {
        cpuid_leaf_t *l = &g_host_cpuid.ext_leaves[idx].subleaves[0];
        *eax = l->eax;
        *ebx = l->ebx;
        *ecx = l->ecx;
        *edx = l->edx;
    } else {
        *eax = *ebx = *ecx = *edx = 0;
    }
}

/**
 * cpuid_emulate_addr_size - Emulate leaf 0x80000008 (address sizes)
 */
static void cpuid_emulate_addr_size(uint32_t *eax, uint32_t *ebx,
                                    uint32_t *ecx, uint32_t *edx)
{
    uint32_t idx = 0x80000008 - 0x80000000;

    if (idx < MAX_EXT_LEAF && g_host_cpuid.ext_leaves[idx].subleaves[0].valid) {
        cpuid_leaf_t *leaf = &g_host_cpuid.ext_leaves[idx].subleaves[0];
        *eax = leaf->eax;
        *ebx = leaf->ebx;
        *ecx = leaf->ecx;
        *edx = leaf->edx;
    } else {
        /* Conservative defaults: 48-bit phys, 48-bit virt */
        *eax = (48 << 8) | 39;
        *ebx = 0;
        *ecx = 0;
        *edx = 0;
    }
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

/**
 * cpuid_init - Probe host CPUID and initialize emulation
 *
 * Must be called once during hypervisor boot on the BSP.
 * Caches all host CPUID leaves and sets up the default policy.
 *
 * @return 0 on success
 */
int cpuid_init(void)
{
    if (g_host_cpuid.initialized) {
        pr_warn("cpuid: already initialized\n");
        return 0;
    }

    memset(&g_host_cpuid, 0, sizeof(g_host_cpuid));

    pr_info("cpuid: probing host CPUID leaves...\n");

    cpuid_cache_std_leaves();
    cpuid_cache_ext_leaves();

    pr_info("cpuid: host vendor=%s max_std=0x%x max_ext=0x%x\n",
            g_host_cpuid.vendor == CPU_VENDOR_INTEL ? "Intel" :
            g_host_cpuid.vendor == CPU_VENDOR_AMD   ? "AMD"   : "Other",
            g_host_cpuid.max_std_leaf,
            g_host_cpuid.max_ext_leaf);

    cpuid_init_default_policy();

    g_host_cpuid.initialized = true;

    pr_info("cpuid: initialization complete\n");
    return 0;
}

/**
 * cpuid_emulate - Handle a guest CPUID VM exit
 * @leaf:    EAX input (CPUID leaf)
 * @subleaf: ECX input (CPUID subleaf)
 * @eax:     Output EAX
 * @ebx:     Output EBX
 * @ecx:     Output ECX
 * @edx:     Output EDX
 *
 * Called from the VM exit handler when the guest executes CPUID.
 * Returns emulated values based on the default policy.
 */
void cpuid_emulate(uint32_t leaf, uint32_t subleaf,
                   uint32_t *eax, uint32_t *ebx,
                   uint32_t *ecx, uint32_t *edx)
{
    const cpuid_policy_t *policy = &g_default_policy;

    BUG_ON(!g_host_cpuid.initialized);

    /* Hypervisor leaves */
    if (leaf >= 0x40000000 && leaf <= 0x400000FF) {
        cpuid_emulate_hv_leaves(leaf, eax, ebx, ecx, edx);
        return;
    }

    /* Extended leaves */
    if (leaf >= 0x80000000) {
        if (leaf > g_host_cpuid.max_ext_leaf) {
            *eax = *ebx = *ecx = *edx = 0;
            return;
        }

        switch (leaf) {
        case 0x80000000:
            *eax = g_host_cpuid.max_ext_leaf;
            *ebx = g_host_cpuid.ext_leaves[0].subleaves[0].ebx;
            *ecx = g_host_cpuid.ext_leaves[0].subleaves[0].ecx;
            *edx = g_host_cpuid.ext_leaves[0].subleaves[0].edx;
            break;
        case 0x80000001:
            cpuid_emulate_ext_features(policy, eax, ebx, ecx, edx);
            break;
        case 0x80000002:
        case 0x80000003:
        case 0x80000004:
            cpuid_emulate_brand_string(leaf, eax, ebx, ecx, edx);
            break;
        case 0x80000005:
        case 0x80000006:
        case 0x80000007:
            /* Pass through cache and APM info */
            cpuid_emulate_brand_string(leaf, eax, ebx, ecx, edx);
            break;
        case 0x80000008:
            cpuid_emulate_addr_size(eax, ebx, ecx, edx);
            break;
        default:
            cpuid_emulate_brand_string(leaf, eax, ebx, ecx, edx);
            break;
        }
        return;
    }

    /* Standard leaves */
    if (leaf > g_host_cpuid.max_std_leaf) {
        *eax = *ebx = *ecx = *edx = 0;
        return;
    }

    switch (leaf) {
    case 0x00:
        cpuid_emulate_vendor(policy, eax, ebx, ecx, edx);
        break;
    case 0x01:
        cpuid_emulate_features(policy, eax, ebx, ecx, edx);
        break;
    case 0x02:
        cpuid_emulate_cache_tlb(eax, ebx, ecx, edx);
        break;
    case 0x04:
        cpuid_emulate_cache_params(subleaf, eax, ebx, ecx, edx);
        break;
    case 0x05:
        /* MONITOR/MWAIT: return zeroes (not emulated) */
        *eax = *ebx = *ecx = *edx = 0;
        break;
    case 0x06:
        cpuid_emulate_thermal_power(eax, ebx, ecx, edx);
        break;
    case 0x07:
        cpuid_emulate_struct_ext(policy, subleaf, eax, ebx, ecx, edx);
        break;
    case 0x0B:
        cpuid_emulate_topology(policy, subleaf, eax, ebx, ecx, edx);
        break;
    case 0x0D:
        cpuid_emulate_xsave(policy, subleaf, eax, ebx, ecx, edx);
        break;
    default:
        /* Pass through unhandled leaves from cache */
        if (leaf < MAX_STD_LEAF &&
            g_host_cpuid.std_leaves[leaf].subleaves[0].valid) {
            cpuid_leaf_t *l = &g_host_cpuid.std_leaves[leaf].subleaves[0];
            *eax = l->eax;
            *ebx = l->ebx;
            *ecx = l->ecx;
            *edx = l->edx;
        } else {
            *eax = *ebx = *ecx = *edx = 0;
        }
        break;
    }
}

/**
 * cpuid_policy_alloc - Allocate a new per-VM CPUID policy
 *
 * @return Pointer to policy, or NULL on failure
 */
cpuid_policy_t *cpuid_policy_alloc(void)
{
    cpuid_policy_t *policy;

    policy = (cpuid_policy_t *)kzalloc(sizeof(cpuid_policy_t));
    if (!policy)
        return NULL;

    /* Initialize from default policy */
    memcpy(policy, &g_default_policy, sizeof(cpuid_policy_t));
    return policy;
}

/**
 * cpuid_policy_free - Free a per-VM CPUID policy
 * @policy: Policy to free (NULL-safe)
 */
void cpuid_policy_free(cpuid_policy_t *policy)
{
    kfree(policy);
}

/**
 * cpuid_policy_set_topology - Configure virtual topology in policy
 * @policy:            Target policy
 * @threads_per_core:  Threads per virtual core
 * @cores_per_package: Cores per virtual package
 * @max_vcpus:         Total vCPUs exposed
 *
 * @return 0 on success, -EINVAL on invalid arguments
 */
int cpuid_policy_set_topology(cpuid_policy_t *policy,
                              uint32_t threads_per_core,
                              uint32_t cores_per_package,
                              uint32_t max_vcpus)
{
    if (!policy || threads_per_core == 0 || cores_per_package == 0)
        return -EINVAL;

    policy->threads_per_core  = threads_per_core;
    policy->cores_per_package = cores_per_package;
    policy->max_vcpus         = max_vcpus;

    return 0;
}

/**
 * cpuid_guest_has_feature - Check if a feature is exposed in default policy
 * @leaf: CPUID leaf number
 * @reg:  Register index (0=EAX, 1=EBX, 2=ECX, 3=EDX)
 * @bit:  Bit mask for the feature
 *
 * @return true if the feature is exposed to guests
 */
bool cpuid_guest_has_feature(uint32_t leaf, int reg, uint32_t bit)
{
    const cpuid_policy_t *p = &g_default_policy;

    if (leaf == 0x01) {
        if (reg == 2)  /* ECX */
            return (p->mask_01_ecx & bit) != 0;
        if (reg == 3)  /* EDX */
            return (p->mask_01_edx & bit) != 0;
    } else if (leaf == 0x07) {
        if (reg == 1)  /* EBX */
            return (p->mask_07_ebx & bit) != 0;
    }

    return false;
}

/**
 * cpuid_guest_set_feature - Enable or disable a feature in default policy
 * @leaf:   CPUID leaf number
 * @reg:    Register index (0=EAX, 1=EBX, 2=ECX, 3=EDX)
 * @bit:    Bit mask for the feature
 * @enable: true to expose, false to hide
 */
void cpuid_guest_set_feature(uint32_t leaf, int reg,
                             uint32_t bit, bool enable)
{
    cpuid_policy_t *p = &g_default_policy;

    if (leaf == 0x01) {
        if (reg == 2) {
            if (enable)
                p->mask_01_ecx |= bit;
            else
                p->mask_01_ecx &= ~bit;
        } else if (reg == 3) {
            if (enable)
                p->mask_01_edx |= bit;
            else
                p->mask_01_edx &= ~bit;
        }
    } else if (leaf == 0x07 && reg == 1) {
        if (enable)
            p->mask_07_ebx |= bit;
        else
            p->mask_07_ebx &= ~bit;
    }
}

/**
 * cpuid_get_host_vendor - Return the detected host CPU vendor
 */
cpu_vendor_t cpuid_get_host_vendor(void)
{
    return g_host_cpuid.vendor;
}
