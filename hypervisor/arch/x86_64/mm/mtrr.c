// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
/*
 * QuantaVirt Hypervisor - Memory Type Range Registers (MTRR)
 *
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Reads, configures, and manages x86 Memory Type Range Registers. MTRRs
 * define the cacheability attributes for physical memory ranges and are
 * critical for correct interaction between CPU caches and devices (especially
 * MMIO regions like PCI BARs and the Local APIC).
 *
 * This module handles:
 *   - Fixed MTRRs (covering 0-1MB in fine-grained 4K/16K/64K blocks)
 *   - Variable MTRRs (configurable base/mask pairs for arbitrary ranges)
 *   - Save/restore for suspend/resume and VM transitions
 *   - Memory type lookup for a given physical address
 *
 * Reference: Intel SDM Volume 3A, Section 12.11 - Memory Type Range Registers
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/compiler.h>
#include <quantavirt/debug.h>
#include <quantavirt/mm.h>
#include <asm/x86_64/cpu.h>
#include <asm/x86_64/msr.h>
#include <asm/x86_64/page.h>

/* ===========================================================================
 * MTRR Memory Types
 * =========================================================================== */

#define MTRR_TYPE_UC            0   /* Uncacheable */
#define MTRR_TYPE_WC            1   /* Write-Combining */
#define MTRR_TYPE_WT            4   /* Write-Through */
#define MTRR_TYPE_WP            5   /* Write-Protect */
#define MTRR_TYPE_WB            6   /* Write-Back */
#define MTRR_TYPE_INVALID       0xFF

/* ===========================================================================
 * MTRR MSR Definitions
 * =========================================================================== */

/* IA32_MTRRCAP bits */
#define MTRRCAP_VCNT_MASK       0xFF        /* Number of variable ranges */
#define MTRRCAP_FIX             (1ULL << 8) /* Fixed-range MTRRs supported */
#define MTRRCAP_WC              (1ULL << 10) /* Write-combining supported */
#define MTRRCAP_SMRR            (1ULL << 11) /* SMRR supported */

/* IA32_MTRR_DEF_TYPE bits */
#define MTRR_DEF_TYPE_MASK      0xFF
#define MTRR_DEF_TYPE_FE        (1ULL << 10)  /* Fixed MTRR enable */
#define MTRR_DEF_TYPE_E         (1ULL << 11)  /* MTRR enable */

/* Variable MTRR MSRs */
#define MSR_MTRR_PHYSBASE(n)    (MSR_IA32_MTRR_PHYSBASE0 + 2 * (n))
#define MSR_MTRR_PHYSMASK(n)    (MSR_IA32_MTRR_PHYSMASK0 + 2 * (n))

/* Fixed MTRR MSRs */
#define MSR_MTRR_FIX64K_00000  0x00000250
#define MSR_MTRR_FIX16K_80000  0x00000258
#define MSR_MTRR_FIX16K_A0000  0x00000259
#define MSR_MTRR_FIX4K_C0000   0x00000268
#define MSR_MTRR_FIX4K_C8000   0x00000269
#define MSR_MTRR_FIX4K_D0000   0x0000026A
#define MSR_MTRR_FIX4K_D8000   0x0000026B
#define MSR_MTRR_FIX4K_E0000   0x0000026C
#define MSR_MTRR_FIX4K_E8000   0x0000026D
#define MSR_MTRR_FIX4K_F0000   0x0000026E
#define MSR_MTRR_FIX4K_F8000   0x0000026F

/* Maximum variable MTRR ranges supported */
#define MTRR_MAX_VARIABLE       16

/* ===========================================================================
 * MTRR Structures
 * =========================================================================== */

typedef struct {
    uint64_t    base;       /* Base address (bits 12+) */
    uint64_t    mask;       /* Mask (bits 12+) */
    uint8_t     type;       /* Memory type (MTRR_TYPE_*) */
    bool        valid;      /* Mask valid bit set */
} mtrr_variable_t;

typedef struct {
    /* Capability */
    uint64_t    cap;
    uint32_t    vcnt;           /* Number of variable ranges */
    bool        fix_supported;  /* Fixed MTRRs supported */
    bool        wc_supported;   /* Write-combining supported */

    /* Default type */
    uint64_t    def_type_msr;
    uint8_t     def_type;
    bool        enabled;
    bool        fix_enabled;

    /* Variable ranges */
    mtrr_variable_t var[MTRR_MAX_VARIABLE];

    /* Fixed ranges (11 MSRs, 88 entries total) */
    uint64_t    fix_64k;            /* 1 MSR: 8x 64K ranges @ 0x00000 */
    uint64_t    fix_16k[2];         /* 2 MSRs: 16x 16K ranges @ 0x80000 */
    uint64_t    fix_4k[8];          /* 8 MSRs: 64x 4K ranges @ 0xC0000 */

    bool        initialized;
} mtrr_state_t;

/* Saved state for suspend/resume */
typedef struct {
    uint64_t    def_type_msr;
    uint64_t    var_base[MTRR_MAX_VARIABLE];
    uint64_t    var_mask[MTRR_MAX_VARIABLE];
    uint64_t    fix_64k;
    uint64_t    fix_16k[2];
    uint64_t    fix_4k[8];
    bool        valid;
} mtrr_saved_state_t;

/* ===========================================================================
 * Module State
 * =========================================================================== */

static mtrr_state_t mtrr_state;
static mtrr_saved_state_t mtrr_saved;

/* String names for memory types */
static const char *mtrr_type_names[] = {
    [MTRR_TYPE_UC] = "UC (Uncacheable)",
    [MTRR_TYPE_WC] = "WC (Write-Combining)",
    [2]            = "Reserved(2)",
    [3]            = "Reserved(3)",
    [MTRR_TYPE_WT] = "WT (Write-Through)",
    [MTRR_TYPE_WP] = "WP (Write-Protect)",
    [MTRR_TYPE_WB] = "WB (Write-Back)",
};

/* ===========================================================================
 * Internal Helpers
 * =========================================================================== */

/**
 * mtrr_type_name - Get a human-readable name for an MTRR type
 * @type: MTRR_TYPE_* constant
 */
static const char *mtrr_type_name(uint8_t type)
{
    if (type <= MTRR_TYPE_WB)
        return mtrr_type_names[type];
    return "Unknown";
}

/**
 * mtrr_read_variable - Read a single variable MTRR pair from MSRs
 * @index: Variable MTRR index (0 to vcnt-1)
 * @out:   Output structure
 */
static void mtrr_read_variable(uint32_t index, mtrr_variable_t *out)
{
    uint64_t base_msr, mask_msr;

    base_msr = rdmsr(MSR_MTRR_PHYSBASE(index));
    mask_msr = rdmsr(MSR_MTRR_PHYSMASK(index));

    out->type = (uint8_t)(base_msr & 0xFF);
    out->base = base_msr & PTE_ADDR_MASK;
    out->mask = mask_msr & PTE_ADDR_MASK;
    out->valid = !!(mask_msr & (1ULL << 11));
}

/**
 * mtrr_write_variable - Write a single variable MTRR pair to MSRs
 * @index: Variable MTRR index
 * @var:   MTRR configuration to write
 */
static void mtrr_write_variable(uint32_t index, const mtrr_variable_t *var)
{
    uint64_t base_msr, mask_msr;

    base_msr = (var->base & PTE_ADDR_MASK) | (var->type & 0xFF);
    mask_msr = (var->mask & PTE_ADDR_MASK);
    if (var->valid)
        mask_msr |= (1ULL << 11);

    wrmsr(MSR_MTRR_PHYSBASE(index), base_msr);
    wrmsr(MSR_MTRR_PHYSMASK(index), mask_msr);
}

/* ===========================================================================
 * Fixed MTRR Lookup
 * =========================================================================== */

/**
 * mtrr_get_fixed_type - Look up the memory type for an address in fixed MTRRs
 * @addr: Physical address (must be < 1MB)
 *
 * Returns the MTRR type, or MTRR_TYPE_INVALID if not in a fixed range.
 */
static uint8_t mtrr_get_fixed_type(phys_addr_t addr)
{
    uint32_t index;
    uint64_t msr_val;

    if (addr < 0x80000) {
        /* 0x00000 - 0x7FFFF: 8 x 64KB ranges in one MSR */
        index = (uint32_t)(addr / 0x10000);
        msr_val = mtrr_state.fix_64k;
    } else if (addr < 0xC0000) {
        /* 0x80000 - 0xBFFFF: 16 x 16KB ranges in two MSRs */
        uint32_t offset = (uint32_t)((addr - 0x80000) / 0x4000);
        uint32_t msr_idx = offset / 8;
        index = offset % 8;
        msr_val = mtrr_state.fix_16k[msr_idx];
    } else if (addr < 0x100000) {
        /* 0xC0000 - 0xFFFFF: 64 x 4KB ranges in eight MSRs */
        uint32_t offset = (uint32_t)((addr - 0xC0000) / 0x1000);
        uint32_t msr_idx = offset / 8;
        index = offset % 8;
        msr_val = mtrr_state.fix_4k[msr_idx];
    } else {
        return MTRR_TYPE_INVALID;
    }

    return (uint8_t)((msr_val >> (index * 8)) & 0xFF);
}

/* ===========================================================================
 * Public API: Initialization
 * =========================================================================== */

/**
 * mtrr_init - Read the current MTRR configuration from hardware
 *
 * Reads the MTRRCAP MSR, default type, and all fixed/variable MTRRs.
 *
 * Returns 0 on success, -ENOTSUP if MTRRs are not available.
 */
int mtrr_init(void)
{
    uint32_t i;

    if (mtrr_state.initialized) {
        pr_warn("MTRR: already initialized\n");
        return -EALREADY;
    }

    pr_info("MTRR: reading hardware MTRR configuration\n");

    /* Read MTRR capabilities */
    mtrr_state.cap = rdmsr(MSR_IA32_MTRRCAP);
    mtrr_state.vcnt = (uint32_t)(mtrr_state.cap & MTRRCAP_VCNT_MASK);
    mtrr_state.fix_supported = !!(mtrr_state.cap & MTRRCAP_FIX);
    mtrr_state.wc_supported = !!(mtrr_state.cap & MTRRCAP_WC);

    if (mtrr_state.vcnt > MTRR_MAX_VARIABLE)
        mtrr_state.vcnt = MTRR_MAX_VARIABLE;

    pr_info("MTRR: %u variable ranges, fixed=%s, WC=%s\n",
            mtrr_state.vcnt,
            mtrr_state.fix_supported ? "yes" : "no",
            mtrr_state.wc_supported ? "yes" : "no");

    /* Read default type */
    mtrr_state.def_type_msr = rdmsr(MSR_IA32_MTRR_DEF_TYPE);
    mtrr_state.def_type = (uint8_t)(mtrr_state.def_type_msr & MTRR_DEF_TYPE_MASK);
    mtrr_state.enabled = !!(mtrr_state.def_type_msr & MTRR_DEF_TYPE_E);
    mtrr_state.fix_enabled = !!(mtrr_state.def_type_msr & MTRR_DEF_TYPE_FE);

    pr_info("MTRR: default type=%s, enabled=%s, fixed=%s\n",
            mtrr_type_name(mtrr_state.def_type),
            mtrr_state.enabled ? "yes" : "no",
            mtrr_state.fix_enabled ? "yes" : "no");

    /* Read variable MTRRs */
    for (i = 0; i < mtrr_state.vcnt; i++) {
        mtrr_read_variable(i, &mtrr_state.var[i]);

        if (mtrr_state.var[i].valid) {
            /*
             * Calculate the actual range size from the mask.
             * For a valid MTRR: size = ~mask + 1 (within phys addr bits).
             */
            uint64_t size = (~mtrr_state.var[i].mask & 0x000FFFFFFFFFFFFFF0ULL) + 1;
            pr_info("MTRR: var[%u] base=0x%012llx size=0x%012llx type=%s\n",
                    i, mtrr_state.var[i].base, size,
                    mtrr_type_name(mtrr_state.var[i].type));
        }
    }

    /* Read fixed MTRRs if supported */
    if (mtrr_state.fix_supported) {
        mtrr_state.fix_64k = rdmsr(MSR_MTRR_FIX64K_00000);
        mtrr_state.fix_16k[0] = rdmsr(MSR_MTRR_FIX16K_80000);
        mtrr_state.fix_16k[1] = rdmsr(MSR_MTRR_FIX16K_A0000);
        mtrr_state.fix_4k[0] = rdmsr(MSR_MTRR_FIX4K_C0000);
        mtrr_state.fix_4k[1] = rdmsr(MSR_MTRR_FIX4K_C8000);
        mtrr_state.fix_4k[2] = rdmsr(MSR_MTRR_FIX4K_D0000);
        mtrr_state.fix_4k[3] = rdmsr(MSR_MTRR_FIX4K_D8000);
        mtrr_state.fix_4k[4] = rdmsr(MSR_MTRR_FIX4K_E0000);
        mtrr_state.fix_4k[5] = rdmsr(MSR_MTRR_FIX4K_E8000);
        mtrr_state.fix_4k[6] = rdmsr(MSR_MTRR_FIX4K_F0000);
        mtrr_state.fix_4k[7] = rdmsr(MSR_MTRR_FIX4K_F8000);
    }

    mtrr_state.initialized = true;
    return 0;
}

/* ===========================================================================
 * Public API: Set Variable MTRR Range
 * =========================================================================== */

/**
 * mtrr_set_range - Configure a variable MTRR range
 * @index: Variable MTRR index (0 to vcnt-1)
 * @base:  Physical base address (must be aligned to size)
 * @size:  Range size (must be a power of 2 and >= 4KB)
 * @type:  MTRR_TYPE_* memory type
 *
 * Programming an MTRR requires:
 *   1. Disable interrupts
 *   2. Flush all caches (WBINVD)
 *   3. Disable MTRRs (clear IA32_MTRR_DEF_TYPE.E)
 *   4. Write the new base/mask
 *   5. Re-enable MTRRs
 *   6. Flush caches again
 *   7. Re-enable interrupts
 *
 * Returns 0 on success.
 */
int mtrr_set_range(uint32_t index, phys_addr_t base, uint64_t size,
                    uint8_t type)
{
    mtrr_variable_t var;
    uint64_t mask;
    unsigned long flags;

    if (!mtrr_state.initialized)
        return -EAGAIN;

    if (index >= mtrr_state.vcnt) {
        pr_err("MTRR: index %u exceeds variable count %u\n",
               index, mtrr_state.vcnt);
        return -EINVAL;
    }

    if (type > MTRR_TYPE_WB) {
        pr_err("MTRR: invalid memory type %u\n", type);
        return -EINVAL;
    }

    /* Size must be power of 2 and at least 4KB */
    if (size < PAGE_SIZE || (size & (size - 1)) != 0) {
        pr_err("MTRR: size 0x%llx is not a power of 2 >= 4KB\n", size);
        return -EINVAL;
    }

    /* Base must be aligned to size */
    if (base & (size - 1)) {
        pr_err("MTRR: base 0x%llx is not aligned to size 0x%llx\n",
               base, size);
        return -EINVAL;
    }

    /* Compute mask: valid bit + address mask */
    mask = ~(size - 1) & PTE_ADDR_MASK;

    var.base = base;
    var.mask = mask;
    var.type = type;
    var.valid = true;

    pr_info("MTRR: setting var[%u]: base=0x%012llx mask=0x%012llx type=%s\n",
            index, base, mask, mtrr_type_name(type));

    /* Critical section: disable interrupts and flush caches */
    flags = read_rflags();
    cpu_disable_interrupts();

    /* Flush caches */
    wbinvd();

    /* Disable MTRRs temporarily */
    wrmsr(MSR_IA32_MTRR_DEF_TYPE,
          mtrr_state.def_type_msr & ~MTRR_DEF_TYPE_E);

    /* Write the new MTRR pair */
    mtrr_write_variable(index, &var);

    /* Re-enable MTRRs */
    wrmsr(MSR_IA32_MTRR_DEF_TYPE, mtrr_state.def_type_msr);

    /* Flush caches again */
    wbinvd();

    /* Restore interrupts */
    if (flags & (1UL << 9))
        cpu_enable_interrupts();

    /* Update cached state */
    mtrr_state.var[index] = var;

    return 0;
}

/**
 * mtrr_clear_range - Disable a variable MTRR range
 * @index: Variable MTRR index
 *
 * Returns 0 on success.
 */
int mtrr_clear_range(uint32_t index)
{
    mtrr_variable_t var;
    unsigned long flags;

    if (!mtrr_state.initialized)
        return -EAGAIN;

    if (index >= mtrr_state.vcnt)
        return -EINVAL;

    var.base = 0;
    var.mask = 0;
    var.type = 0;
    var.valid = false;

    flags = read_rflags();
    cpu_disable_interrupts();
    wbinvd();

    wrmsr(MSR_IA32_MTRR_DEF_TYPE,
          mtrr_state.def_type_msr & ~MTRR_DEF_TYPE_E);

    mtrr_write_variable(index, &var);

    wrmsr(MSR_IA32_MTRR_DEF_TYPE, mtrr_state.def_type_msr);
    wbinvd();

    if (flags & (1UL << 9))
        cpu_enable_interrupts();

    mtrr_state.var[index] = var;

    pr_info("MTRR: cleared var[%u]\n", index);
    return 0;
}

/* ===========================================================================
 * Public API: Memory Type Lookup
 * =========================================================================== */

/**
 * mtrr_get_type - Determine the effective memory type for a physical address
 * @addr: Physical address
 *
 * Checks fixed MTRRs first (for addresses < 1MB), then variable MTRRs.
 * If no MTRR matches, returns the default type.
 *
 * When multiple variable MTRRs overlap, the precedence rules are:
 *   - UC always wins (strongest)
 *   - If both ranges are WT and WB, the result is WT
 *   - Otherwise, behavior is undefined (we return UC for safety)
 */
uint8_t mtrr_get_type(phys_addr_t addr)
{
    uint32_t i;
    uint8_t result = MTRR_TYPE_INVALID;
    int match_count = 0;

    if (!mtrr_state.initialized || !mtrr_state.enabled)
        return MTRR_TYPE_UC;

    /* Check fixed MTRRs for addresses below 1MB */
    if (addr < 0x100000 && mtrr_state.fix_supported && mtrr_state.fix_enabled) {
        uint8_t fixed_type = mtrr_get_fixed_type(addr);
        if (fixed_type != MTRR_TYPE_INVALID)
            return fixed_type;
    }

    /* Check variable MTRRs */
    for (i = 0; i < mtrr_state.vcnt; i++) {
        const mtrr_variable_t *var = &mtrr_state.var[i];

        if (!var->valid)
            continue;

        /* Check if address falls in this range */
        if ((addr & var->mask) == (var->base & var->mask)) {
            match_count++;

            if (result == MTRR_TYPE_INVALID) {
                result = var->type;
            } else {
                /* Overlap resolution per Intel rules */
                if (var->type == MTRR_TYPE_UC || result == MTRR_TYPE_UC) {
                    result = MTRR_TYPE_UC;
                } else if ((var->type == MTRR_TYPE_WT && result == MTRR_TYPE_WB) ||
                           (var->type == MTRR_TYPE_WB && result == MTRR_TYPE_WT)) {
                    result = MTRR_TYPE_WT;
                } else if (var->type != result) {
                    /* Undefined overlap - default to UC */
                    pr_warn("MTRR: undefined overlap at 0x%llx (type %u vs %u)\n",
                            addr, var->type, result);
                    result = MTRR_TYPE_UC;
                }
            }
        }
    }

    if (result == MTRR_TYPE_INVALID)
        return mtrr_state.def_type;

    return result;
}

/* ===========================================================================
 * Public API: Save / Restore
 * =========================================================================== */

/**
 * mtrr_save - Save the current MTRR state for later restoration
 *
 * Used before suspend, S3 sleep, or hypervisor context switches.
 *
 * Returns 0 on success.
 */
int mtrr_save(void)
{
    uint32_t i;

    if (!mtrr_state.initialized)
        return -EAGAIN;

    mtrr_saved.def_type_msr = rdmsr(MSR_IA32_MTRR_DEF_TYPE);

    for (i = 0; i < mtrr_state.vcnt; i++) {
        mtrr_saved.var_base[i] = rdmsr(MSR_MTRR_PHYSBASE(i));
        mtrr_saved.var_mask[i] = rdmsr(MSR_MTRR_PHYSMASK(i));
    }

    if (mtrr_state.fix_supported) {
        mtrr_saved.fix_64k = rdmsr(MSR_MTRR_FIX64K_00000);
        mtrr_saved.fix_16k[0] = rdmsr(MSR_MTRR_FIX16K_80000);
        mtrr_saved.fix_16k[1] = rdmsr(MSR_MTRR_FIX16K_A0000);
        mtrr_saved.fix_4k[0] = rdmsr(MSR_MTRR_FIX4K_C0000);
        mtrr_saved.fix_4k[1] = rdmsr(MSR_MTRR_FIX4K_C8000);
        mtrr_saved.fix_4k[2] = rdmsr(MSR_MTRR_FIX4K_D0000);
        mtrr_saved.fix_4k[3] = rdmsr(MSR_MTRR_FIX4K_D8000);
        mtrr_saved.fix_4k[4] = rdmsr(MSR_MTRR_FIX4K_E0000);
        mtrr_saved.fix_4k[5] = rdmsr(MSR_MTRR_FIX4K_E8000);
        mtrr_saved.fix_4k[6] = rdmsr(MSR_MTRR_FIX4K_F0000);
        mtrr_saved.fix_4k[7] = rdmsr(MSR_MTRR_FIX4K_F8000);
    }

    mtrr_saved.valid = true;
    pr_debug("MTRR: state saved\n");

    return 0;
}

/**
 * mtrr_restore - Restore a previously saved MTRR state
 *
 * Restores all MTRR MSRs from the saved snapshot. Follows the same
 * cache-flush protocol as mtrr_set_range().
 *
 * Returns 0 on success.
 */
int mtrr_restore(void)
{
    uint32_t i;
    unsigned long flags;

    if (!mtrr_saved.valid) {
        pr_err("MTRR: no saved state to restore\n");
        return -EINVAL;
    }

    pr_debug("MTRR: restoring saved state\n");

    flags = read_rflags();
    cpu_disable_interrupts();
    wbinvd();

    /* Disable MTRRs */
    wrmsr(MSR_IA32_MTRR_DEF_TYPE, 0);

    /* Restore fixed MTRRs */
    if (mtrr_state.fix_supported) {
        wrmsr(MSR_MTRR_FIX64K_00000, mtrr_saved.fix_64k);
        wrmsr(MSR_MTRR_FIX16K_80000, mtrr_saved.fix_16k[0]);
        wrmsr(MSR_MTRR_FIX16K_A0000, mtrr_saved.fix_16k[1]);
        wrmsr(MSR_MTRR_FIX4K_C0000,  mtrr_saved.fix_4k[0]);
        wrmsr(MSR_MTRR_FIX4K_C8000,  mtrr_saved.fix_4k[1]);
        wrmsr(MSR_MTRR_FIX4K_D0000,  mtrr_saved.fix_4k[2]);
        wrmsr(MSR_MTRR_FIX4K_D8000,  mtrr_saved.fix_4k[3]);
        wrmsr(MSR_MTRR_FIX4K_E0000,  mtrr_saved.fix_4k[4]);
        wrmsr(MSR_MTRR_FIX4K_E8000,  mtrr_saved.fix_4k[5]);
        wrmsr(MSR_MTRR_FIX4K_F0000,  mtrr_saved.fix_4k[6]);
        wrmsr(MSR_MTRR_FIX4K_F8000,  mtrr_saved.fix_4k[7]);
    }

    /* Restore variable MTRRs */
    for (i = 0; i < mtrr_state.vcnt; i++) {
        wrmsr(MSR_MTRR_PHYSBASE(i), mtrr_saved.var_base[i]);
        wrmsr(MSR_MTRR_PHYSMASK(i), mtrr_saved.var_mask[i]);
    }

    /* Restore default type (re-enables MTRRs) */
    wrmsr(MSR_IA32_MTRR_DEF_TYPE, mtrr_saved.def_type_msr);

    wbinvd();

    if (flags & (1UL << 9))
        cpu_enable_interrupts();

    /* Re-read into our cached state */
    mtrr_state.def_type_msr = mtrr_saved.def_type_msr;
    mtrr_state.def_type = (uint8_t)(mtrr_saved.def_type_msr & MTRR_DEF_TYPE_MASK);
    mtrr_state.enabled = !!(mtrr_saved.def_type_msr & MTRR_DEF_TYPE_E);
    mtrr_state.fix_enabled = !!(mtrr_saved.def_type_msr & MTRR_DEF_TYPE_FE);

    for (i = 0; i < mtrr_state.vcnt; i++)
        mtrr_read_variable(i, &mtrr_state.var[i]);

    pr_debug("MTRR: state restored\n");
    return 0;
}

/* ===========================================================================
 * Diagnostics
 * =========================================================================== */

/**
 * mtrr_dump - Print the full MTRR configuration
 */
void mtrr_dump(void)
{
    uint32_t i;

    pr_info("MTRR: configuration dump\n");
    pr_info("  Enabled      : %s\n", mtrr_state.enabled ? "yes" : "no");
    pr_info("  Default type : %s (%u)\n",
            mtrr_type_name(mtrr_state.def_type), mtrr_state.def_type);
    pr_info("  Fixed enabled: %s\n", mtrr_state.fix_enabled ? "yes" : "no");
    pr_info("  Variable cnt : %u\n", mtrr_state.vcnt);

    for (i = 0; i < mtrr_state.vcnt; i++) {
        const mtrr_variable_t *var = &mtrr_state.var[i];
        if (var->valid) {
            uint64_t size = (~var->mask & 0x000FFFFFFFFFFFFFF0ULL) + 1;
            pr_info("  var[%2u]: 0x%012llx - 0x%012llx  %s\n",
                    i, var->base, var->base + size - 1,
                    mtrr_type_name(var->type));
        }
    }
}

/**
 * mtrr_get_variable_count - Return the number of variable MTRR ranges
 */
uint32_t mtrr_get_variable_count(void)
{
    return mtrr_state.vcnt;
}

/**
 * mtrr_is_enabled - Check if MTRRs are globally enabled
 */
bool mtrr_is_enabled(void)
{
    return mtrr_state.enabled;
}
