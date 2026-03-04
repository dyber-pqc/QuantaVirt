// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
/*
 * QuantaVirt Hypervisor - Page Attribute Table (PAT)
 *
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Manages the x86 Page Attribute Table, which provides a flexible mechanism
 * for assigning memory types (cacheability attributes) to memory regions
 * via page table entries. PAT extends the PCD/PWT bits in PTEs with an
 * additional PAT bit, yielding 8 programmable memory type slots.
 *
 * The PAT is configured via MSR 0x277 (IA32_PAT), where each of the 8
 * entries occupies 3 bits in an 8-byte field. The PTE's PAT+PCD+PWT bits
 * index into these 8 entries to determine the effective memory type.
 *
 * This module also resolves the final memory type by combining PAT with
 * MTRR results, following Intel's precedence rules.
 *
 * Reference: Intel SDM Volume 3A, Section 12.12 - Page Attribute Table (PAT)
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/compiler.h>
#include <quantavirt/debug.h>
#include <asm/x86_64/cpu.h>
#include <asm/x86_64/msr.h>
#include <asm/x86_64/page.h>

/* Forward declaration for memcpy (provided by boot/string.c) */
void *memcpy(void *dest, const void *src, size_t n);

/* ===========================================================================
 * PAT Memory Type Constants
 * =========================================================================== */

#define PAT_TYPE_UC             0   /* Uncacheable */
#define PAT_TYPE_WC             1   /* Write-Combining */
#define PAT_TYPE_WT             4   /* Write-Through */
#define PAT_TYPE_WP             5   /* Write-Protect */
#define PAT_TYPE_WB             6   /* Write-Back */
#define PAT_TYPE_UC_MINUS       7   /* UC- (overridable by MTRRs to WC) */

#define PAT_ENTRY_BITS          8   /* Each entry occupies 8 bits in the MSR */
#define PAT_NUM_ENTRIES         8

/* ===========================================================================
 * Default PAT Configuration
 *
 * This matches the Linux kernel's PAT layout, which is the de facto
 * standard for x86 systems:
 *
 *   PAT[0] = WB    (PWT=0, PCD=0, PAT=0) - Normal RAM
 *   PAT[1] = WC    (PWT=1, PCD=0, PAT=0) - Write-combining (framebuffers)
 *   PAT[2] = UC-   (PWT=0, PCD=1, PAT=0) - Uncacheable, MTRR-overridable
 *   PAT[3] = UC    (PWT=1, PCD=1, PAT=0) - Strong uncacheable (MMIO)
 *   PAT[4] = WB    (PWT=0, PCD=0, PAT=1) - Same as PAT[0]
 *   PAT[5] = WP    (PWT=1, PCD=0, PAT=1) - Write-protect
 *   PAT[6] = UC-   (PWT=0, PCD=1, PAT=1) - Same as PAT[2]
 *   PAT[7] = WT    (PWT=1, PCD=1, PAT=1) - Write-through
 * =========================================================================== */

#define PAT_DEFAULT_MSR_VALUE   \
    ((uint64_t)PAT_TYPE_WB       << (0 * PAT_ENTRY_BITS) |  \
     (uint64_t)PAT_TYPE_WC       << (1 * PAT_ENTRY_BITS) |  \
     (uint64_t)PAT_TYPE_UC_MINUS << (2 * PAT_ENTRY_BITS) |  \
     (uint64_t)PAT_TYPE_UC       << (3 * PAT_ENTRY_BITS) |  \
     (uint64_t)PAT_TYPE_WB       << (4 * PAT_ENTRY_BITS) |  \
     (uint64_t)PAT_TYPE_WP       << (5 * PAT_ENTRY_BITS) |  \
     (uint64_t)PAT_TYPE_UC_MINUS << (6 * PAT_ENTRY_BITS) |  \
     (uint64_t)PAT_TYPE_WT       << (7 * PAT_ENTRY_BITS))

/* Hardware default (what the CPU uses after reset) */
#define PAT_HARDWARE_DEFAULT    \
    ((uint64_t)PAT_TYPE_WB       << (0 * PAT_ENTRY_BITS) |  \
     (uint64_t)PAT_TYPE_WT       << (1 * PAT_ENTRY_BITS) |  \
     (uint64_t)PAT_TYPE_UC_MINUS << (2 * PAT_ENTRY_BITS) |  \
     (uint64_t)PAT_TYPE_UC       << (3 * PAT_ENTRY_BITS) |  \
     (uint64_t)PAT_TYPE_WB       << (4 * PAT_ENTRY_BITS) |  \
     (uint64_t)PAT_TYPE_WT       << (5 * PAT_ENTRY_BITS) |  \
     (uint64_t)PAT_TYPE_UC_MINUS << (6 * PAT_ENTRY_BITS) |  \
     (uint64_t)PAT_TYPE_UC       << (7 * PAT_ENTRY_BITS))

/* ===========================================================================
 * Module State
 * =========================================================================== */

typedef struct {
    uint64_t    msr_value;          /* Current IA32_PAT MSR value */
    uint8_t     entries[PAT_NUM_ENTRIES];  /* Decoded entry types */
    bool        supported;          /* PAT feature available */
    bool        initialized;
} pat_state_t;

static pat_state_t pat_state;

/* String names for PAT memory types */
static const char *pat_type_names[] = {
    [PAT_TYPE_UC]       = "UC",
    [PAT_TYPE_WC]       = "WC",
    [2]                 = "Rsvd(2)",
    [3]                 = "Rsvd(3)",
    [PAT_TYPE_WT]       = "WT",
    [PAT_TYPE_WP]       = "WP",
    [PAT_TYPE_WB]       = "WB",
    [PAT_TYPE_UC_MINUS] = "UC-",
};

/* ===========================================================================
 * Internal Helpers
 * =========================================================================== */

/**
 * pat_type_name - Get a human-readable name for a PAT memory type
 * @type: PAT_TYPE_* constant
 */
static const char *pat_type_name(uint8_t type)
{
    if (type <= PAT_TYPE_UC_MINUS)
        return pat_type_names[type];
    return "Unknown";
}

/**
 * pat_decode_msr - Decode the 8 PAT entries from the MSR value
 * @msr_value: IA32_PAT MSR value
 * @entries:   Output array of 8 memory types
 */
static void pat_decode_msr(uint64_t msr_value, uint8_t entries[PAT_NUM_ENTRIES])
{
    uint32_t i;

    for (i = 0; i < PAT_NUM_ENTRIES; i++) {
        entries[i] = (uint8_t)((msr_value >> (i * PAT_ENTRY_BITS)) & 0x07);
    }
}

/**
 * pat_encode_msr - Build an IA32_PAT MSR value from 8 entry types
 * @entries: Array of 8 memory types
 *
 * Returns the 64-bit MSR value.
 */
static uint64_t pat_encode_msr(const uint8_t entries[PAT_NUM_ENTRIES])
{
    uint64_t msr = 0;
    uint32_t i;

    for (i = 0; i < PAT_NUM_ENTRIES; i++) {
        msr |= (uint64_t)(entries[i] & 0x07) << (i * PAT_ENTRY_BITS);
    }

    return msr;
}

/**
 * pat_check_support - Check if PAT is supported via CPUID
 *
 * PAT support is indicated by CPUID.01H:EDX bit 16.
 */
static bool pat_check_support(void)
{
    cpuid_regs_t regs;

    cpuid(0x01, 0, &regs);
    return !!(regs.edx & (1U << 16));
}

/**
 * pat_index_from_pte - Extract the PAT index from PTE flags
 * @pte_flags: PTE flag bits
 *
 * The PAT index is a 3-bit value constructed from:
 *   bit 0 = PWT (PTE bit 3)
 *   bit 1 = PCD (PTE bit 4)
 *   bit 2 = PAT (PTE bit 7 for large pages, bit 12 for 4K pages)
 *
 * This function handles the 4KB case (PAT = bit 12).
 */
static uint8_t pat_index_from_pte_4k(uint64_t pte_flags)
{
    uint8_t index = 0;

    if (pte_flags & PTE_PWT)
        index |= 1;
    if (pte_flags & PTE_PCD)
        index |= 2;
    if (pte_flags & PTE_PAT)    /* Bit 12 for 4K pages */
        index |= 4;

    return index;
}

/**
 * pat_index_from_pte_large - Extract PAT index for large (2M/1G) pages
 * @pte_flags: PDE/PDPE flag bits
 *
 * For large pages, the PAT bit is at bit 12 (same position in the flags,
 * but different from the 4K case where PAT is also at bit 12 in our
 * page.h definition). For huge pages the PAT bit is PTE bit 12.
 */
static uint8_t pat_index_from_pte_large(uint64_t pte_flags)
{
    uint8_t index = 0;

    if (pte_flags & PTE_PWT)
        index |= 1;
    if (pte_flags & PTE_PCD)
        index |= 2;
    if (pte_flags & PTE_PAT)    /* Bit 12 for large pages maps to PAT */
        index |= 4;

    return index;
}

/* ===========================================================================
 * PAT + MTRR Combination
 * =========================================================================== */

/*
 * Effective memory type resolution table (Intel SDM Table 12-7).
 * When both PAT and MTRR specify a type, the effective type is determined
 * by combining them. UC always wins.
 */

/**
 * pat_combine_with_mtrr - Resolve the effective memory type
 * @pat_type:  Memory type from PAT lookup
 * @mtrr_type: Memory type from MTRR lookup
 *
 * Returns the effective memory type per Intel combination rules.
 */
static uint8_t pat_combine_with_mtrr(uint8_t pat_type, uint8_t mtrr_type)
{
    /* UC in either PAT or MTRR => UC */
    if (pat_type == PAT_TYPE_UC || mtrr_type == PAT_TYPE_UC)
        return PAT_TYPE_UC;

    /* UC- from PAT + WC from MTRR => WC (the UC- is the override case) */
    if (pat_type == PAT_TYPE_UC_MINUS) {
        if (mtrr_type == PAT_TYPE_WC)
            return PAT_TYPE_WC;
        return mtrr_type;
    }

    /* WC from PAT: if MTRR says WB, result is WC */
    if (pat_type == PAT_TYPE_WC) {
        if (mtrr_type == PAT_TYPE_WB)
            return PAT_TYPE_WC;
        return PAT_TYPE_UC;     /* WC + anything else (non-WB) => UC */
    }

    /* WT + WB => WT */
    if ((pat_type == PAT_TYPE_WT && mtrr_type == PAT_TYPE_WB) ||
        (pat_type == PAT_TYPE_WB && mtrr_type == PAT_TYPE_WT))
        return PAT_TYPE_WT;

    /* Same type in both */
    if (pat_type == mtrr_type)
        return pat_type;

    /* WP + WB => WP */
    if ((pat_type == PAT_TYPE_WP && mtrr_type == PAT_TYPE_WB) ||
        (pat_type == PAT_TYPE_WB && mtrr_type == PAT_TYPE_WP))
        return PAT_TYPE_WP;

    /* WB from PAT: MTRR determines the type */
    if (pat_type == PAT_TYPE_WB)
        return mtrr_type;

    /* Default: use the more restrictive (lower-numbered) type */
    return (pat_type < mtrr_type) ? pat_type : mtrr_type;
}

/* ===========================================================================
 * Public API: Initialization
 * =========================================================================== */

/**
 * pat_init - Initialize and program the PAT MSR
 *
 * Checks for PAT support, reads the current MSR value, and reprograms
 * it to the QuantaVirt default layout (matching Linux conventions).
 *
 * Returns 0 on success, -ENOTSUP if PAT is not available.
 */
int pat_init(void)
{
    unsigned long flags;
    uint64_t old_msr;

    if (pat_state.initialized) {
        pr_warn("PAT: already initialized\n");
        return -EALREADY;
    }

    pat_state.supported = pat_check_support();
    if (!pat_state.supported) {
        pr_warn("PAT: not supported by this CPU\n");
        return -ENOTSUP;
    }

    /* Read current PAT configuration */
    old_msr = rdmsr(MSR_IA32_PAT);
    pr_info("PAT: current MSR value = 0x%016llx\n", old_msr);

    /* Decode current entries for logging */
    pat_decode_msr(old_msr, pat_state.entries);
    pr_debug("PAT: current entries: ");
    for (uint32_t i = 0; i < PAT_NUM_ENTRIES; i++)
        pr_debug("[%u]=%s ", i, pat_type_name(pat_state.entries[i]));
    pr_debug("\n");

    /*
     * Program our desired PAT configuration.
     * This requires:
     *   1. Disable interrupts
     *   2. Flush all caches (WBINVD)
     *   3. Disable paging (clear CR0.PG) -- NOT feasible in long mode
     *      so we flush and invalidate TLBs instead
     *   4. Write the new PAT MSR
     *   5. Flush caches + TLBs again
     *   6. Re-enable interrupts
     */
    flags = read_rflags();
    cpu_disable_interrupts();

    /* Flush caches and TLBs */
    wbinvd();
    write_cr3(read_cr3());  /* Full TLB flush */

    /* Program the PAT MSR */
    pat_state.msr_value = PAT_DEFAULT_MSR_VALUE;
    wrmsr(MSR_IA32_PAT, pat_state.msr_value);

    /* Flush again */
    wbinvd();
    write_cr3(read_cr3());

    if (flags & (1UL << 9))
        cpu_enable_interrupts();

    /* Decode the new configuration */
    pat_decode_msr(pat_state.msr_value, pat_state.entries);

    pr_info("PAT: programmed new MSR value = 0x%016llx\n", pat_state.msr_value);
    for (uint32_t i = 0; i < PAT_NUM_ENTRIES; i++) {
        pr_info("PAT: [%u] = %s\n", i, pat_type_name(pat_state.entries[i]));
    }

    pat_state.initialized = true;
    return 0;
}

/* ===========================================================================
 * Public API: Type Lookup
 * =========================================================================== */

/**
 * pat_get_type - Get the PAT memory type for a given PTE flags combination
 * @pte_flags: PTE flags including PWT, PCD, and PAT bits
 * @is_large:  true if this is a 2MB or 1GB page entry
 *
 * Returns the memory type (PAT_TYPE_*) configured in the corresponding
 * PAT entry.
 */
uint8_t pat_get_type(uint64_t pte_flags, bool is_large)
{
    uint8_t index;

    if (!pat_state.initialized)
        return PAT_TYPE_WB;     /* Safe default */

    if (is_large)
        index = pat_index_from_pte_large(pte_flags);
    else
        index = pat_index_from_pte_4k(pte_flags);

    return pat_state.entries[index];
}

/**
 * pat_get_effective_type - Resolve effective type combining PAT and MTRR
 * @pte_flags: PTE flags
 * @is_large:  true for 2MB/1GB pages
 * @mtrr_type: Memory type returned by mtrr_get_type()
 *
 * Returns the final effective memory type for the page.
 */
uint8_t pat_get_effective_type(uint64_t pte_flags, bool is_large,
                                uint8_t mtrr_type)
{
    uint8_t pat_type = pat_get_type(pte_flags, is_large);
    return pat_combine_with_mtrr(pat_type, mtrr_type);
}

/* ===========================================================================
 * Public API: PTE Flag Construction
 * =========================================================================== */

/**
 * pat_pte_flags_for_type - Get the PTE flags needed for a desired memory type
 * @type:     Desired memory type (PAT_TYPE_*)
 * @is_large: true if building flags for a 2MB/1GB page
 *
 * Searches the current PAT configuration for the requested type and
 * returns the PWT+PCD+PAT flag combination that selects it.
 *
 * Returns the PTE flag bits on success, or 0 if the type is not available.
 */
uint64_t pat_pte_flags_for_type(uint8_t type, bool is_large)
{
    uint32_t i;

    if (!pat_state.initialized)
        return 0;

    for (i = 0; i < PAT_NUM_ENTRIES; i++) {
        if (pat_state.entries[i] == type) {
            uint64_t flags = 0;

            if (i & 1)  flags |= PTE_PWT;
            if (i & 2)  flags |= PTE_PCD;
            if (i & 4)  flags |= PTE_PAT;  /* Works for both 4K and large */

            return flags;
        }
    }

    pr_warn("PAT: memory type %s not available in current PAT config\n",
            pat_type_name(type));
    return 0;
}

/* ===========================================================================
 * Public API: Range Application
 * =========================================================================== */

/* External page table walk function */
extern int paging_walk(void *ctx, uint64_t vaddr,
                       phys_addr_t *paddr, uint64_t *flags);
extern int paging_protect(void *ctx, uint64_t vaddr,
                          size_t size, uint64_t flags);
extern void *paging_get_host_context(void);

/**
 * pat_set_range - Apply PAT memory type attributes to a virtual address range
 * @vaddr: Virtual address start (page-aligned)
 * @size:  Range size (page-aligned)
 * @type:  Desired memory type (PAT_TYPE_*)
 *
 * Updates the PWT/PCD/PAT bits in the PTEs for the given range.
 *
 * Returns 0 on success.
 */
int pat_set_range(uint64_t vaddr, size_t size, uint8_t type)
{
    uint64_t pat_flags;
    uint64_t va;
    size_t offset = 0;

    if (!pat_state.initialized)
        return -EAGAIN;

    if (!IS_PAGE_ALIGNED(vaddr) || !IS_PAGE_ALIGNED(size))
        return -EINVAL;

    pat_flags = pat_pte_flags_for_type(type, false);

    pr_debug("PAT: setting range 0x%llx-0x%llx to %s\n",
             vaddr, vaddr + size - 1, pat_type_name(type));

    while (offset < size) {
        va = vaddr + offset;

        /* Walk to find current entry and replace cache bits */
        phys_addr_t pa;
        uint64_t cur_flags;
        void *ctx = paging_get_host_context();
        int ret = paging_walk(ctx, va, &pa, &cur_flags);

        if (ret == 0) {
            /* Clear old cache bits, set new ones */
            uint64_t new_flags = cur_flags;
            new_flags &= ~(PTE_PWT | PTE_PCD | PTE_PAT);
            new_flags |= pat_flags;

            ret = paging_protect(ctx, va, PAGE_SIZE, new_flags);
            if (ret != 0)
                pr_warn("PAT: failed to update flags at 0x%llx: %d\n", va, ret);
        }

        offset += PAGE_SIZE;
    }

    return 0;
}

/* ===========================================================================
 * Public API: Set Individual PAT Entry
 * =========================================================================== */

/**
 * pat_set_entry - Modify a single PAT entry
 * @index: PAT entry index (0-7)
 * @type:  New memory type (PAT_TYPE_*)
 *
 * Reprograms the entire PAT MSR with the modified entry. Follows the
 * same cache-flush protocol as pat_init().
 *
 * Returns 0 on success.
 */
int pat_set_entry(uint8_t index, uint8_t type)
{
    unsigned long flags;
    uint8_t entries[PAT_NUM_ENTRIES];

    if (!pat_state.initialized)
        return -EAGAIN;

    if (index >= PAT_NUM_ENTRIES)
        return -EINVAL;

    if (type > PAT_TYPE_UC_MINUS)
        return -EINVAL;

    /* Copy current entries and modify */
    memcpy(entries, pat_state.entries, sizeof(entries));
    entries[index] = type;

    flags = read_rflags();
    cpu_disable_interrupts();
    wbinvd();
    write_cr3(read_cr3());

    pat_state.msr_value = pat_encode_msr(entries);
    wrmsr(MSR_IA32_PAT, pat_state.msr_value);

    wbinvd();
    write_cr3(read_cr3());

    if (flags & (1UL << 9))
        cpu_enable_interrupts();

    memcpy(pat_state.entries, entries, sizeof(entries));

    pr_info("PAT: entry[%u] set to %s\n", index, pat_type_name(type));
    return 0;
}

/* ===========================================================================
 * Diagnostics
 * =========================================================================== */

/**
 * pat_dump - Print the current PAT configuration
 */
void pat_dump(void)
{
    uint32_t i;

    pr_info("PAT: configuration dump (MSR=0x%016llx)\n", pat_state.msr_value);
    pr_info("PAT: supported=%s initialized=%s\n",
            pat_state.supported ? "yes" : "no",
            pat_state.initialized ? "yes" : "no");

    for (i = 0; i < PAT_NUM_ENTRIES; i++) {
        pr_info("PAT: [%u] PWT=%u PCD=%u PAT=%u -> %s\n",
                i, i & 1, (i >> 1) & 1, (i >> 2) & 1,
                pat_type_name(pat_state.entries[i]));
    }
}

/**
 * pat_is_supported - Check if PAT is available on this CPU
 */
bool pat_is_supported(void)
{
    return pat_state.supported;
}

/**
 * pat_get_msr_value - Return the current IA32_PAT MSR value
 */
uint64_t pat_get_msr_value(void)
{
    return pat_state.msr_value;
}
