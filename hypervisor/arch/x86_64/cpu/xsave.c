// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - XSAVE Extended State Management
 * File: hypervisor/arch/x86_64/cpu/xsave.c
 *
 * Manages the XSAVE extended state area layout for guest vCPUs.
 * Provides per-component enumeration, offset/size queries, selective
 * save/restore of individual XSAVE components (AVX, AVX-512, MPX,
 * PKRU, AMX, etc.), per-vCPU area allocation, and compact format
 * (XSAVEC/XSAVES) support.
 *
 * Supported components:
 *   Bit 0  - x87 FPU state
 *   Bit 1  - SSE state (XMM registers, MXCSR)
 *   Bit 2  - AVX state (YMM upper halves)
 *   Bit 3  - MPX BNDREGS
 *   Bit 4  - MPX BNDCSR
 *   Bit 5  - AVX-512 opmask (k0-k7)
 *   Bit 6  - AVX-512 ZMM upper 256 (ZMM0-15 upper)
 *   Bit 7  - AVX-512 Hi16 ZMM (ZMM16-31)
 *   Bit 8  - Processor Trace
 *   Bit 9  - PKRU
 *   Bit 11 - CET user state
 *   Bit 12 - CET supervisor state
 *   Bit 13 - HDC state
 *   Bit 15 - LBR state
 *   Bit 16 - HWP state
 *   Bit 17 - AMX TILECFG
 *   Bit 18 - AMX TILEDATA
 *
 * Reference: Intel 64 and IA-32 Architectures Software Developer's Manual
 *            Volume 1, Chapter 13: Managing State Using the XSAVE Feature Set
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/debug.h>
#include <quantavirt/compiler.h>
#include <asm/x86_64/cpu.h>
#include <asm/x86_64/msr.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

/* XSAVE component indices */
#define XCOMP_X87              0
#define XCOMP_SSE              1
#define XCOMP_AVX              2
#define XCOMP_MPX_BNDREGS      3
#define XCOMP_MPX_BNDCSR       4
#define XCOMP_AVX512_OPMASK    5
#define XCOMP_AVX512_HI256     6
#define XCOMP_AVX512_HI16      7
#define XCOMP_PT               8
#define XCOMP_PKRU             9
#define XCOMP_PASID            10
#define XCOMP_CET_U           11
#define XCOMP_CET_S           12
#define XCOMP_HDC             13
#define XCOMP_UINTR           14
#define XCOMP_LBR             15
#define XCOMP_HWP             16
#define XCOMP_AMX_TILECFG     17
#define XCOMP_AMX_TILEDATA    18
#define XCOMP_MAX             19

/* XSAVE area layout constants */
#define XSAVE_LEGACY_SIZE     512
#define XSAVE_HEADER_OFFSET   512
#define XSAVE_HEADER_SIZE      64
#define XSAVE_MIN_SIZE        576   /* Legacy area + header */
#define XSAVE_MAX_SIZE       16384  /* 16KB max (covers AMX) */
#define XSAVE_ALIGNMENT        64

/* XSAVE header field offsets from header base */
#define XHDR_XSTATE_BV_OFF     0
#define XHDR_XCOMP_BV_OFF      8

/* CPUID leaf for XSAVE enumeration */
#define CPUID_XSAVE_LEAF     0x0D

/* Feature flags from CPUID.0xD.1.EAX */
#define XSAVE_FEAT_XSAVEOPT  BIT(0)
#define XSAVE_FEAT_XSAVEC    BIT(1)
#define XSAVE_FEAT_XGETBV1   BIT(2)
#define XSAVE_FEAT_XSAVES    BIT(3)
#define XSAVE_FEAT_XFD        BIT(4)

/* x87 / SSE init defaults */
#define FCW_DEFAULT           0x037F
#define MXCSR_DEFAULT         0x1F80

/* ===========================================================================
 * Component Descriptor
 * ===========================================================================
 */

typedef struct xsave_component {
    uint32_t    index;          /* Component bit index */
    uint32_t    size;           /* Component size in bytes */
    uint32_t    offset;         /* Offset in standard format */
    uint32_t    compact_offset; /* Offset in compact format */
    uint32_t    align;          /* Alignment requirement */
    bool        supervisor;     /* Supervisor-state component */
    bool        supported;      /* Hardware supports this component */
    const char *name;
} xsave_component_t;

/* ===========================================================================
 * Global XSAVE Layout
 * ===========================================================================
 */

typedef struct xsave_layout {
    xsave_component_t   components[XCOMP_MAX];
    uint32_t            nr_components;
    uint32_t            standard_size;  /* Total size in standard format */
    uint32_t            compact_size;   /* Total size in compact format */
    uint64_t            user_mask;      /* User-state component mask (XCR0) */
    uint64_t            supervisor_mask;/* Supervisor-state mask (IA32_XSS) */
    uint64_t            supported_mask; /* All supported components */
    bool                xsave_supported;
    bool                xsavec_supported;
    bool                xsaves_supported;
    bool                xsaveopt_supported;
    bool                xfd_supported;
    bool                initialized;
} xsave_layout_t;

static xsave_layout_t g_xsave;

/* ===========================================================================
 * CPUID and Inline Instruction Helpers
 * ===========================================================================
 */

static inline void xsave_cpuid(uint32_t leaf, uint32_t subleaf,
                                uint32_t *eax, uint32_t *ebx,
                                uint32_t *ecx, uint32_t *edx)
{
    __asm__ volatile("cpuid"
        : "=a"(*eax), "=b"(*ebx), "=c"(*ecx), "=d"(*edx)
        : "a"(leaf), "c"(subleaf));
}

static inline void do_xsave64(void *area, uint64_t mask)
{
    uint32_t lo = (uint32_t)mask;
    uint32_t hi = (uint32_t)(mask >> 32);
    __asm__ volatile("xsave64 (%0)"
                     :: "r"(area), "a"(lo), "d"(hi) : "memory");
}

static inline void do_xrstor64(const void *area, uint64_t mask)
{
    uint32_t lo = (uint32_t)mask;
    uint32_t hi = (uint32_t)(mask >> 32);
    __asm__ volatile("xrstor64 (%0)"
                     :: "r"(area), "a"(lo), "d"(hi) : "memory");
}

static inline void do_xsaveopt64(void *area, uint64_t mask)
{
    uint32_t lo = (uint32_t)mask;
    uint32_t hi = (uint32_t)(mask >> 32);
    __asm__ volatile("xsaveopt64 (%0)"
                     :: "r"(area), "a"(lo), "d"(hi) : "memory");
}

static inline void do_xsavec64(void *area, uint64_t mask)
{
    uint32_t lo = (uint32_t)mask;
    uint32_t hi = (uint32_t)(mask >> 32);
    __asm__ volatile("xsavec64 (%0)"
                     :: "r"(area), "a"(lo), "d"(hi) : "memory");
}

static inline void do_xsaves64(void *area, uint64_t mask)
{
    uint32_t lo = (uint32_t)mask;
    uint32_t hi = (uint32_t)(mask >> 32);
    __asm__ volatile("xsaves64 (%0)"
                     :: "r"(area), "a"(lo), "d"(hi) : "memory");
}

static inline void do_xrstors64(const void *area, uint64_t mask)
{
    uint32_t lo = (uint32_t)mask;
    uint32_t hi = (uint32_t)(mask >> 32);
    __asm__ volatile("xrstors64 (%0)"
                     :: "r"(area), "a"(lo), "d"(hi) : "memory");
}

static inline uint64_t do_xgetbv(uint32_t index)
{
    uint32_t lo, hi;
    __asm__ volatile("xgetbv" : "=a"(lo), "=d"(hi) : "c"(index));
    return ((uint64_t)hi << 32) | lo;
}

static inline void do_xsetbv(uint32_t index, uint64_t value)
{
    uint32_t lo = (uint32_t)value;
    uint32_t hi = (uint32_t)(value >> 32);
    __asm__ volatile("xsetbv" :: "c"(index), "a"(lo), "d"(hi));
}

/* ===========================================================================
 * Component Name Lookup
 * ===========================================================================
 */

static const char *xsave_component_name(uint32_t index)
{
    switch (index) {
    case XCOMP_X87:            return "x87";
    case XCOMP_SSE:            return "SSE";
    case XCOMP_AVX:            return "AVX";
    case XCOMP_MPX_BNDREGS:    return "MPX-BNDREGS";
    case XCOMP_MPX_BNDCSR:     return "MPX-BNDCSR";
    case XCOMP_AVX512_OPMASK:  return "AVX512-OPMASK";
    case XCOMP_AVX512_HI256:   return "AVX512-HI256";
    case XCOMP_AVX512_HI16:    return "AVX512-HI16";
    case XCOMP_PT:             return "PT";
    case XCOMP_PKRU:           return "PKRU";
    case XCOMP_PASID:          return "PASID";
    case XCOMP_CET_U:          return "CET-U";
    case XCOMP_CET_S:          return "CET-S";
    case XCOMP_HDC:            return "HDC";
    case XCOMP_UINTR:          return "UINTR";
    case XCOMP_LBR:            return "LBR";
    case XCOMP_HWP:            return "HWP";
    case XCOMP_AMX_TILECFG:    return "AMX-TILECFG";
    case XCOMP_AMX_TILEDATA:   return "AMX-TILEDATA";
    default:                    return "unknown";
    }
}

/* ===========================================================================
 * Internal Helpers
 * ===========================================================================
 */

/**
 * xsave_enumerate_component - Query CPUID for a single XSAVE component
 * @index: Component bit index (2..XCOMP_MAX-1)
 * @comp:  Output component descriptor
 *
 * Subleaf 'index' of CPUID leaf 0x0D returns:
 *   EAX = size, EBX = offset, ECX[0] = supervisor, ECX[1] = align64
 */
static void xsave_enumerate_component(uint32_t index,
                                       xsave_component_t *comp)
{
    uint32_t eax, ebx, ecx, edx;

    comp->index = index;
    comp->name = xsave_component_name(index);

    xsave_cpuid(CPUID_XSAVE_LEAF, index, &eax, &ebx, &ecx, &edx);

    comp->size = eax;
    comp->offset = ebx;
    comp->supervisor = !!(ecx & BIT(0));
    comp->align = (ecx & BIT(1)) ? 64 : 1;
    comp->supported = (eax > 0);
    comp->compact_offset = 0;  /* Computed later */
}

/**
 * xsave_compute_compact_offsets - Calculate compact format offsets
 *
 * In compact (XSAVEC/XSAVES) format, components are packed
 * sequentially with alignment padding rather than at fixed offsets.
 */
static void xsave_compute_compact_offsets(void)
{
    uint32_t offset = XSAVE_MIN_SIZE;
    uint32_t i;

    for (i = 2; i < XCOMP_MAX; i++) {
        xsave_component_t *c = &g_xsave.components[i];
        if (!c->supported || c->size == 0)
            continue;

        /* Align if required */
        if (c->align > 1)
            offset = ALIGN_UP(offset, c->align);

        c->compact_offset = offset;
        offset += c->size;
    }

    g_xsave.compact_size = offset;
}

/* ===========================================================================
 * Public API - Detection and Initialization
 * ===========================================================================
 */

/**
 * xsave_detect - Query CPUID leaf 0xD for all supported XSAVE components
 *
 * Enumerates all XSAVE state components, recording their sizes,
 * offsets, and alignment requirements.  Detects XSAVE feature
 * variants (XSAVEOPT, XSAVEC, XSAVES).
 *
 * @return 0 on success, -ENOSYS if XSAVE not supported
 */
int xsave_detect(void)
{
    uint32_t eax, ebx, ecx, edx;
    uint32_t i;

    if (g_xsave.initialized)
        return 0;

    memset(&g_xsave, 0, sizeof(g_xsave));

    /* Check XSAVE support via CPUID.01H:ECX[26] */
    xsave_cpuid(1, 0, &eax, &ebx, &ecx, &edx);
    if (!(ecx & BIT(26))) {
        pr_info("xsave: XSAVE not supported by CPU\n");
        g_xsave.xsave_supported = false;
        g_xsave.initialized = true;
        return -ENOSYS;
    }
    g_xsave.xsave_supported = true;

    /* Leaf 0xD, subleaf 0: supported user-state components */
    xsave_cpuid(CPUID_XSAVE_LEAF, 0, &eax, &ebx, &ecx, &edx);
    g_xsave.user_mask = ((uint64_t)edx << 32) | eax;
    g_xsave.standard_size = ecx;  /* Max size for all enabled components */

    if (g_xsave.standard_size > XSAVE_MAX_SIZE)
        g_xsave.standard_size = XSAVE_MAX_SIZE;

    /* Leaf 0xD, subleaf 1: XSAVE feature flags + supervisor components */
    xsave_cpuid(CPUID_XSAVE_LEAF, 1, &eax, &ebx, &ecx, &edx);
    g_xsave.xsaveopt_supported = !!(eax & XSAVE_FEAT_XSAVEOPT);
    g_xsave.xsavec_supported   = !!(eax & XSAVE_FEAT_XSAVEC);
    g_xsave.xsaves_supported   = !!(eax & XSAVE_FEAT_XSAVES);
    g_xsave.xfd_supported      = !!(eax & XSAVE_FEAT_XFD);
    g_xsave.supervisor_mask     = ((uint64_t)edx << 32) | ecx;

    g_xsave.supported_mask = g_xsave.user_mask | g_xsave.supervisor_mask;

    /* x87 and SSE are always at fixed positions in the legacy area */
    g_xsave.components[XCOMP_X87].index = XCOMP_X87;
    g_xsave.components[XCOMP_X87].size = 160;
    g_xsave.components[XCOMP_X87].offset = 0;
    g_xsave.components[XCOMP_X87].align = 1;
    g_xsave.components[XCOMP_X87].supported = true;
    g_xsave.components[XCOMP_X87].supervisor = false;
    g_xsave.components[XCOMP_X87].name = "x87";

    g_xsave.components[XCOMP_SSE].index = XCOMP_SSE;
    g_xsave.components[XCOMP_SSE].size = 256;
    g_xsave.components[XCOMP_SSE].offset = 160;
    g_xsave.components[XCOMP_SSE].align = 16;
    g_xsave.components[XCOMP_SSE].supported = true;
    g_xsave.components[XCOMP_SSE].supervisor = false;
    g_xsave.components[XCOMP_SSE].name = "SSE";

    /* Enumerate extended components (indices 2..XCOMP_MAX-1) */
    g_xsave.nr_components = 2;
    for (i = 2; i < XCOMP_MAX; i++) {
        if (g_xsave.supported_mask & (1ULL << i)) {
            xsave_enumerate_component(i, &g_xsave.components[i]);
            if (g_xsave.components[i].supported)
                g_xsave.nr_components++;
        }
    }

    /* Compute compact format offsets */
    xsave_compute_compact_offsets();

    pr_info("xsave: initialized (%u components, std_size=%u, "
            "compact_size=%u)\n",
            g_xsave.nr_components, g_xsave.standard_size,
            g_xsave.compact_size);
    pr_info("xsave: user_mask=0x%llx supervisor_mask=0x%llx\n",
            g_xsave.user_mask, g_xsave.supervisor_mask);
    pr_info("xsave: XSAVEOPT=%u XSAVEC=%u XSAVES=%u XFD=%u\n",
            g_xsave.xsaveopt_supported, g_xsave.xsavec_supported,
            g_xsave.xsaves_supported, g_xsave.xfd_supported);

    g_xsave.initialized = true;
    return 0;
}

/* ===========================================================================
 * Public API - Area Size Calculation
 * ===========================================================================
 */

/**
 * xsave_area_size - Get the required XSAVE area size
 * @compact: If true, return the compact (XSAVEC) format size
 *
 * @return Area size in bytes
 */
uint32_t xsave_area_size(bool compact)
{
    if (!g_xsave.initialized || !g_xsave.xsave_supported)
        return XSAVE_LEGACY_SIZE;

    if (compact && g_xsave.xsavec_supported)
        return g_xsave.compact_size;

    return g_xsave.standard_size;
}

/**
 * xsave_area_size_for_mask - Calculate area size for a specific component mask
 * @mask:    Component bitmask
 * @compact: Use compact format
 *
 * @return Required size in bytes
 */
uint32_t xsave_area_size_for_mask(uint64_t mask, bool compact)
{
    uint32_t i;
    uint32_t size;

    if (!g_xsave.initialized)
        return XSAVE_LEGACY_SIZE;

    /* Base: legacy area + header */
    size = XSAVE_MIN_SIZE;

    if (compact) {
        for (i = 2; i < XCOMP_MAX; i++) {
            const xsave_component_t *comp = &g_xsave.components[i];

            if (!comp->supported || !(mask & (1ULL << i)))
                continue;

            if (comp->align > 1)
                size = ALIGN_UP(size, comp->align);
            size += comp->size;
        }
    } else {
        for (i = 2; i < XCOMP_MAX; i++) {
            const xsave_component_t *comp = &g_xsave.components[i];
            uint32_t end;

            if (!comp->supported || !(mask & (1ULL << i)))
                continue;

            end = comp->offset + comp->size;
            if (end > size)
                size = end;
        }
    }

    return size;
}

/* ===========================================================================
 * Public API - Per-vCPU XSAVE Area Allocation
 * ===========================================================================
 */

/**
 * xsave_alloc_area - Allocate an XSAVE area for a vCPU
 * @mask: Component mask to support (0 for all supported)
 * @size: Output: actual allocated size
 *
 * Allocates a properly aligned, zeroed XSAVE area.  The zeroed header
 * (xstate_bv = 0) triggers XRSTOR init optimization for all components.
 *
 * @return Pointer to allocated area, or NULL on failure
 */
void *xsave_alloc_area(uint64_t mask, uint32_t *size)
{
    uint32_t area_size;
    void *area;

    if (!g_xsave.initialized || !g_xsave.xsave_supported)
        return NULL;

    if (mask == 0)
        mask = g_xsave.supported_mask;
    else
        mask &= g_xsave.supported_mask;

    area_size = xsave_area_size_for_mask(mask, g_xsave.xsavec_supported);
    if (area_size < XSAVE_MIN_SIZE)
        area_size = XSAVE_MIN_SIZE;

    /* Use page allocator for large areas (AMX) or heap for small */
    if (area_size > PAGE_SIZE) {
        uint32_t pages = (area_size + PAGE_SIZE - 1) / PAGE_SIZE;
        area = page_alloc_contiguous(pages);
        if (area)
            memset(area, 0, pages * PAGE_SIZE);
        area_size = pages * PAGE_SIZE;
    } else {
        area = kzalloc(area_size + XSAVE_ALIGNMENT);
    }

    if (!area) {
        pr_err("xsave: failed to allocate %u byte area\n", area_size);
        return NULL;
    }

    if (size)
        *size = area_size;

    pr_debug("xsave: allocated %u byte area at %p for mask 0x%llx\n",
             area_size, area, mask);

    return area;
}

/**
 * xsave_free_area - Free a previously allocated XSAVE area
 * @area: Area to free (NULL-safe)
 */
void xsave_free_area(void *area)
{
    if (area)
        kfree(area);
}

/**
 * xsave_init_area - Initialize an XSAVE area to processor reset state
 * @area: XSAVE area to initialize
 * @size: Size of the area
 *
 * Sets the area to the processor's initial state:
 *   FCW = 0x037F, MXCSR = 0x1F80, all registers zeroed,
 *   XSAVE header xstate_bv = 0 (triggers init optimization).
 */
void xsave_init_area(void *area, uint32_t size)
{
    uint16_t *fcw;
    uint32_t *mxcsr, *mxcsr_mask;

    if (!area || size < XSAVE_MIN_SIZE)
        return;

    memset(area, 0, size);

    /* x87 FCW at offset 0 */
    fcw = (uint16_t *)area;
    *fcw = FCW_DEFAULT;

    /* MXCSR at offset 24 */
    mxcsr = (uint32_t *)((uint8_t *)area + 24);
    *mxcsr = MXCSR_DEFAULT;

    /* MXCSR_MASK at offset 28 */
    mxcsr_mask = (uint32_t *)((uint8_t *)area + 28);
    *mxcsr_mask = 0x0000FFFF;

    /*
     * XSAVE header at offset 512 is zeroed:
     *   xstate_bv = 0 means all components use init optimization.
     *   xcomp_bv  = 0 means standard (non-compact) format.
     */
}

/* ===========================================================================
 * Public API - Save and Restore
 * ===========================================================================
 */

/**
 * xsave_save - Save extended state to an XSAVE area
 * @area: Destination area (must be 64-byte aligned)
 * @mask: Components to save
 *
 * Uses the best available XSAVE variant for optimal performance.
 */
void xsave_save(void *area, uint64_t mask)
{
    if (!area || !g_xsave.initialized || !g_xsave.xsave_supported)
        return;

    mask &= g_xsave.supported_mask;

    if (g_xsave.xsaves_supported) {
        do_xsaves64(area, mask);
    } else if (g_xsave.xsavec_supported) {
        do_xsavec64(area, mask);
    } else if (g_xsave.xsaveopt_supported) {
        do_xsaveopt64(area, mask);
    } else {
        do_xsave64(area, mask);
    }
}

/**
 * xsave_restore - Restore extended state from an XSAVE area
 * @area: Source area (must be 64-byte aligned)
 * @mask: Components to restore
 */
void xsave_restore(const void *area, uint64_t mask)
{
    if (!area || !g_xsave.initialized || !g_xsave.xsave_supported)
        return;

    mask &= g_xsave.supported_mask;

    if (g_xsave.xsaves_supported) {
        do_xrstors64(area, mask);
    } else {
        do_xrstor64(area, mask);
    }
}

/**
 * xsave_save_user - Save only user-state components
 * @area: Destination XSAVE area
 */
void xsave_save_user(void *area)
{
    xsave_save(area, g_xsave.user_mask);
}

/**
 * xsave_restore_user - Restore only user-state components
 * @area: Source XSAVE area
 */
void xsave_restore_user(const void *area)
{
    xsave_restore(area, g_xsave.user_mask);
}

/* ===========================================================================
 * Public API - XCR0 Management
 * ===========================================================================
 */

/**
 * xsave_set_xcr0 - Set the XCR0 register (controls XSAVE user components)
 * @mask: New XCR0 value
 *
 * Validates the mask before writing: x87+SSE must always be set,
 * AVX-512 sub-components must be all-or-nothing, and only supported
 * bits may be set.
 *
 * @return 0 on success, -EINVAL if invalid mask
 */
int xsave_set_xcr0(uint64_t mask)
{
    uint64_t avx512_bits;

    if (!g_xsave.initialized || !g_xsave.xsave_supported)
        return -EINVAL;

    /* x87 + SSE must always be set */
    if ((mask & 0x3) != 0x3)
        return -EINVAL;

    /* Only allow supported user-state bits */
    if (mask & ~g_xsave.user_mask)
        return -EINVAL;

    /* AVX requires SSE */
    if ((mask & BIT(2)) && !(mask & BIT(1)))
        return -EINVAL;

    /* AVX-512 requires AVX and all three sub-components together */
    avx512_bits = BIT(5) | BIT(6) | BIT(7);
    if (mask & avx512_bits) {
        if (!(mask & BIT(2)))
            return -EINVAL;
        if ((mask & avx512_bits) != avx512_bits)
            return -EINVAL;
    }

    /* AMX requires both TILECFG and TILEDATA */
    if ((mask & BIT(17)) || (mask & BIT(18))) {
        if (!((mask & BIT(17)) && (mask & BIT(18))))
            return -EINVAL;
    }

    do_xsetbv(0, mask);
    return 0;
}

/**
 * xsave_get_xcr0 - Read the current XCR0 register value
 *
 * @return Current XCR0 value
 */
uint64_t xsave_get_xcr0(void)
{
    if (!g_xsave.initialized || !g_xsave.xsave_supported)
        return 0x3;  /* x87 + SSE minimum */

    return do_xgetbv(0);
}

/* ===========================================================================
 * Public API - Component-Level Operations
 * ===========================================================================
 */

/**
 * xsave_get_component - Get the descriptor for a specific component
 * @index: Component bit index
 * @comp:  Output component descriptor
 *
 * @return 0 on success, -EINVAL on bad index, -ENOENT if not supported
 */
int xsave_get_component(uint32_t index, xsave_component_t *comp)
{
    if (!g_xsave.initialized || !comp)
        return -EINVAL;

    if (index >= XCOMP_MAX)
        return -EINVAL;

    if (!g_xsave.components[index].supported)
        return -ENOENT;

    *comp = g_xsave.components[index];
    return 0;
}

/**
 * xsave_get_component_offset - Get the offset of a component in the area
 * @index:   Component bit index
 * @compact: If true, return the compact format offset
 *
 * @return Offset in bytes, or 0 if not supported
 */
uint32_t xsave_get_component_offset(uint32_t index, bool compact)
{
    if (!g_xsave.initialized || index >= XCOMP_MAX)
        return 0;

    if (!g_xsave.components[index].supported)
        return 0;

    if (compact && g_xsave.xsavec_supported)
        return g_xsave.components[index].compact_offset;

    return g_xsave.components[index].offset;
}

/**
 * xsave_get_component_size - Get the size of a specific component
 * @index: Component bit index
 *
 * @return Size in bytes, or 0 if not supported
 */
uint32_t xsave_get_component_size(uint32_t index)
{
    if (!g_xsave.initialized || index >= XCOMP_MAX)
        return 0;

    return g_xsave.components[index].size;
}

/**
 * xsave_copy_component - Copy a single component between XSAVE areas
 * @dst:     Destination XSAVE area
 * @src:     Source XSAVE area
 * @index:   Component bit index
 * @compact: Use compact format offsets
 *
 * @return 0 on success, negative errno on failure
 */
int xsave_copy_component(void *dst, const void *src, uint32_t index,
                          bool compact)
{
    uint32_t offset, size;

    if (!dst || !src)
        return -EINVAL;

    if (!g_xsave.initialized || index >= XCOMP_MAX)
        return -EINVAL;

    if (!g_xsave.components[index].supported)
        return -ENOENT;

    offset = xsave_get_component_offset(index, compact);
    size = g_xsave.components[index].size;

    if (size == 0)
        return -ENOENT;

    memcpy((uint8_t *)dst + offset, (const uint8_t *)src + offset, size);
    return 0;
}

/**
 * xsave_clear_component - Zero a single component in an XSAVE area
 * @area:    XSAVE area
 * @index:   Component bit index
 * @compact: Use compact format offsets
 *
 * Also clears the corresponding bit in the xstate_bv header field.
 *
 * @return 0 on success, negative errno on failure
 */
int xsave_clear_component(void *area, uint32_t index, bool compact)
{
    uint32_t offset, size;
    uint64_t *xstate_bv;

    if (!area || !g_xsave.initialized || index >= XCOMP_MAX)
        return -EINVAL;

    if (!g_xsave.components[index].supported)
        return -ENOENT;

    offset = xsave_get_component_offset(index, compact);
    size = g_xsave.components[index].size;

    if (size == 0)
        return -ENOENT;

    memset((uint8_t *)area + offset, 0, size);

    /* Clear the xstate_bv bit in the XSAVE header */
    xstate_bv = (uint64_t *)((uint8_t *)area + XSAVE_HEADER_OFFSET +
                              XHDR_XSTATE_BV_OFF);
    *xstate_bv &= ~(1ULL << index);

    return 0;
}

/* ===========================================================================
 * Public API - Guest Mask Computation
 * ===========================================================================
 */

/**
 * xsave_set_guest_mask - Compute the XSAVE mask to expose to a guest
 * @host_mask:      Host-supported component mask
 * @guest_features: Guest-requested feature flags
 *
 * Filters the host mask to only include components the guest should
 * see.  Always includes x87+SSE.  Grouped components (AVX-512, MPX,
 * AMX) are included only if all sub-components are present.
 *
 * @return Filtered guest XSAVE mask
 */
uint64_t xsave_set_guest_mask(uint64_t host_mask, uint64_t guest_features)
{
    uint64_t guest_mask = 0;

    /* x87 and SSE are always available */
    guest_mask |= (1ULL << XCOMP_X87) | (1ULL << XCOMP_SSE);

    /* AVX */
    if ((host_mask & (1ULL << XCOMP_AVX)) &&
        (guest_features & (1ULL << XCOMP_AVX)))
        guest_mask |= (1ULL << XCOMP_AVX);

    /* AVX-512 requires all three sub-components */
    if ((host_mask & (1ULL << XCOMP_AVX512_OPMASK)) &&
        (host_mask & (1ULL << XCOMP_AVX512_HI256)) &&
        (host_mask & (1ULL << XCOMP_AVX512_HI16)) &&
        (guest_features & (1ULL << XCOMP_AVX512_OPMASK))) {
        guest_mask |= (1ULL << XCOMP_AVX512_OPMASK);
        guest_mask |= (1ULL << XCOMP_AVX512_HI256);
        guest_mask |= (1ULL << XCOMP_AVX512_HI16);
    }

    /* MPX requires both BNDREGS and BNDCSR */
    if ((host_mask & (1ULL << XCOMP_MPX_BNDREGS)) &&
        (host_mask & (1ULL << XCOMP_MPX_BNDCSR)) &&
        (guest_features & (1ULL << XCOMP_MPX_BNDREGS))) {
        guest_mask |= (1ULL << XCOMP_MPX_BNDREGS);
        guest_mask |= (1ULL << XCOMP_MPX_BNDCSR);
    }

    /* PKRU */
    if ((host_mask & (1ULL << XCOMP_PKRU)) &&
        (guest_features & (1ULL << XCOMP_PKRU)))
        guest_mask |= (1ULL << XCOMP_PKRU);

    /* AMX requires both TILECFG and TILEDATA */
    if ((host_mask & (1ULL << XCOMP_AMX_TILECFG)) &&
        (host_mask & (1ULL << XCOMP_AMX_TILEDATA)) &&
        (guest_features & (1ULL << XCOMP_AMX_TILECFG))) {
        guest_mask |= (1ULL << XCOMP_AMX_TILECFG);
        guest_mask |= (1ULL << XCOMP_AMX_TILEDATA);
    }

    return guest_mask;
}

/* ===========================================================================
 * Public API - Query Functions
 * ===========================================================================
 */

/**
 * xsave_get_supported_mask - Get the bitmask of all supported components
 */
uint64_t xsave_get_supported_mask(void)
{
    return g_xsave.supported_mask;
}

/**
 * xsave_get_user_mask - Get the user-state component mask (XCR0)
 */
uint64_t xsave_get_user_mask(void)
{
    return g_xsave.user_mask;
}

/**
 * xsave_get_supervisor_mask - Get the supervisor-state component mask
 */
uint64_t xsave_get_supervisor_mask(void)
{
    return g_xsave.supervisor_mask;
}

/**
 * xsave_is_supported - Check if XSAVE is supported by the CPU
 */
bool xsave_is_supported(void)
{
    return g_xsave.xsave_supported;
}

/**
 * xsave_is_compact_supported - Check if compact format (XSAVEC) is supported
 */
bool xsave_is_compact_supported(void)
{
    return g_xsave.xsavec_supported;
}

/**
 * xsave_is_supervisor_supported - Check if XSAVES is supported
 */
bool xsave_is_supervisor_supported(void)
{
    return g_xsave.xsaves_supported;
}

/**
 * xsave_component_is_supported - Check if a specific component exists
 * @index: Component bit index
 */
bool xsave_component_is_supported(uint32_t index)
{
    if (index >= XCOMP_MAX)
        return false;
    return (g_xsave.supported_mask & (1ULL << index)) != 0;
}

/* ===========================================================================
 * Public API - Debug
 * ===========================================================================
 */

/**
 * xsave_dump - Print XSAVE configuration for debugging
 */
void xsave_dump(void)
{
    uint32_t i;

    if (!g_xsave.initialized) {
        pr_info("xsave: not initialized\n");
        return;
    }

    pr_info("=== XSAVE Configuration ===\n");
    pr_info("  XSAVE %s\n",
            g_xsave.xsave_supported ? "supported" : "not supported");
    pr_info("  Features: XSAVEOPT=%u XSAVEC=%u XSAVES=%u XFD=%u\n",
            g_xsave.xsaveopt_supported, g_xsave.xsavec_supported,
            g_xsave.xsaves_supported, g_xsave.xfd_supported);
    pr_info("  standard_size=%u compact_size=%u\n",
            g_xsave.standard_size, g_xsave.compact_size);
    pr_info("  user_mask=0x%llx supervisor=0x%llx\n",
            g_xsave.user_mask, g_xsave.supervisor_mask);

    pr_info("  Components (%u):\n", g_xsave.nr_components);
    for (i = 0; i < XCOMP_MAX; i++) {
        xsave_component_t *c = &g_xsave.components[i];
        if (!c->supported)
            continue;
        pr_info("    [%2u] %-16s size=%5u off=%5u compact_off=%5u "
                "align=%2u %s\n",
                i, c->name, c->size, c->offset, c->compact_offset,
                c->align, c->supervisor ? "supervisor" : "user");
    }

    if (g_xsave.xsave_supported)
        pr_info("  Current XCR0: 0x%llx\n", xsave_get_xcr0());

    pr_info("=== End XSAVE Configuration ===\n");
}
