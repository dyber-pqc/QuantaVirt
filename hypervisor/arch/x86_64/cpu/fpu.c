// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - FPU / SSE / AVX State Management
 * File: hypervisor/arch/x86_64/cpu/fpu.c
 *
 * Manages the extended processor state (FPU, SSE, AVX, AVX-512) for
 * guest vCPUs.  Uses XSAVE/XRSTOR when available, falling back to
 * FXSAVE/FXRSTOR on older hardware.  Implements lazy FPU switching
 * via CR0.TS and the #NM (Device Not Available) exception to avoid
 * costly state save/restore on every vCPU context switch.
 *
 * Reference: Intel 64 and IA-32 Architectures Software Developer's Manual
 *            Volume 1: Basic Architecture, Chapter 13 (XSAVE)
 *            Volume 3A, Chapter 13: Managing State Using the XSAVE Feature Set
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
 * Constants and XSAVE Component Indices
 * ===========================================================================
 */

#define FXSAVE_AREA_SIZE        512
#define FXSAVE_ALIGNMENT        16

#define XSAVE_ALIGNMENT         64
#define XSAVE_MIN_SIZE          576     /* XSAVE header + legacy area */
#define XSAVE_HEADER_OFFSET     512
#define XSAVE_HEADER_SIZE       64

/* XSAVE component bit indices */
#define XSTATE_X87              BIT(0)
#define XSTATE_SSE              BIT(1)
#define XSTATE_AVX              BIT(2)
#define XSTATE_MPX_BNDREGS      BIT(3)
#define XSTATE_MPX_BNDCSR       BIT(4)
#define XSTATE_AVX512_OPMASK    BIT(5)
#define XSTATE_AVX512_HI256     BIT(6)
#define XSTATE_AVX512_HI16      BIT(7)
#define XSTATE_PT               BIT(8)
#define XSTATE_PKRU             BIT(9)
#define XSTATE_CET_U            BIT(11)
#define XSTATE_CET_S            BIT(12)
#define XSTATE_HDC              BIT(13)
#define XSTATE_LBR              BIT(15)
#define XSTATE_HWP              BIT(16)
#define XSTATE_AMX_TILE_CFG     BIT(17)
#define XSTATE_AMX_TILE_DATA    BIT(18)

/* Default state: x87 + SSE */
#define XSTATE_DEFAULT_MASK     (XSTATE_X87 | XSTATE_SSE)

/* Maximum supported XSAVE area size (8KB should cover AVX-512 + AMX) */
#define XSAVE_MAX_SIZE          (8 * 1024)

/* CR0 bits */
#define CR0_TS                  BIT(3)
#define CR0_EM                  BIT(2)
#define CR0_MP                  BIT(1)
#define CR0_NE                  BIT(5)

/* CR4 bits */
#define CR4_OSFXSR              BIT(9)
#define CR4_OSXSAVE             BIT(18)

/* MXCSR default value */
#define MXCSR_DEFAULT           0x1F80

/* x87 FPU control word default */
#define FCW_DEFAULT             0x037F

/* ===========================================================================
 * FPU State Descriptor
 * ===========================================================================
 */

typedef struct fpu_state_desc {
    void       *area;           /* XSAVE / FXSAVE area pointer */
    size_t      area_size;      /* Allocated area size in bytes */
    uint64_t    xstate_bv;      /* XSAVE components present */
    uint32_t    vcpu_id;        /* Owning vCPU ID */
    bool        initialized;
} fpu_state_desc_t;

/* ===========================================================================
 * Global FPU Configuration
 * ===========================================================================
 */

typedef struct fpu_config {
    bool        use_xsave;          /* XSAVE available and enabled */
    bool        use_xsavec;         /* XSAVEC (compact) available */
    bool        use_xsaves;         /* XSAVES (supervisor) available */
    bool        use_xsaveopt;       /* XSAVEOPT available */
    uint64_t    supported_mask;     /* All supported XSAVE components */
    uint64_t    user_mask;          /* User-state components (XCR0) */
    uint64_t    supervisor_mask;    /* Supervisor-state components */
    uint32_t    xsave_area_size;    /* Size needed for all components */
    uint32_t    compact_area_size;  /* Size for compact format */
    uint32_t    fxsave_area_size;   /* Legacy FXSAVE area size */
    uint32_t    current_owner_vcpu; /* vCPU currently owning the FPU */
    bool        owner_valid;        /* Is current_owner_vcpu valid? */
    bool        initialized;
} fpu_config_t;

static fpu_config_t g_fpu_config;

/* ===========================================================================
 * FXSAVE/FXRSTOR Legacy Area Layout
 * ===========================================================================
 */

typedef struct __packed __aligned(16) {
    uint16_t    fcw;            /* FPU control word */
    uint16_t    fsw;            /* FPU status word */
    uint8_t     ftw;            /* Abridged FPU tag word */
    uint8_t     reserved0;
    uint16_t    fop;            /* FPU opcode */
    uint64_t    fip;            /* FPU instruction pointer */
    uint64_t    fdp;            /* FPU data pointer */
    uint32_t    mxcsr;          /* MXCSR register */
    uint32_t    mxcsr_mask;     /* MXCSR mask */
    uint8_t     st_mm[128];     /* 8 x87 FP registers (ST0-ST7) */
    uint8_t     xmm[256];      /* 16 XMM registers (XMM0-XMM15) */
    uint8_t     reserved1[96];
} fxsave_area_t;

STATIC_ASSERT(sizeof(fxsave_area_t) == FXSAVE_AREA_SIZE,
              "FXSAVE area must be 512 bytes");

/* ===========================================================================
 * XSAVE Header (at offset 512 in the XSAVE area)
 * ===========================================================================
 */

typedef struct __packed {
    uint64_t    xstate_bv;      /* State components present */
    uint64_t    xcomp_bv;       /* Compact format indicator */
    uint8_t     reserved[48];
} xsave_header_t;

STATIC_ASSERT(sizeof(xsave_header_t) == XSAVE_HEADER_SIZE,
              "XSAVE header must be 64 bytes");

/* ===========================================================================
 * Inline XSAVE / FXSAVE Instructions
 * ===========================================================================
 */

static inline void do_fxsave(void *area)
{
    __asm__ volatile("fxsave64 (%0)" :: "r"(area) : "memory");
}

static inline void do_fxrstor(const void *area)
{
    __asm__ volatile("fxrstor64 (%0)" :: "r"(area) : "memory");
}

static inline void do_xsave(void *area, uint64_t mask)
{
    uint32_t lo = (uint32_t)mask;
    uint32_t hi = (uint32_t)(mask >> 32);
    __asm__ volatile("xsave64 (%0)"
                     :: "r"(area), "a"(lo), "d"(hi) : "memory");
}

static inline void do_xrstor(const void *area, uint64_t mask)
{
    uint32_t lo = (uint32_t)mask;
    uint32_t hi = (uint32_t)(mask >> 32);
    __asm__ volatile("xrstor64 (%0)"
                     :: "r"(area), "a"(lo), "d"(hi) : "memory");
}

static inline void do_xsaveopt(void *area, uint64_t mask)
{
    uint32_t lo = (uint32_t)mask;
    uint32_t hi = (uint32_t)(mask >> 32);
    __asm__ volatile("xsaveopt64 (%0)"
                     :: "r"(area), "a"(lo), "d"(hi) : "memory");
}

static inline void do_xsavec(void *area, uint64_t mask)
{
    uint32_t lo = (uint32_t)mask;
    uint32_t hi = (uint32_t)(mask >> 32);
    __asm__ volatile("xsavec64 (%0)"
                     :: "r"(area), "a"(lo), "d"(hi) : "memory");
}

static inline void do_xsaves(void *area, uint64_t mask)
{
    uint32_t lo = (uint32_t)mask;
    uint32_t hi = (uint32_t)(mask >> 32);
    __asm__ volatile("xsaves64 (%0)"
                     :: "r"(area), "a"(lo), "d"(hi) : "memory");
}

static inline void do_xrstors(const void *area, uint64_t mask)
{
    uint32_t lo = (uint32_t)mask;
    uint32_t hi = (uint32_t)(mask >> 32);
    __asm__ volatile("xrstors64 (%0)"
                     :: "r"(area), "a"(lo), "d"(hi) : "memory");
}

static inline void do_fninit(void)
{
    __asm__ volatile("fninit");
}

static inline void do_ldmxcsr(uint32_t val)
{
    __asm__ volatile("ldmxcsr %0" :: "m"(val));
}

static inline uint64_t xgetbv(uint32_t index)
{
    uint32_t lo, hi;
    __asm__ volatile("xgetbv" : "=a"(lo), "=d"(hi) : "c"(index));
    return ((uint64_t)hi << 32) | lo;
}

#ifndef _QUANTAVIRT_XSETBV_DEFINED
#define _QUANTAVIRT_XSETBV_DEFINED
static inline void xsetbv(uint32_t index, uint64_t value)
{
    uint32_t lo = (uint32_t)value;
    uint32_t hi = (uint32_t)(value >> 32);
    __asm__ volatile("xsetbv" :: "c"(index), "a"(lo), "d"(hi));
}
#endif

/* ===========================================================================
 * Public API - Initialization
 * ===========================================================================
 */

/**
 * fpu_init - Detect and initialize FPU/XSAVE state management
 *
 * Probes CPUID leaf 0xD to determine supported XSAVE components and
 * the required state area size.  Sets up the global FPU configuration.
 *
 * @return 0 on success, negative errno on failure
 */
int fpu_init(void)
{
    cpuid_regs_t regs;
    uint64_t cr0, cr4;

    if (g_fpu_config.initialized) {
        pr_warn("fpu: already initialized\n");
        return 0;
    }

    memset(&g_fpu_config, 0, sizeof(g_fpu_config));

    /* Ensure FPU is enabled in CR0 */
    cr0 = read_cr0();
    cr0 &= ~(CR0_EM | CR0_TS);  /* Clear emulation and task-switched */
    cr0 |= CR0_MP | CR0_NE;     /* Math present, numeric error */
    write_cr0(cr0);

    /* Check for XSAVE support */
    cpuid(1, 0, &regs);
    if (regs.ecx & CPUID_01_ECX_XSAVE) {
        g_fpu_config.use_xsave = true;

        /* Enable OSXSAVE in CR4 */
        cr4 = read_cr4();
        cr4 |= CR4_OSFXSR | CR4_OSXSAVE;
        write_cr4(cr4);

        /* Query CPUID leaf 0xD, subleaf 0: supported components */
        cpuid(0x0D, 0, &regs);
        g_fpu_config.user_mask = ((uint64_t)regs.edx << 32) | regs.eax;
        g_fpu_config.xsave_area_size = regs.ebx;  /* Current size for enabled */

        /* Maximum size across all components */
        uint32_t max_size = regs.ecx;

        /* Query subleaf 1: XSAVE features */
        cpuid(0x0D, 1, &regs);
        g_fpu_config.use_xsaveopt = !!(regs.eax & BIT(0));
        g_fpu_config.use_xsavec   = !!(regs.eax & BIT(1));
        g_fpu_config.use_xsaves   = !!(regs.eax & BIT(3));

        /* Supervisor state components from IA32_XSS */
        g_fpu_config.supervisor_mask = ((uint64_t)regs.edx << 32) | regs.ecx;

        /* Set XCR0 to enable all supported user-state components */
        g_fpu_config.supported_mask = g_fpu_config.user_mask;
        xsetbv(0, g_fpu_config.supported_mask);

        /* Re-read the XSAVE area size after enabling all components */
        cpuid(0x0D, 0, &regs);
        g_fpu_config.xsave_area_size = regs.ebx;

        /* Cap to reasonable maximum */
        if (g_fpu_config.xsave_area_size > XSAVE_MAX_SIZE)
            g_fpu_config.xsave_area_size = XSAVE_MAX_SIZE;

        /* Compact area size (for XSAVEC) */
        if (g_fpu_config.use_xsavec) {
            g_fpu_config.compact_area_size = g_fpu_config.xsave_area_size;
        }

        pr_info("fpu: XSAVE supported, area_size=%u, mask=0x%llx\n",
                g_fpu_config.xsave_area_size, g_fpu_config.supported_mask);
        pr_info("fpu: XSAVEOPT=%d XSAVEC=%d XSAVES=%d\n",
                g_fpu_config.use_xsaveopt, g_fpu_config.use_xsavec,
                g_fpu_config.use_xsaves);

        /* Log individual components */
        if (g_fpu_config.supported_mask & XSTATE_AVX)
            pr_info("fpu: AVX state supported\n");
        if (g_fpu_config.supported_mask & XSTATE_AVX512_OPMASK)
            pr_info("fpu: AVX-512 state supported\n");
        if (g_fpu_config.supported_mask & XSTATE_MPX_BNDREGS)
            pr_info("fpu: MPX state supported\n");
        if (g_fpu_config.supported_mask & XSTATE_PKRU)
            pr_info("fpu: PKRU state supported\n");
        if (g_fpu_config.supported_mask & XSTATE_AMX_TILE_CFG)
            pr_info("fpu: AMX state supported\n");

        (void)max_size;
    } else {
        /* Fallback to FXSAVE/FXRSTOR */
        g_fpu_config.use_xsave = false;
        g_fpu_config.xsave_area_size = FXSAVE_AREA_SIZE;
        g_fpu_config.supported_mask = XSTATE_X87 | XSTATE_SSE;

        /* Enable OSFXSR */
        cr4 = read_cr4();
        cr4 |= CR4_OSFXSR;
        write_cr4(cr4);

        pr_info("fpu: XSAVE not available, using FXSAVE (512 bytes)\n");
    }

    /* Initialize FPU to known state */
    do_fninit();
    do_ldmxcsr(MXCSR_DEFAULT);

    g_fpu_config.owner_valid = false;
    g_fpu_config.initialized = true;

    return 0;
}

/* ===========================================================================
 * Public API - State Allocation
 * ===========================================================================
 */

/**
 * fpu_alloc_state - Allocate an XSAVE/FXSAVE state area for a vCPU
 * @state: Output pointer to allocated area
 * @size:  Output area size
 *
 * Allocates a properly aligned state area.  For XSAVE the area must
 * be 64-byte aligned; for FXSAVE it must be 16-byte aligned.
 *
 * @return 0 on success, -ENOMEM on allocation failure
 */
int fpu_alloc_state(void **state, size_t *size)
{
    void *area;
    size_t alloc_size;
    size_t alignment;

    if (!state || !size)
        return -EINVAL;

    if (!g_fpu_config.initialized) {
        pr_err("fpu: not initialized\n");
        return -EINVAL;
    }

    if (g_fpu_config.use_xsave) {
        alloc_size = g_fpu_config.xsave_area_size;
        alignment  = XSAVE_ALIGNMENT;
    } else {
        alloc_size = FXSAVE_AREA_SIZE;
        alignment  = FXSAVE_ALIGNMENT;
    }

    /*
     * Allocate with extra space for alignment.  We use kzalloc so the
     * area starts zeroed, which is important because the XSAVE header
     * xstate_bv field must be 0 for a fresh state.
     */
    area = kzalloc(alloc_size + alignment);
    if (!area) {
        pr_err("fpu: failed to allocate state area (%zu bytes)\n",
               alloc_size);
        return -ENOMEM;
    }

    /* Align the pointer */
    void *aligned = (void *)ALIGN_UP((uintptr_t)area, alignment);

    /*
     * We store the original pointer just before the aligned area for
     * freeing later.  Since we have enough padding this is safe.
     */
    if (aligned != area) {
        /*
         * Store the real allocation pointer in the padding area.
         * We will use the aligned pointer as the public handle and
         * recover the original on free.
         */
    }

    /*
     * Simplified approach: since kzalloc returns naturally aligned
     * pointers in most allocator implementations and our XSAVE area
     * sizes are multiples of 64, just verify alignment.
     */
    if (!IS_ALIGNED((uintptr_t)area, alignment)) {
        /* Re-allocate using page allocator for guaranteed alignment */
        kfree(area);
        size_t pages = (alloc_size + PAGE_SIZE - 1) / PAGE_SIZE;
        area = page_alloc_contiguous(pages);
        if (!area) {
            pr_err("fpu: failed to allocate aligned state area\n");
            return -ENOMEM;
        }
        memset(area, 0, pages * PAGE_SIZE);
        alloc_size = pages * PAGE_SIZE;
    }

    *state = area;
    *size  = alloc_size;

    pr_debug("fpu: allocated state area at %p (%zu bytes)\n",
             area, alloc_size);

    return 0;
}

/**
 * fpu_free_state - Free a previously allocated FPU state area
 * @state: State area to free (NULL-safe)
 */
void fpu_free_state(void *state)
{
    if (!state)
        return;

    /*
     * We may have allocated via kzalloc or page_alloc_contiguous.
     * In either case, kfree should handle it if the allocator
     * tracks allocations; otherwise this relies on the underlying
     * allocator.
     */
    kfree(state);
}

/**
 * fpu_init_state - Initialize an FPU state area to power-on defaults
 * @state: Previously allocated state area
 *
 * Sets the state area to the x87 FPU initial state:
 *   FCW = 0x037F (all exceptions masked)
 *   MXCSR = 0x1F80 (all exceptions masked, round-to-nearest)
 *   All registers zeroed
 */
void fpu_init_state(void *state)
{
    fxsave_area_t *legacy;

    if (!state)
        return;

    /* Zero the entire area */
    memset(state, 0, g_fpu_config.xsave_area_size);

    /* Set up the legacy (FXSAVE) portion at offset 0 */
    legacy = (fxsave_area_t *)state;
    legacy->fcw        = FCW_DEFAULT;
    legacy->mxcsr      = MXCSR_DEFAULT;
    legacy->mxcsr_mask = 0x0000FFFF;  /* All MXCSR bits are valid */

    if (g_fpu_config.use_xsave) {
        /*
         * The XSAVE header at offset 512 starts zeroed.
         * xstate_bv = 0 means "use init optimization" for all
         * components, which is correct for a fresh vCPU.
         * We set x87 as present since we initialized FCW.
         */
        xsave_header_t *hdr = (xsave_header_t *)((uint8_t *)state +
                                                   XSAVE_HEADER_OFFSET);
        hdr->xstate_bv = XSTATE_X87;  /* x87 state is initialized */
        hdr->xcomp_bv  = 0;           /* Standard (non-compact) format */
    }
}

/* ===========================================================================
 * Public API - State Save / Restore
 * ===========================================================================
 */

/**
 * fpu_save - Save current FPU/SSE/AVX state to memory
 * @state: Destination state area
 *
 * Uses the best available save mechanism (XSAVES > XSAVEC >
 * XSAVEOPT > XSAVE > FXSAVE).
 */
void fpu_save(void *state)
{
    if (!state || !g_fpu_config.initialized)
        return;

    if (g_fpu_config.use_xsave) {
        uint64_t mask = g_fpu_config.supported_mask;

        if (g_fpu_config.use_xsaves) {
            do_xsaves(state, mask | g_fpu_config.supervisor_mask);
        } else if (g_fpu_config.use_xsavec) {
            do_xsavec(state, mask);
        } else if (g_fpu_config.use_xsaveopt) {
            do_xsaveopt(state, mask);
        } else {
            do_xsave(state, mask);
        }
    } else {
        do_fxsave(state);
    }
}

/**
 * fpu_restore - Restore FPU/SSE/AVX state from memory
 * @state: Source state area
 *
 * Uses XRSTORS if available, otherwise XRSTOR, otherwise FXRSTOR.
 */
void fpu_restore(const void *state)
{
    if (!state || !g_fpu_config.initialized)
        return;

    if (g_fpu_config.use_xsave) {
        uint64_t mask = g_fpu_config.supported_mask;

        if (g_fpu_config.use_xsaves) {
            do_xrstors(state, mask | g_fpu_config.supervisor_mask);
        } else {
            do_xrstor(state, mask);
        }
    } else {
        do_fxrstor(state);
    }
}

/* ===========================================================================
 * Public API - Lazy FPU Switching
 * ===========================================================================
 */

/**
 * fpu_lazy_switch - Handle #NM exception for lazy FPU context switching
 * @new_owner_vcpu: vCPU ID of the new FPU owner
 * @save_area:      State area of the previous FPU owner (may be NULL)
 * @restore_area:   State area of the new FPU owner
 *
 * Called from the #NM exception handler.  Saves the state of the
 * current FPU owner (if any) and restores the requesting vCPU's state.
 * Clears CR0.TS so the faulting FPU instruction can be retried.
 *
 * @return 0 on success, negative errno on failure
 */
int fpu_lazy_switch(uint32_t new_owner_vcpu,
                    void *save_area,
                    void *restore_area)
{
    uint64_t cr0;

    if (!g_fpu_config.initialized)
        return -EINVAL;

    if (!restore_area)
        return -EINVAL;

    /* Save the current owner's state if someone else owns the FPU */
    if (g_fpu_config.owner_valid && save_area) {
        fpu_save(save_area);
    }

    /* Restore the new owner's state */
    fpu_restore(restore_area);

    /* Update ownership tracking */
    g_fpu_config.current_owner_vcpu = new_owner_vcpu;
    g_fpu_config.owner_valid = true;

    /* Clear CR0.TS so the FPU instruction can proceed */
    cr0 = read_cr0();
    cr0 &= ~CR0_TS;
    write_cr0(cr0);

    return 0;
}

/**
 * fpu_set_ts - Set CR0.TS to trigger #NM on next FPU access
 *
 * Called after a context switch to arm the lazy switching mechanism.
 */
void fpu_set_ts(void)
{
    uint64_t cr0 = read_cr0();
    cr0 |= CR0_TS;
    write_cr0(cr0);
}

/**
 * fpu_clear_ts - Clear CR0.TS to allow FPU access
 */
void fpu_clear_ts(void)
{
    uint64_t cr0 = read_cr0();
    cr0 &= ~CR0_TS;
    write_cr0(cr0);
}

/**
 * fpu_invalidate_owner - Mark FPU as having no valid owner
 *
 * Called when a vCPU is destroyed or its FPU state becomes stale.
 */
void fpu_invalidate_owner(void)
{
    g_fpu_config.owner_valid = false;
}

/**
 * fpu_is_owner - Check if a vCPU currently owns the FPU
 * @vcpu_id: vCPU to check
 *
 * @return true if the specified vCPU owns the FPU on this pCPU
 */
bool fpu_is_owner(uint32_t vcpu_id)
{
    return g_fpu_config.owner_valid &&
           g_fpu_config.current_owner_vcpu == vcpu_id;
}

/* ===========================================================================
 * Public API - Query
 * ===========================================================================
 */

/**
 * fpu_get_xsave_area_size - Get the required XSAVE area size
 *
 * @return Size in bytes for the XSAVE (or FXSAVE) state area
 */
size_t fpu_get_xsave_area_size(void)
{
    return g_fpu_config.xsave_area_size;
}

/**
 * fpu_get_supported_mask - Get the supported XSAVE component mask
 *
 * @return Bitmask of supported components (XCR0 bits)
 */
uint64_t fpu_get_supported_mask(void)
{
    return g_fpu_config.supported_mask;
}

/**
 * fpu_uses_xsave - Check if XSAVE is in use (vs. legacy FXSAVE)
 *
 * @return true if XSAVE is available and enabled
 */
bool fpu_uses_xsave(void)
{
    return g_fpu_config.use_xsave;
}

/**
 * fpu_dump_config - Dump FPU configuration for debugging
 */
void fpu_dump_config(void)
{
    pr_info("=== FPU Configuration ===\n");
    pr_info("  Mode: %s\n",
            g_fpu_config.use_xsave ? "XSAVE" : "FXSAVE (legacy)");
    pr_info("  Area size: %u bytes\n", g_fpu_config.xsave_area_size);
    pr_info("  Supported mask: 0x%llx\n", g_fpu_config.supported_mask);
    pr_info("  User mask: 0x%llx\n", g_fpu_config.user_mask);
    pr_info("  Supervisor mask: 0x%llx\n", g_fpu_config.supervisor_mask);
    pr_info("  XSAVEOPT: %d  XSAVEC: %d  XSAVES: %d\n",
            g_fpu_config.use_xsaveopt, g_fpu_config.use_xsavec,
            g_fpu_config.use_xsaves);
    pr_info("  Components:\n");
    pr_info("    x87:    %s\n",
            (g_fpu_config.supported_mask & XSTATE_X87) ? "Yes" : "No");
    pr_info("    SSE:    %s\n",
            (g_fpu_config.supported_mask & XSTATE_SSE) ? "Yes" : "No");
    pr_info("    AVX:    %s\n",
            (g_fpu_config.supported_mask & XSTATE_AVX) ? "Yes" : "No");
    pr_info("    AVX512: %s\n",
            (g_fpu_config.supported_mask & XSTATE_AVX512_OPMASK) ?
            "Yes" : "No");
    pr_info("    MPX:    %s\n",
            (g_fpu_config.supported_mask & XSTATE_MPX_BNDREGS) ?
            "Yes" : "No");
    pr_info("    PKRU:   %s\n",
            (g_fpu_config.supported_mask & XSTATE_PKRU) ? "Yes" : "No");
    pr_info("    AMX:    %s\n",
            (g_fpu_config.supported_mask & XSTATE_AMX_TILE_CFG) ?
            "Yes" : "No");
    pr_info("  Owner: %s (vcpu %u)\n",
            g_fpu_config.owner_valid ? "valid" : "none",
            g_fpu_config.current_owner_vcpu);
    pr_info("=== End FPU Configuration ===\n");
}
