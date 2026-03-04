// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - CPU Context Save/Restore
 * File: hypervisor/arch/x86_64/cpu/context.c
 *
 * Manages the full architectural state of a virtual CPU context.
 * Handles save/restore of general-purpose registers, segment registers,
 * control registers, debug registers, MSRs, and FPU/SSE state during
 * vCPU context switches.
 *
 * Reference: Intel 64 and IA-32 Architectures Software Developer's Manual
 *            Volume 3A: System Programming Guide, Part 1
 *            Chapter 2: System Architecture Overview (Register descriptions)
 *            Chapter 13: Managing State Using the XSAVE Feature Set
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/debug.h>
#include <quantavirt/compiler.h>
#include <quantavirt/vcpu.h>
#include <asm/x86_64/cpu.h>
#include <asm/x86_64/msr.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define CONTEXT_MAGIC               0x51564354  /* "QVCT" */
#define MAX_MSR_SAVE_ENTRIES        32
#define DEFAULT_RFLAGS              0x00000002  /* Reserved bit 1 always set */
#define DEFAULT_CR0                 0x00000031  /* PE | ET | NE */
#define DEFAULT_CR4                 0x00002000  /* VMXE */
#define DEFAULT_EFER                (EFER_LME | EFER_LMA | EFER_SCE | EFER_NXE)

/* Segment selector defaults for long mode */
#define DEFAULT_CS_SELECTOR         0x0008
#define DEFAULT_DS_SELECTOR         0x0010
#define DEFAULT_SS_SELECTOR         0x0010
#define DEFAULT_TR_SELECTOR         0x0018

/* GDT access byte definitions */
#define GDT_ACCESS_PRESENT          (1U << 7)
#define GDT_ACCESS_CODE_EXEC_READ   0x9A
#define GDT_ACCESS_DATA_READ_WRITE  0x92

/* Debug register defaults */
#define DEFAULT_DR6                 0xFFFF0FF0ULL
#define DEFAULT_DR7                 0x00000400ULL

/* ===========================================================================
 * Segment Descriptor
 * ===========================================================================
 */

typedef struct {
    uint16_t    selector;
    uint64_t    base;
    uint32_t    limit;
    uint32_t    access;
} segment_desc_t;

/* ===========================================================================
 * MSR Save Entry
 * ===========================================================================
 */

typedef struct {
    uint32_t    index;
    uint32_t    reserved;
    uint64_t    value;
} msr_save_entry_t;

/* ===========================================================================
 * CPU Context Structure
 * ===========================================================================
 */

typedef struct cpu_context {
    uint32_t            magic;
    uint32_t            vcpu_id;

    /* General-purpose registers */
    uint64_t            rax;
    uint64_t            rbx;
    uint64_t            rcx;
    uint64_t            rdx;
    uint64_t            rsi;
    uint64_t            rdi;
    uint64_t            rbp;
    uint64_t            rsp;
    uint64_t            r8;
    uint64_t            r9;
    uint64_t            r10;
    uint64_t            r11;
    uint64_t            r12;
    uint64_t            r13;
    uint64_t            r14;
    uint64_t            r15;
    uint64_t            rip;
    uint64_t            rflags;

    /* Segment registers (full descriptor cache) */
    segment_desc_t      cs;
    segment_desc_t      ds;
    segment_desc_t      es;
    segment_desc_t      fs;
    segment_desc_t      gs;
    segment_desc_t      ss;
    segment_desc_t      tr;
    segment_desc_t      ldtr;

    /* Descriptor table registers */
    uint64_t            gdtr_base;
    uint32_t            gdtr_limit;
    uint64_t            idtr_base;
    uint32_t            idtr_limit;

    /* Control registers */
    uint64_t            cr0;
    uint64_t            cr2;
    uint64_t            cr3;
    uint64_t            cr4;
    uint64_t            cr8;

    /* Extended feature register */
    uint64_t            efer;

    /* Debug registers */
    uint64_t            dr0;
    uint64_t            dr1;
    uint64_t            dr2;
    uint64_t            dr3;
    uint64_t            dr6;
    uint64_t            dr7;

    /* System MSRs */
    uint64_t            star;
    uint64_t            lstar;
    uint64_t            cstar;
    uint64_t            sfmask;
    uint64_t            kernel_gs_base;
    uint64_t            sysenter_cs;
    uint64_t            sysenter_esp;
    uint64_t            sysenter_eip;
    uint64_t            pat;
    uint64_t            tsc_offset;
    uint64_t            tsc_aux;

    /* Additional MSR save/restore list */
    uint32_t            nr_msr_entries;
    msr_save_entry_t    msr_entries[MAX_MSR_SAVE_ENTRIES];

    /* FPU/SSE/AVX state pointer (XSAVE area, lazily managed) */
    void               *fpu_state;
    size_t              fpu_state_size;
    bool                fpu_loaded;
    bool                fpu_dirty;

    /* Context state tracking */
    bool                initialized;
    bool                saved;
    uint64_t            switch_count;
} cpu_context_t;

/* ===========================================================================
 * Forward Declarations
 * ===========================================================================
 */

static void context_save_debug_regs(cpu_context_t *ctx);
static void context_restore_debug_regs(const cpu_context_t *ctx);
static void context_save_system_msrs(cpu_context_t *ctx);
static void context_restore_system_msrs(const cpu_context_t *ctx);
static void context_save_extra_msrs(cpu_context_t *ctx);
static void context_restore_extra_msrs(const cpu_context_t *ctx);
static void context_init_segments_long_mode(cpu_context_t *ctx);

/* ===========================================================================
 * External FPU Interface (from fpu.c)
 * ===========================================================================
 */

extern int  fpu_alloc_state(void **state, size_t *size);
extern void fpu_free_state(void *state);
extern void fpu_save(void *state);
extern void fpu_restore(const void *state);
extern void fpu_init_state(void *state);

/* ===========================================================================
 * Debug Register Save/Restore
 * ===========================================================================
 */

static inline uint64_t read_dr0(void)
{
    uint64_t val;
    __asm__ volatile("mov %%dr0, %0" : "=r"(val));
    return val;
}

static inline uint64_t read_dr1(void)
{
    uint64_t val;
    __asm__ volatile("mov %%dr1, %0" : "=r"(val));
    return val;
}

static inline uint64_t read_dr2(void)
{
    uint64_t val;
    __asm__ volatile("mov %%dr2, %0" : "=r"(val));
    return val;
}

static inline uint64_t read_dr3(void)
{
    uint64_t val;
    __asm__ volatile("mov %%dr3, %0" : "=r"(val));
    return val;
}

static inline uint64_t read_dr6(void)
{
    uint64_t val;
    __asm__ volatile("mov %%dr6, %0" : "=r"(val));
    return val;
}

static inline uint64_t read_dr7(void)
{
    uint64_t val;
    __asm__ volatile("mov %%dr7, %0" : "=r"(val));
    return val;
}

static inline void write_dr0(uint64_t val)
{
    __asm__ volatile("mov %0, %%dr0" :: "r"(val));
}

static inline void write_dr1(uint64_t val)
{
    __asm__ volatile("mov %0, %%dr1" :: "r"(val));
}

static inline void write_dr2(uint64_t val)
{
    __asm__ volatile("mov %0, %%dr2" :: "r"(val));
}

static inline void write_dr3(uint64_t val)
{
    __asm__ volatile("mov %0, %%dr3" :: "r"(val));
}

static inline void write_dr6(uint64_t val)
{
    __asm__ volatile("mov %0, %%dr6" :: "r"(val));
}

static inline void write_dr7(uint64_t val)
{
    __asm__ volatile("mov %0, %%dr7" :: "r"(val));
}

/**
 * context_save_debug_regs - Save hardware debug registers into context
 * @ctx: Target CPU context
 */
static void context_save_debug_regs(cpu_context_t *ctx)
{
    ctx->dr0 = read_dr0();
    ctx->dr1 = read_dr1();
    ctx->dr2 = read_dr2();
    ctx->dr3 = read_dr3();
    ctx->dr6 = read_dr6();
    ctx->dr7 = read_dr7();
}

/**
 * context_restore_debug_regs - Restore hardware debug registers from context
 * @ctx: Source CPU context
 */
static void context_restore_debug_regs(const cpu_context_t *ctx)
{
    write_dr0(ctx->dr0);
    write_dr1(ctx->dr1);
    write_dr2(ctx->dr2);
    write_dr3(ctx->dr3);
    write_dr6(ctx->dr6);
    write_dr7(ctx->dr7);
}

/* ===========================================================================
 * MSR Save/Restore
 * ===========================================================================
 */

/**
 * context_save_system_msrs - Save system MSRs that are not auto-loaded
 * @ctx: Target CPU context
 *
 * These MSRs must be saved/restored on every vCPU switch because they
 * form part of the guest's visible architectural state for SYSCALL/SYSRET
 * and fast system call paths.
 */
static void context_save_system_msrs(cpu_context_t *ctx)
{
    ctx->star           = rdmsr(MSR_STAR);
    ctx->lstar          = rdmsr(MSR_LSTAR);
    ctx->cstar          = rdmsr(MSR_CSTAR);
    ctx->sfmask         = rdmsr(MSR_SFMASK);
    ctx->kernel_gs_base = rdmsr(MSR_KERNEL_GS_BASE);
    ctx->sysenter_cs    = rdmsr(MSR_IA32_SYSENTER_CS);
    ctx->sysenter_esp   = rdmsr(MSR_IA32_SYSENTER_ESP);
    ctx->sysenter_eip   = rdmsr(MSR_IA32_SYSENTER_EIP);
    ctx->pat            = rdmsr(MSR_IA32_PAT);
    ctx->tsc_aux        = rdmsr(MSR_TSC_AUX);
}

/**
 * context_restore_system_msrs - Restore system MSRs from saved context
 * @ctx: Source CPU context
 */
static void context_restore_system_msrs(const cpu_context_t *ctx)
{
    wrmsr(MSR_STAR,              ctx->star);
    wrmsr(MSR_LSTAR,             ctx->lstar);
    wrmsr(MSR_CSTAR,             ctx->cstar);
    wrmsr(MSR_SFMASK,            ctx->sfmask);
    wrmsr(MSR_KERNEL_GS_BASE,   ctx->kernel_gs_base);
    wrmsr(MSR_IA32_SYSENTER_CS,  ctx->sysenter_cs);
    wrmsr(MSR_IA32_SYSENTER_ESP, ctx->sysenter_esp);
    wrmsr(MSR_IA32_SYSENTER_EIP, ctx->sysenter_eip);
    wrmsr(MSR_IA32_PAT,          ctx->pat);
    wrmsr(MSR_TSC_AUX,           ctx->tsc_aux);
}

/**
 * context_save_extra_msrs - Save additional MSRs from the save list
 * @ctx: Target CPU context
 */
static void context_save_extra_msrs(cpu_context_t *ctx)
{
    uint32_t i;

    for (i = 0; i < ctx->nr_msr_entries; i++) {
        ctx->msr_entries[i].value = rdmsr(ctx->msr_entries[i].index);
    }
}

/**
 * context_restore_extra_msrs - Restore additional MSRs from the save list
 * @ctx: Source CPU context
 */
static void context_restore_extra_msrs(const cpu_context_t *ctx)
{
    uint32_t i;

    for (i = 0; i < ctx->nr_msr_entries; i++) {
        wrmsr(ctx->msr_entries[i].index, ctx->msr_entries[i].value);
    }
}

/* ===========================================================================
 * Segment Initialization
 * ===========================================================================
 */

/**
 * context_init_segments_long_mode - Set up segment descriptors for 64-bit mode
 * @ctx: Target CPU context
 *
 * Initializes segment registers to their default 64-bit long mode values.
 * In long mode, CS must be a 64-bit code segment; DS/ES/SS bases are
 * ignored by hardware.
 */
static void context_init_segments_long_mode(cpu_context_t *ctx)
{
    /* Code segment - 64-bit, present, DPL 0 */
    ctx->cs.selector = DEFAULT_CS_SELECTOR;
    ctx->cs.base     = 0;
    ctx->cs.limit    = 0xFFFFFFFF;
    ctx->cs.access   = GDT_ACCESS_CODE_EXEC_READ | GDT_ACCESS_PRESENT;

    /* Data segment - present, DPL 0 */
    ctx->ds.selector = DEFAULT_DS_SELECTOR;
    ctx->ds.base     = 0;
    ctx->ds.limit    = 0xFFFFFFFF;
    ctx->ds.access   = GDT_ACCESS_DATA_READ_WRITE | GDT_ACCESS_PRESENT;

    /* Stack segment mirrors data segment */
    ctx->ss.selector = DEFAULT_SS_SELECTOR;
    ctx->ss.base     = 0;
    ctx->ss.limit    = 0xFFFFFFFF;
    ctx->ss.access   = GDT_ACCESS_DATA_READ_WRITE | GDT_ACCESS_PRESENT;

    /* ES mirrors DS */
    ctx->es.selector = DEFAULT_DS_SELECTOR;
    ctx->es.base     = 0;
    ctx->es.limit    = 0xFFFFFFFF;
    ctx->es.access   = GDT_ACCESS_DATA_READ_WRITE | GDT_ACCESS_PRESENT;

    /* FS/GS start at base 0 */
    ctx->fs.selector = 0;
    ctx->fs.base     = 0;
    ctx->fs.limit    = 0xFFFFFFFF;
    ctx->fs.access   = GDT_ACCESS_DATA_READ_WRITE | GDT_ACCESS_PRESENT;

    ctx->gs.selector = 0;
    ctx->gs.base     = 0;
    ctx->gs.limit    = 0xFFFFFFFF;
    ctx->gs.access   = GDT_ACCESS_DATA_READ_WRITE | GDT_ACCESS_PRESENT;

    /* Task register - required for long mode */
    ctx->tr.selector = DEFAULT_TR_SELECTOR;
    ctx->tr.base     = 0;
    ctx->tr.limit    = 0x67;  /* Minimum 64-bit TSS size */
    ctx->tr.access   = 0x8B;  /* 64-bit TSS, present, busy */

    /* LDTR - null by default */
    ctx->ldtr.selector = 0;
    ctx->ldtr.base     = 0;
    ctx->ldtr.limit    = 0;
    ctx->ldtr.access   = 0x82;  /* LDT, present */
}

/* ===========================================================================
 * Public API - Context Lifecycle
 * ===========================================================================
 */

/**
 * context_alloc - Allocate a new CPU context structure
 *
 * @return Pointer to allocated context, or NULL on failure
 */
cpu_context_t *context_alloc(void)
{
    cpu_context_t *ctx;

    ctx = (cpu_context_t *)kzalloc(sizeof(cpu_context_t));
    if (!ctx) {
        pr_err("context: failed to allocate cpu_context_t (%zu bytes)\n",
               sizeof(cpu_context_t));
        return NULL;
    }

    ctx->magic       = CONTEXT_MAGIC;
    ctx->initialized = false;
    ctx->saved       = false;
    ctx->fpu_state   = NULL;
    ctx->fpu_loaded  = false;
    ctx->fpu_dirty   = false;

    return ctx;
}

/**
 * context_free - Free a CPU context and associated resources
 * @ctx: Context to free (NULL-safe)
 */
void context_free(cpu_context_t *ctx)
{
    if (!ctx)
        return;

    BUG_ON(ctx->magic != CONTEXT_MAGIC);

    /* Free FPU state if allocated */
    if (ctx->fpu_state) {
        fpu_free_state(ctx->fpu_state);
        ctx->fpu_state = NULL;
    }

    ctx->magic = 0;
    kfree(ctx);
}

/**
 * context_init - Initialize a CPU context for a new vCPU
 * @ctx:       Context to initialize
 * @vcpu_id:   Owning vCPU identifier
 * @entry_rip: Initial instruction pointer
 * @entry_rsp: Initial stack pointer
 *
 * Sets up the context with default x86-64 long mode register values
 * suitable for a freshly created guest vCPU. The guest starts in
 * 64-bit mode with paging enabled.
 *
 * @return 0 on success, negative errno on failure
 */
int context_init(cpu_context_t *ctx, uint32_t vcpu_id,
                 uint64_t entry_rip, uint64_t entry_rsp)
{
    int ret;

    if (!ctx)
        return -EINVAL;

    BUG_ON(ctx->magic != CONTEXT_MAGIC);

    /* Clear all register state */
    memset(&ctx->rax, 0, offsetof(cpu_context_t, fpu_state) -
                         offsetof(cpu_context_t, rax));

    ctx->vcpu_id = vcpu_id;

    /* Set up execution starting point */
    ctx->rip    = entry_rip;
    ctx->rsp    = entry_rsp;
    ctx->rflags = DEFAULT_RFLAGS;

    /* Control registers for 64-bit protected mode with paging */
    ctx->cr0  = DEFAULT_CR0;
    ctx->cr2  = 0;
    ctx->cr3  = 0;   /* Will be set by VM setup with guest page tables */
    ctx->cr4  = DEFAULT_CR4;
    ctx->cr8  = 0;
    ctx->efer = DEFAULT_EFER;

    /* Debug registers */
    ctx->dr0 = 0;
    ctx->dr1 = 0;
    ctx->dr2 = 0;
    ctx->dr3 = 0;
    ctx->dr6 = DEFAULT_DR6;
    ctx->dr7 = DEFAULT_DR7;

    /* System MSRs */
    ctx->star           = 0;
    ctx->lstar          = 0;
    ctx->cstar          = 0;
    ctx->sfmask         = 0;
    ctx->kernel_gs_base = 0;
    ctx->sysenter_cs    = 0;
    ctx->sysenter_esp   = 0;
    ctx->sysenter_eip   = 0;
    ctx->pat            = 0x0007040600070406ULL;  /* Default PAT value */
    ctx->tsc_offset     = 0;
    ctx->tsc_aux        = 0;

    /* Initialize segment registers for long mode */
    context_init_segments_long_mode(ctx);

    /* GDT/IDT: will be set up by the guest or VM initialization */
    ctx->gdtr_base  = 0;
    ctx->gdtr_limit = 0;
    ctx->idtr_base  = 0;
    ctx->idtr_limit = 0;

    /* Allocate FPU/XSAVE state area */
    ret = fpu_alloc_state(&ctx->fpu_state, &ctx->fpu_state_size);
    if (ret < 0) {
        pr_err("context: failed to allocate FPU state for vcpu %u\n",
               vcpu_id);
        return ret;
    }

    /* Initialize FPU state to reset values */
    fpu_init_state(ctx->fpu_state);
    ctx->fpu_loaded = false;
    ctx->fpu_dirty  = false;

    /* No extra MSRs to save by default */
    ctx->nr_msr_entries = 0;

    ctx->initialized = true;
    ctx->saved       = false;
    ctx->switch_count = 0;

    pr_debug("context: initialized context for vcpu %u (rip=0x%llx)\n",
             vcpu_id, entry_rip);

    return 0;
}

/* ===========================================================================
 * Public API - Context Save / Restore
 * ===========================================================================
 */

/**
 * context_save - Save the current CPU state into the context
 * @ctx: Context to save into
 *
 * Captures the current hardware register state into the context
 * structure. Called when descheduling a vCPU from a physical CPU.
 * General-purpose registers are typically saved by the VM exit
 * handler; this function saves the additional architectural state.
 *
 * @return 0 on success, negative errno on failure
 */
int context_save(cpu_context_t *ctx)
{
    if (!ctx || !ctx->initialized)
        return -EINVAL;

    BUG_ON(ctx->magic != CONTEXT_MAGIC);

    /* Save control registers */
    ctx->cr0 = read_cr0();
    ctx->cr2 = read_cr2();
    ctx->cr3 = read_cr3();
    ctx->cr4 = read_cr4();

    /* Save EFER */
    ctx->efer = rdmsr(MSR_EFER);

    /* Save debug registers */
    context_save_debug_regs(ctx);

    /* Save system MSRs */
    context_save_system_msrs(ctx);

    /* Save extra MSRs from the per-vCPU list */
    context_save_extra_msrs(ctx);

    /* FPU state: save only if this vCPU owns the FPU */
    if (ctx->fpu_loaded && ctx->fpu_state) {
        fpu_save(ctx->fpu_state);
        ctx->fpu_dirty  = false;
        ctx->fpu_loaded = false;
    }

    ctx->saved = true;
    ctx->switch_count++;

    return 0;
}

/**
 * context_restore - Restore CPU state from the context
 * @ctx: Context to restore from
 *
 * Loads the saved register state back onto the hardware. Called when
 * scheduling a vCPU onto a physical CPU. General-purpose registers
 * are typically restored by the VM entry path; this function restores
 * the additional architectural state.
 *
 * @return 0 on success, negative errno on failure
 */
int context_restore(cpu_context_t *ctx)
{
    if (!ctx || !ctx->initialized)
        return -EINVAL;

    BUG_ON(ctx->magic != CONTEXT_MAGIC);

    /* Restore control registers (cr3 first for page table base) */
    write_cr3(ctx->cr3);
    write_cr0(ctx->cr0);
    write_cr4(ctx->cr4);

    /* Restore EFER */
    wrmsr(MSR_EFER, ctx->efer);

    /* Restore debug registers */
    context_restore_debug_regs(ctx);

    /* Restore system MSRs */
    context_restore_system_msrs(ctx);

    /* Restore extra MSRs */
    context_restore_extra_msrs(ctx);

    /*
     * FPU state: use lazy restore strategy.
     * We do NOT eagerly restore FPU state here. Instead, we set TS in CR0
     * so that the first FPU instruction triggers a #NM (Device Not Available)
     * exception, at which point fpu_lazy_switch() will restore the state.
     * This avoids the cost of XRSTOR on context switches where the guest
     * never touches FPU/SSE/AVX registers.
     */
    if (ctx->fpu_state && !ctx->fpu_loaded) {
        uint64_t cr0 = read_cr0();
        cr0 |= BIT(3);  /* Set CR0.TS */
        write_cr0(cr0);
    }

    ctx->saved = false;

    return 0;
}

/* ===========================================================================
 * Public API - FPU Lazy Switching
 * ===========================================================================
 */

/**
 * context_fpu_lazy_restore - Restore FPU state on #NM exception
 * @ctx: Context of the vCPU that triggered #NM
 *
 * Called from the #NM (Device Not Available) exception handler when a
 * guest vCPU executes an FPU/SSE/AVX instruction after a context switch.
 * Clears CR0.TS and performs the actual XRSTOR.
 *
 * @return 0 on success, negative errno on failure
 */
int context_fpu_lazy_restore(cpu_context_t *ctx)
{
    uint64_t cr0;

    if (!ctx || !ctx->initialized || !ctx->fpu_state)
        return -EINVAL;

    /* Clear CR0.TS to allow FPU access */
    cr0 = read_cr0();
    cr0 &= ~BIT(3);
    write_cr0(cr0);

    /* Restore the FPU/XSAVE state */
    fpu_restore(ctx->fpu_state);
    ctx->fpu_loaded = true;
    ctx->fpu_dirty  = true;

    return 0;
}

/**
 * context_fpu_eager_save - Eagerly save FPU state if dirty
 * @ctx: Context to save FPU state for
 *
 * Called before migrating a vCPU or when the FPU state must be
 * up-to-date in memory (e.g., for snapshot).
 *
 * @return 0 on success, negative errno on failure
 */
int context_fpu_eager_save(cpu_context_t *ctx)
{
    if (!ctx || !ctx->initialized || !ctx->fpu_state)
        return -EINVAL;

    if (ctx->fpu_loaded && ctx->fpu_dirty) {
        fpu_save(ctx->fpu_state);
        ctx->fpu_dirty = false;
    }

    return 0;
}

/* ===========================================================================
 * Public API - MSR List Management
 * ===========================================================================
 */

/**
 * context_add_msr - Add an MSR to the save/restore list
 * @ctx:       Target context
 * @msr_index: MSR address to add
 *
 * Adds an MSR to the per-vCPU list of MSRs that are saved/restored on
 * every context switch. Duplicate entries are silently ignored.
 *
 * @return 0 on success, -ENOSPC if list full, -EINVAL on bad input
 */
int context_add_msr(cpu_context_t *ctx, uint32_t msr_index)
{
    uint32_t i;

    if (!ctx || !ctx->initialized)
        return -EINVAL;

    /* Check for duplicates */
    for (i = 0; i < ctx->nr_msr_entries; i++) {
        if (ctx->msr_entries[i].index == msr_index)
            return 0;  /* Already present */
    }

    if (ctx->nr_msr_entries >= MAX_MSR_SAVE_ENTRIES) {
        pr_err("context: MSR save list full (max %d)\n",
               MAX_MSR_SAVE_ENTRIES);
        return -ENOSPC;
    }

    ctx->msr_entries[ctx->nr_msr_entries].index    = msr_index;
    ctx->msr_entries[ctx->nr_msr_entries].reserved = 0;
    ctx->msr_entries[ctx->nr_msr_entries].value    = 0;
    ctx->nr_msr_entries++;

    pr_debug("context: added MSR 0x%x to save list (total: %u)\n",
             msr_index, ctx->nr_msr_entries);

    return 0;
}

/**
 * context_remove_msr - Remove an MSR from the save/restore list
 * @ctx:       Target context
 * @msr_index: MSR address to remove
 *
 * @return 0 on success, -ENOENT if not found
 */
int context_remove_msr(cpu_context_t *ctx, uint32_t msr_index)
{
    uint32_t i;

    if (!ctx || !ctx->initialized)
        return -EINVAL;

    for (i = 0; i < ctx->nr_msr_entries; i++) {
        if (ctx->msr_entries[i].index == msr_index) {
            /* Shift remaining entries down */
            uint32_t remaining = ctx->nr_msr_entries - i - 1;
            if (remaining > 0) {
                memmove(&ctx->msr_entries[i],
                        &ctx->msr_entries[i + 1],
                        remaining * sizeof(msr_save_entry_t));
            }
            ctx->nr_msr_entries--;
            return 0;
        }
    }

    return -ENOENT;
}

/* ===========================================================================
 * Public API - Register Access
 * ===========================================================================
 */

/**
 * context_get_regs - Copy all general-purpose registers to guest_regs_t
 * @ctx:  Source context
 * @regs: Destination register structure
 *
 * @return 0 on success, negative errno on failure
 */
int context_get_regs(const cpu_context_t *ctx, guest_regs_t *regs)
{
    if (!ctx || !regs)
        return -EINVAL;

    regs->rax    = ctx->rax;
    regs->rbx    = ctx->rbx;
    regs->rcx    = ctx->rcx;
    regs->rdx    = ctx->rdx;
    regs->rsi    = ctx->rsi;
    regs->rdi    = ctx->rdi;
    regs->rbp    = ctx->rbp;
    regs->rsp    = ctx->rsp;
    regs->r8     = ctx->r8;
    regs->r9     = ctx->r9;
    regs->r10    = ctx->r10;
    regs->r11    = ctx->r11;
    regs->r12    = ctx->r12;
    regs->r13    = ctx->r13;
    regs->r14    = ctx->r14;
    regs->r15    = ctx->r15;
    regs->rip    = ctx->rip;
    regs->rflags = ctx->rflags;
    regs->cs     = ctx->cs.selector;
    regs->ds     = ctx->ds.selector;
    regs->es     = ctx->es.selector;
    regs->fs     = ctx->fs.selector;
    regs->gs     = ctx->gs.selector;
    regs->ss     = ctx->ss.selector;
    regs->cr0    = ctx->cr0;
    regs->cr2    = ctx->cr2;
    regs->cr3    = ctx->cr3;
    regs->cr4    = ctx->cr4;
    regs->efer   = ctx->efer;

    return 0;
}

/**
 * context_set_regs - Set general-purpose registers from guest_regs_t
 * @ctx:  Destination context
 * @regs: Source register structure
 *
 * @return 0 on success, negative errno on failure
 */
int context_set_regs(cpu_context_t *ctx, const guest_regs_t *regs)
{
    if (!ctx || !regs)
        return -EINVAL;

    ctx->rax    = regs->rax;
    ctx->rbx    = regs->rbx;
    ctx->rcx    = regs->rcx;
    ctx->rdx    = regs->rdx;
    ctx->rsi    = regs->rsi;
    ctx->rdi    = regs->rdi;
    ctx->rbp    = regs->rbp;
    ctx->rsp    = regs->rsp;
    ctx->r8     = regs->r8;
    ctx->r9     = regs->r9;
    ctx->r10    = regs->r10;
    ctx->r11    = regs->r11;
    ctx->r12    = regs->r12;
    ctx->r13    = regs->r13;
    ctx->r14    = regs->r14;
    ctx->r15    = regs->r15;
    ctx->rip    = regs->rip;
    ctx->rflags = regs->rflags;
    ctx->cr0    = regs->cr0;
    ctx->cr2    = regs->cr2;
    ctx->cr3    = regs->cr3;
    ctx->cr4    = regs->cr4;
    ctx->efer   = regs->efer;

    return 0;
}

/* ===========================================================================
 * Public API - Debug Dump
 * ===========================================================================
 */

/**
 * context_dump - Print full CPU context for debugging
 * @ctx: Context to dump
 *
 * Outputs the complete register state including GPRs, control registers,
 * segment registers, debug registers, and key MSRs.
 */
void context_dump(const cpu_context_t *ctx)
{
    uint32_t i;

    if (!ctx) {
        pr_info("context: (null)\n");
        return;
    }

    pr_info("=== CPU Context Dump (vcpu %u) ===\n", ctx->vcpu_id);
    pr_info("  State: init=%d saved=%d switches=%llu\n",
            ctx->initialized, ctx->saved, ctx->switch_count);

    /* General-purpose registers */
    pr_info("  GPRs:\n");
    pr_info("    RAX=%016llx RBX=%016llx RCX=%016llx RDX=%016llx\n",
            ctx->rax, ctx->rbx, ctx->rcx, ctx->rdx);
    pr_info("    RSI=%016llx RDI=%016llx RBP=%016llx RSP=%016llx\n",
            ctx->rsi, ctx->rdi, ctx->rbp, ctx->rsp);
    pr_info("    R8 =%016llx R9 =%016llx R10=%016llx R11=%016llx\n",
            ctx->r8,  ctx->r9,  ctx->r10, ctx->r11);
    pr_info("    R12=%016llx R13=%016llx R14=%016llx R15=%016llx\n",
            ctx->r12, ctx->r13, ctx->r14, ctx->r15);
    pr_info("    RIP=%016llx RFLAGS=%016llx\n",
            ctx->rip, ctx->rflags);

    /* Control registers */
    pr_info("  Control Registers:\n");
    pr_info("    CR0=%016llx CR2=%016llx CR3=%016llx CR4=%016llx\n",
            ctx->cr0, ctx->cr2, ctx->cr3, ctx->cr4);
    pr_info("    CR8=%016llx EFER=%016llx\n",
            ctx->cr8, ctx->efer);

    /* Segment registers */
    pr_info("  Segments:\n");
    pr_info("    CS:  sel=%04x base=%016llx limit=%08x access=%08x\n",
            ctx->cs.selector, ctx->cs.base, ctx->cs.limit, ctx->cs.access);
    pr_info("    DS:  sel=%04x base=%016llx limit=%08x access=%08x\n",
            ctx->ds.selector, ctx->ds.base, ctx->ds.limit, ctx->ds.access);
    pr_info("    SS:  sel=%04x base=%016llx limit=%08x access=%08x\n",
            ctx->ss.selector, ctx->ss.base, ctx->ss.limit, ctx->ss.access);
    pr_info("    ES:  sel=%04x base=%016llx limit=%08x access=%08x\n",
            ctx->es.selector, ctx->es.base, ctx->es.limit, ctx->es.access);
    pr_info("    FS:  sel=%04x base=%016llx limit=%08x access=%08x\n",
            ctx->fs.selector, ctx->fs.base, ctx->fs.limit, ctx->fs.access);
    pr_info("    GS:  sel=%04x base=%016llx limit=%08x access=%08x\n",
            ctx->gs.selector, ctx->gs.base, ctx->gs.limit, ctx->gs.access);
    pr_info("    TR:  sel=%04x base=%016llx limit=%08x access=%08x\n",
            ctx->tr.selector, ctx->tr.base, ctx->tr.limit, ctx->tr.access);
    pr_info("    LDTR:sel=%04x base=%016llx limit=%08x access=%08x\n",
            ctx->ldtr.selector, ctx->ldtr.base, ctx->ldtr.limit,
            ctx->ldtr.access);

    /* Descriptor tables */
    pr_info("  Descriptor Tables:\n");
    pr_info("    GDTR: base=%016llx limit=%08x\n",
            ctx->gdtr_base, ctx->gdtr_limit);
    pr_info("    IDTR: base=%016llx limit=%08x\n",
            ctx->idtr_base, ctx->idtr_limit);

    /* Debug registers */
    pr_info("  Debug Registers:\n");
    pr_info("    DR0=%016llx DR1=%016llx DR2=%016llx DR3=%016llx\n",
            ctx->dr0, ctx->dr1, ctx->dr2, ctx->dr3);
    pr_info("    DR6=%016llx DR7=%016llx\n",
            ctx->dr6, ctx->dr7);

    /* Key MSRs */
    pr_info("  MSRs:\n");
    pr_info("    STAR=%016llx LSTAR=%016llx CSTAR=%016llx\n",
            ctx->star, ctx->lstar, ctx->cstar);
    pr_info("    SFMASK=%016llx KernGSBase=%016llx\n",
            ctx->sfmask, ctx->kernel_gs_base);
    pr_info("    SYSENTER_CS=%016llx ESP=%016llx EIP=%016llx\n",
            ctx->sysenter_cs, ctx->sysenter_esp, ctx->sysenter_eip);
    pr_info("    PAT=%016llx TSC_AUX=%016llx\n",
            ctx->pat, ctx->tsc_aux);

    /* FPU state */
    pr_info("  FPU: state=%p size=%zu loaded=%d dirty=%d\n",
            ctx->fpu_state, ctx->fpu_state_size,
            ctx->fpu_loaded, ctx->fpu_dirty);

    /* Extra MSR list */
    if (ctx->nr_msr_entries > 0) {
        pr_info("  Extra MSRs (%u):\n", ctx->nr_msr_entries);
        for (i = 0; i < ctx->nr_msr_entries; i++) {
            pr_info("    [%u] MSR 0x%08x = 0x%016llx\n",
                    i, ctx->msr_entries[i].index,
                    ctx->msr_entries[i].value);
        }
    }

    pr_info("=== End Context Dump ===\n");
}
