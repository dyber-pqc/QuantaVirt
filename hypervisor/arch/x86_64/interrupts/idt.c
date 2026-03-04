// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
/*
 * QuantaVirt Hypervisor - Interrupt Descriptor Table (IDT)
 *
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Manages the 256-entry x86-64 Interrupt Descriptor Table. Sets up interrupt
 * and trap gates for CPU exceptions (0-31), hardware IRQs (32-47), and
 * hypervisor-private vectors (48-255). Each entry encodes the handler offset,
 * code segment selector, IST index, gate type, and DPL.
 *
 * Reference: Intel SDM Volume 3A, Chapter 6 - Interrupt and Exception Handling
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/compiler.h>
#include <quantavirt/debug.h>
#include <quantavirt/mm.h>
#include <asm/x86_64/cpu.h>
#include "idt.h"

/* ===========================================================================
 * Constants
 * =========================================================================== */

#define KERNEL_CS               0x08    /* Kernel code segment selector */
#define IDT_PRESENT             (1 << 7)

/* IST assignments for critical exceptions */
#define IST_DOUBLE_FAULT        1
#define IST_NMI                 2
#define IST_MCE                 3
#define IST_DEBUG               4

/* Hypervisor vector range */
#define VECTOR_IRQ_BASE         32
#define VECTOR_IRQ_END          47
#define VECTOR_HV_BASE          48
#define VECTOR_SPURIOUS         0xFF
#define VECTOR_IPI_TLB          0xFD
#define VECTOR_IPI_RESCHED      0xFC
#define VECTOR_IPI_CALL         0xFB
#define VECTOR_IPI_NMI          0xFA
#define VECTOR_TIMER            0xF0

/* ===========================================================================
 * Exception Names (for diagnostics)
 * =========================================================================== */

static const char *exception_names[NUM_EXCEPTIONS] = {
    [0]  = "#DE Divide Error",
    [1]  = "#DB Debug",
    [2]  = "#NMI Non-Maskable Interrupt",
    [3]  = "#BP Breakpoint",
    [4]  = "#OF Overflow",
    [5]  = "#BR Bound Range Exceeded",
    [6]  = "#UD Invalid Opcode",
    [7]  = "#NM Device Not Available",
    [8]  = "#DF Double Fault",
    [9]  = "Coprocessor Segment Overrun",
    [10] = "#TS Invalid TSS",
    [11] = "#NP Segment Not Present",
    [12] = "#SS Stack-Segment Fault",
    [13] = "#GP General Protection",
    [14] = "#PF Page Fault",
    [15] = "Reserved",
    [16] = "#MF x87 FPU Error",
    [17] = "#AC Alignment Check",
    [18] = "#MC Machine Check",
    [19] = "#XM SIMD Floating-Point",
    [20] = "#VE Virtualization Exception",
    [21] = "#CP Control Protection",
    [22] = "Reserved",
    [23] = "Reserved",
    [24] = "Reserved",
    [25] = "Reserved",
    [26] = "Reserved",
    [27] = "Reserved",
    [28] = "#HV Hypervisor Injection",
    [29] = "#VC VMM Communication",
    [30] = "#SX Security Exception",
    [31] = "Reserved",
};

/* Bitmap of exceptions that push an error code */
static const uint32_t exception_has_error_code =
    (1U << EXCEPTION_DF) | (1U << EXCEPTION_TS) | (1U << EXCEPTION_NP) |
    (1U << EXCEPTION_SS) | (1U << EXCEPTION_GP) | (1U << EXCEPTION_PF) |
    (1U << EXCEPTION_AC) | (1U << EXCEPTION_SX);

/* ===========================================================================
 * IDT Storage
 * =========================================================================== */

static idt_entry_t  idt_entries[NUM_IDT_ENTRIES] __aligned(16);
static idt_ptr_t    idt_pointer;

/* C-level handlers registered per vector */
static interrupt_handler_t idt_handlers[NUM_IDT_ENTRIES];

/* ===========================================================================
 * External Assembly Stubs
 *
 * Each stub saves registers, pushes the vector number (and a dummy error
 * code for exceptions that don't provide one), then calls idt_common_handler.
 * =========================================================================== */

extern void isr_stub_0(void);
extern void isr_stub_1(void);
extern void isr_stub_2(void);
extern void isr_stub_3(void);
extern void isr_stub_4(void);
extern void isr_stub_5(void);
extern void isr_stub_6(void);
extern void isr_stub_7(void);
extern void isr_stub_8(void);
extern void isr_stub_9(void);
extern void isr_stub_10(void);
extern void isr_stub_11(void);
extern void isr_stub_12(void);
extern void isr_stub_13(void);
extern void isr_stub_14(void);
extern void isr_stub_15(void);
extern void isr_stub_16(void);
extern void isr_stub_17(void);
extern void isr_stub_18(void);
extern void isr_stub_19(void);
extern void isr_stub_20(void);
extern void isr_stub_21(void);
extern void isr_stub_22(void);
extern void isr_stub_23(void);
extern void isr_stub_24(void);
extern void isr_stub_25(void);
extern void isr_stub_26(void);
extern void isr_stub_27(void);
extern void isr_stub_28(void);
extern void isr_stub_29(void);
extern void isr_stub_30(void);
extern void isr_stub_31(void);

/* IRQ stubs 32-47 */
extern void irq_stub_32(void);
extern void irq_stub_33(void);
extern void irq_stub_34(void);
extern void irq_stub_35(void);
extern void irq_stub_36(void);
extern void irq_stub_37(void);
extern void irq_stub_38(void);
extern void irq_stub_39(void);
extern void irq_stub_40(void);
extern void irq_stub_41(void);
extern void irq_stub_42(void);
extern void irq_stub_43(void);
extern void irq_stub_44(void);
extern void irq_stub_45(void);
extern void irq_stub_46(void);
extern void irq_stub_47(void);

/* Hypervisor IPI / timer stubs */
extern void hv_stub_timer(void);
extern void hv_stub_ipi_nmi(void);
extern void hv_stub_ipi_call(void);
extern void hv_stub_ipi_resched(void);
extern void hv_stub_ipi_tlb(void);
extern void hv_stub_spurious(void);

/* Lookup table for ISR stubs 0-31 */
static void (*isr_stubs[NUM_EXCEPTIONS])(void) = {
    isr_stub_0,  isr_stub_1,  isr_stub_2,  isr_stub_3,
    isr_stub_4,  isr_stub_5,  isr_stub_6,  isr_stub_7,
    isr_stub_8,  isr_stub_9,  isr_stub_10, isr_stub_11,
    isr_stub_12, isr_stub_13, isr_stub_14, isr_stub_15,
    isr_stub_16, isr_stub_17, isr_stub_18, isr_stub_19,
    isr_stub_20, isr_stub_21, isr_stub_22, isr_stub_23,
    isr_stub_24, isr_stub_25, isr_stub_26, isr_stub_27,
    isr_stub_28, isr_stub_29, isr_stub_30, isr_stub_31,
};

/* Lookup table for IRQ stubs 32-47 */
static void (*irq_stubs[16])(void) = {
    irq_stub_32, irq_stub_33, irq_stub_34, irq_stub_35,
    irq_stub_36, irq_stub_37, irq_stub_38, irq_stub_39,
    irq_stub_40, irq_stub_41, irq_stub_42, irq_stub_43,
    irq_stub_44, irq_stub_45, irq_stub_46, irq_stub_47,
};

/* ===========================================================================
 * IDT Entry Helpers
 * =========================================================================== */

/**
 * idt_encode_type_attr - Build the type_attr byte for an IDT entry
 * @type: IDT_TYPE_INTERRUPT or IDT_TYPE_TRAP
 * @dpl:  Descriptor Privilege Level (0-3)
 *
 * Returns the fully assembled type/attributes byte with the present bit set.
 */
static inline uint8_t idt_encode_type_attr(uint8_t type, uint8_t dpl)
{
    return IDT_PRESENT | ((dpl & 0x3) << 5) | (type & 0xF);
}

/* ===========================================================================
 * Public API: idt_set_entry
 * =========================================================================== */

/**
 * idt_set_entry - Configure a single IDT gate
 * @vector:   Interrupt vector (0-255)
 * @handler:  64-bit handler address
 * @selector: Code segment selector
 * @type:     Gate type (IDT_TYPE_INTERRUPT / IDT_TYPE_TRAP)
 * @dpl:      Privilege level
 * @ist:      Interrupt Stack Table index (0 = legacy stack switching)
 */
void idt_set_entry(uint8_t vector, uint64_t handler, uint16_t selector,
                   uint8_t type, uint8_t dpl, uint8_t ist)
{
    idt_entry_t *entry = &idt_entries[vector];

    entry->offset_low  = (uint16_t)(handler & 0xFFFF);
    entry->selector    = selector;
    entry->ist         = ist & 0x7;
    entry->type_attr   = idt_encode_type_attr(type, dpl);
    entry->offset_mid  = (uint16_t)((handler >> 16) & 0xFFFF);
    entry->offset_high = (uint32_t)((handler >> 32) & 0xFFFFFFFF);
    entry->reserved    = 0;
}

/* ===========================================================================
 * Public API: idt_get_entry
 * =========================================================================== */

/**
 * idt_get_entry - Retrieve a read-only pointer to an IDT entry
 * @vector: Interrupt vector
 */
const idt_entry_t *idt_get_entry(uint8_t vector)
{
    return &idt_entries[vector];
}

/* ===========================================================================
 * Public API: idt_load
 * =========================================================================== */

/**
 * idt_load - Load the IDT into the IDTR via the LIDT instruction
 */
void idt_load(void)
{
    idt_pointer.limit = (uint16_t)(sizeof(idt_entries) - 1);
    idt_pointer.base  = (uint64_t)&idt_entries[0];

    __asm__ volatile("lidt %0" :: "m"(idt_pointer) : "memory");

    pr_debug("IDT: loaded at 0x%016llx, limit=%u\n",
             idt_pointer.base, idt_pointer.limit);
}

/* ===========================================================================
 * Handler Registration
 * =========================================================================== */

/**
 * idt_register_handler - Register a C-level handler for a vector
 * @vector:  Interrupt vector
 * @handler: Handler function
 *
 * Returns 0 on success, -EINVAL for bad vector, -EBUSY if already registered.
 */
int idt_register_handler(uint8_t vector, interrupt_handler_t handler)
{
    if (!handler)
        return -EINVAL;

    if (idt_handlers[vector] != NULL) {
        pr_warn("IDT: vector %u handler already registered\n", vector);
        return -EBUSY;
    }

    WRITE_ONCE(idt_handlers[vector], handler);
    pr_debug("IDT: registered handler for vector %u at 0x%016llx\n",
             vector, (uint64_t)handler);
    return 0;
}

/**
 * idt_unregister_handler - Remove a C-level handler for a vector
 * @vector: Interrupt vector
 */
void idt_unregister_handler(uint8_t vector)
{
    WRITE_ONCE(idt_handlers[vector], NULL);
}

/* ===========================================================================
 * Default Exception Handlers
 * =========================================================================== */

/**
 * idt_default_exception_handler - Catch-all for unhandled CPU exceptions
 *
 * Prints diagnostic information and halts or panics depending on severity.
 */
static void idt_default_exception_handler(uint8_t vector, uint64_t error_code,
                                          void *frame)
{
    interrupt_frame_t *ctx = (interrupt_frame_t *)frame;
    const char *name = (vector < NUM_EXCEPTIONS) ? exception_names[vector]
                                                  : "Unknown";

    pr_emerg("IDT: Unhandled exception %u (%s)\n", vector, name);
    pr_emerg("  Error code : 0x%016llx\n", error_code);

    if (ctx) {
        pr_emerg("  RIP        : 0x%016llx\n", ctx->rip);
        pr_emerg("  CS         : 0x%04llx\n", ctx->cs);
        pr_emerg("  RFLAGS     : 0x%016llx\n", ctx->rflags);
        pr_emerg("  RSP        : 0x%016llx\n", ctx->rsp);
        pr_emerg("  SS         : 0x%04llx\n", ctx->ss);
        pr_emerg("  RAX        : 0x%016llx\n", ctx->rax);
        pr_emerg("  RBX        : 0x%016llx\n", ctx->rbx);
        pr_emerg("  RCX        : 0x%016llx\n", ctx->rcx);
        pr_emerg("  RDX        : 0x%016llx\n", ctx->rdx);
        pr_emerg("  RSI        : 0x%016llx\n", ctx->rsi);
        pr_emerg("  RDI        : 0x%016llx\n", ctx->rdi);
        pr_emerg("  RBP        : 0x%016llx\n", ctx->rbp);
        pr_emerg("  R8-R11     : 0x%016llx 0x%016llx 0x%016llx 0x%016llx\n",
                 ctx->r8, ctx->r9, ctx->r10, ctx->r11);
        pr_emerg("  R12-R15    : 0x%016llx 0x%016llx 0x%016llx 0x%016llx\n",
                 ctx->r12, ctx->r13, ctx->r14, ctx->r15);
    }

    /* Page fault: also print CR2 */
    if (vector == EXCEPTION_PF) {
        uint64_t cr2 = read_cr2();
        pr_emerg("  CR2 (fault): 0x%016llx\n", cr2);
        pr_emerg("  PF flags   : %s%s%s%s\n",
                 (error_code & 0x1) ? "P " : "NP ",
                 (error_code & 0x2) ? "W " : "R ",
                 (error_code & 0x4) ? "U " : "S ",
                 (error_code & 0x10) ? "I-fetch" : "D-access");
    }

    /* Double fault and machine check are always fatal */
    if (vector == EXCEPTION_DF || vector == EXCEPTION_MC) {
        pr_emerg("IDT: Fatal exception - system halted\n");
        cpu_disable_interrupts();
        for (;;)
            cpu_halt();
    }
}

/* ===========================================================================
 * Common Dispatch (called from assembly stubs)
 * =========================================================================== */

/**
 * idt_common_handler - Central C dispatcher invoked by all assembly stubs
 * @frame: Pointer to the interrupt_frame_t on the stack
 *
 * Looks up the registered handler for the vector. If none is registered
 * and the vector is an exception, uses the default exception handler.
 */
void idt_common_handler(interrupt_frame_t *frame)
{
    uint8_t vector = (uint8_t)frame->vector;
    interrupt_handler_t handler;

    handler = READ_ONCE(idt_handlers[vector]);
    if (handler) {
        handler(vector, frame->error_code, frame);
        return;
    }

    /* No handler registered */
    if (vector < NUM_EXCEPTIONS) {
        idt_default_exception_handler(vector, frame->error_code, frame);
    } else {
        /* Spurious or unhandled IRQ - silently ignore */
        pr_debug("IDT: unhandled vector %u\n", vector);
    }
}

/* ===========================================================================
 * Exception-Specific Default Handlers
 * =========================================================================== */

static void idt_handle_de(uint8_t vector, uint64_t error_code, void *frame)
{
    interrupt_frame_t *ctx = (interrupt_frame_t *)frame;

    pr_err("IDT: #DE Divide Error at RIP=0x%016llx\n", ctx->rip);
    idt_default_exception_handler(vector, error_code, frame);
}

static void idt_handle_db(uint8_t vector, uint64_t error_code, void *frame)
{
    interrupt_frame_t *ctx = (interrupt_frame_t *)frame;

    pr_debug("IDT: #DB Debug at RIP=0x%016llx\n", ctx->rip);
    /* Debug exceptions may be handled by a debugger; fall through if not */
    (void)error_code;
    (void)vector;
}

static void idt_handle_bp(uint8_t vector, uint64_t error_code, void *frame)
{
    interrupt_frame_t *ctx = (interrupt_frame_t *)frame;

    pr_debug("IDT: #BP Breakpoint at RIP=0x%016llx\n", ctx->rip);
    (void)error_code;
    (void)vector;
}

static void idt_handle_ud(uint8_t vector, uint64_t error_code, void *frame)
{
    interrupt_frame_t *ctx = (interrupt_frame_t *)frame;

    pr_err("IDT: #UD Invalid Opcode at RIP=0x%016llx\n", ctx->rip);
    idt_default_exception_handler(vector, error_code, frame);
}

static void idt_handle_nm(uint8_t vector, uint64_t error_code, void *frame)
{
    interrupt_frame_t *ctx = (interrupt_frame_t *)frame;

    pr_err("IDT: #NM Device Not Available at RIP=0x%016llx\n", ctx->rip);
    /*
     * Typically caused by use of FPU/SSE instructions when CR0.TS is set.
     * A full implementation would perform lazy FPU context switch here.
     */
    idt_default_exception_handler(vector, error_code, frame);
}

static void idt_handle_df(uint8_t vector, uint64_t error_code, void *frame)
{
    interrupt_frame_t *ctx = (interrupt_frame_t *)frame;

    pr_emerg("IDT: #DF Double Fault at RIP=0x%016llx err=0x%llx\n",
             ctx->rip, error_code);
    pr_emerg("IDT: FATAL - halting\n");
    cpu_disable_interrupts();
    for (;;)
        cpu_halt();
}

static void idt_handle_gp(uint8_t vector, uint64_t error_code, void *frame)
{
    interrupt_frame_t *ctx = (interrupt_frame_t *)frame;

    pr_err("IDT: #GP General Protection at RIP=0x%016llx err=0x%llx\n",
           ctx->rip, error_code);
    idt_default_exception_handler(vector, error_code, frame);
}

static void idt_handle_pf(uint8_t vector, uint64_t error_code, void *frame)
{
    interrupt_frame_t *ctx = (interrupt_frame_t *)frame;
    uint64_t cr2 = read_cr2();

    pr_err("IDT: #PF Page Fault at RIP=0x%016llx CR2=0x%016llx err=0x%llx\n",
           ctx->rip, cr2, error_code);
    idt_default_exception_handler(vector, error_code, frame);
}

static void idt_handle_mf(uint8_t vector, uint64_t error_code, void *frame)
{
    interrupt_frame_t *ctx = (interrupt_frame_t *)frame;

    pr_err("IDT: #MF x87 FPU Error at RIP=0x%016llx\n", ctx->rip);
    idt_default_exception_handler(vector, error_code, frame);
}

static void idt_handle_ac(uint8_t vector, uint64_t error_code, void *frame)
{
    interrupt_frame_t *ctx = (interrupt_frame_t *)frame;

    pr_err("IDT: #AC Alignment Check at RIP=0x%016llx err=0x%llx\n",
           ctx->rip, error_code);
    idt_default_exception_handler(vector, error_code, frame);
}

static void idt_handle_mc(uint8_t vector, uint64_t error_code, void *frame)
{
    interrupt_frame_t *ctx = (interrupt_frame_t *)frame;

    pr_emerg("IDT: #MC Machine Check at RIP=0x%016llx\n", ctx->rip);
    pr_emerg("IDT: FATAL - halting\n");
    cpu_disable_interrupts();
    for (;;)
        cpu_halt();
}

static void idt_handle_xm(uint8_t vector, uint64_t error_code, void *frame)
{
    interrupt_frame_t *ctx = (interrupt_frame_t *)frame;

    pr_err("IDT: #XM SIMD Exception at RIP=0x%016llx\n", ctx->rip);
    idt_default_exception_handler(vector, error_code, frame);
}

/* ===========================================================================
 * IST Assignment
 * =========================================================================== */

/**
 * idt_ist_for_vector - Determine the IST index for a given exception vector
 * @vector: Exception vector number
 *
 * Critical exceptions that could cause a nested fault must use a dedicated
 * IST stack so they don't corrupt the currently active kernel stack.
 */
static uint8_t idt_ist_for_vector(uint8_t vector)
{
    switch (vector) {
    case EXCEPTION_DF:
        return IST_DOUBLE_FAULT;
    case EXCEPTION_NMI:
        return IST_NMI;
    case EXCEPTION_MC:
        return IST_MCE;
    case EXCEPTION_DB:
        return IST_DEBUG;
    default:
        return 0;
    }
}

/* ===========================================================================
 * Public API: idt_init
 * =========================================================================== */

/**
 * idt_init - Initialize the Interrupt Descriptor Table
 *
 * Sets up all 256 IDT entries:
 *   - Vectors 0-31: CPU exception handlers (trap gates for #DB/#BP, interrupt
 *     gates for everything else)
 *   - Vectors 32-47: Hardware IRQ interrupt gates
 *   - Vectors 48-255: Hypervisor-private interrupt gates (IPI, timer, etc.)
 *
 * Registers C-level handlers for the most critical exceptions and loads
 * the IDT via LIDT.
 */
void idt_init(void)
{
    uint32_t i;

    pr_info("IDT: initializing %u-entry Interrupt Descriptor Table\n",
            NUM_IDT_ENTRIES);

    /* Clear the entire table */
    memset(idt_entries, 0, sizeof(idt_entries));
    memset(idt_handlers, 0, sizeof(idt_handlers));

    /* ---------------------------------------------------------------
     * Exceptions 0-31
     * --------------------------------------------------------------- */
    for (i = 0; i < NUM_EXCEPTIONS; i++) {
        uint8_t gate_type;
        uint8_t ist;

        /* Use trap gates for #DB and #BP so the debugger sees interrupts
         * enabled; use interrupt gates for everything else. */
        if (i == EXCEPTION_DB || i == EXCEPTION_BP)
            gate_type = IDT_TYPE_TRAP;
        else
            gate_type = IDT_TYPE_INTERRUPT;

        ist = idt_ist_for_vector((uint8_t)i);

        idt_set_entry((uint8_t)i, (uint64_t)isr_stubs[i],
                      KERNEL_CS, gate_type, IDT_DPL_KERNEL, ist);
    }

    /* ---------------------------------------------------------------
     * IRQ stubs 32-47
     * --------------------------------------------------------------- */
    for (i = 0; i < 16; i++) {
        idt_set_entry((uint8_t)(VECTOR_IRQ_BASE + i),
                      (uint64_t)irq_stubs[i],
                      KERNEL_CS, IDT_TYPE_INTERRUPT, IDT_DPL_KERNEL, 0);
    }

    /* ---------------------------------------------------------------
     * Hypervisor-private vectors
     * --------------------------------------------------------------- */
    idt_set_entry(VECTOR_TIMER,       (uint64_t)hv_stub_timer,
                  KERNEL_CS, IDT_TYPE_INTERRUPT, IDT_DPL_KERNEL, 0);
    idt_set_entry(VECTOR_IPI_NMI,     (uint64_t)hv_stub_ipi_nmi,
                  KERNEL_CS, IDT_TYPE_INTERRUPT, IDT_DPL_KERNEL, 0);
    idt_set_entry(VECTOR_IPI_CALL,    (uint64_t)hv_stub_ipi_call,
                  KERNEL_CS, IDT_TYPE_INTERRUPT, IDT_DPL_KERNEL, 0);
    idt_set_entry(VECTOR_IPI_RESCHED, (uint64_t)hv_stub_ipi_resched,
                  KERNEL_CS, IDT_TYPE_INTERRUPT, IDT_DPL_KERNEL, 0);
    idt_set_entry(VECTOR_IPI_TLB,     (uint64_t)hv_stub_ipi_tlb,
                  KERNEL_CS, IDT_TYPE_INTERRUPT, IDT_DPL_KERNEL, 0);
    idt_set_entry(VECTOR_SPURIOUS,    (uint64_t)hv_stub_spurious,
                  KERNEL_CS, IDT_TYPE_INTERRUPT, IDT_DPL_KERNEL, 0);

    /* ---------------------------------------------------------------
     * Register C-level exception handlers
     * --------------------------------------------------------------- */
    idt_register_handler(EXCEPTION_DE,  idt_handle_de);
    idt_register_handler(EXCEPTION_DB,  idt_handle_db);
    idt_register_handler(EXCEPTION_BP,  idt_handle_bp);
    idt_register_handler(EXCEPTION_UD,  idt_handle_ud);
    idt_register_handler(EXCEPTION_NM,  idt_handle_nm);
    idt_register_handler(EXCEPTION_DF,  idt_handle_df);
    idt_register_handler(EXCEPTION_GP,  idt_handle_gp);
    idt_register_handler(EXCEPTION_PF,  idt_handle_pf);
    idt_register_handler(EXCEPTION_MF,  idt_handle_mf);
    idt_register_handler(EXCEPTION_AC,  idt_handle_ac);
    idt_register_handler(EXCEPTION_MC,  idt_handle_mc);
    idt_register_handler(EXCEPTION_XF,  idt_handle_xm);

    /* Load the IDT */
    idt_load();

    pr_info("IDT: initialization complete, %u exception handlers installed\n",
            12);
}

/* ===========================================================================
 * Diagnostic Helpers
 * =========================================================================== */

/**
 * idt_dump_entry - Print an IDT entry for debugging
 * @vector: Vector number to dump
 */
void idt_dump_entry(uint8_t vector)
{
    const idt_entry_t *e = &idt_entries[vector];
    uint64_t offset;

    offset = (uint64_t)e->offset_low |
             ((uint64_t)e->offset_mid << 16) |
             ((uint64_t)e->offset_high << 32);

    pr_debug("IDT[%3u]: offset=0x%016llx sel=0x%04x ist=%u type=0x%02x\n",
             vector, offset, e->selector, e->ist, e->type_attr);
}

/**
 * idt_dump - Dump all non-empty IDT entries
 */
void idt_dump(void)
{
    uint32_t i;

    pr_debug("IDT: dumping all configured entries\n");
    for (i = 0; i < NUM_IDT_ENTRIES; i++) {
        if (idt_entries[i].type_attr & IDT_PRESENT)
            idt_dump_entry((uint8_t)i);
    }
}

/**
 * idt_get_exception_name - Return a human-readable name for an exception
 * @vector: Exception vector (0-31)
 */
const char *idt_get_exception_name(uint8_t vector)
{
    if (vector >= NUM_EXCEPTIONS)
        return "Unknown";
    return exception_names[vector] ? exception_names[vector] : "Reserved";
}

/**
 * idt_has_error_code - Check whether an exception pushes an error code
 * @vector: Exception vector
 */
bool idt_has_error_code(uint8_t vector)
{
    if (vector >= NUM_EXCEPTIONS)
        return false;
    return (exception_has_error_code & (1U << vector)) != 0;
}
