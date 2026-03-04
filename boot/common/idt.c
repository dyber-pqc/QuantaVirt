/* ===========================================================================
 * QuantaVirt Hypervisor - IDT Implementation
 * File: boot/common/idt.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Interrupt Descriptor Table implementation for x86-64 long mode.
 * ===========================================================================
 */

#include <boot/idt.h>
#include <boot/print.h>
#include <boot/string.h>
#include <boot/cpu.h>
#include <boot/memory.h>
#include <boot/lapic.h>

/* ===========================================================================
 * External Assembly Handlers
 * ===========================================================================
 */

/* Exception handler stubs (defined in handlers.asm) */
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

/* IRQ handler stubs */
extern void irq_stub_0(void);
extern void irq_stub_1(void);
extern void irq_stub_2(void);
extern void irq_stub_3(void);
extern void irq_stub_4(void);
extern void irq_stub_5(void);
extern void irq_stub_6(void);
extern void irq_stub_7(void);
extern void irq_stub_8(void);
extern void irq_stub_9(void);
extern void irq_stub_10(void);
extern void irq_stub_11(void);
extern void irq_stub_12(void);
extern void irq_stub_13(void);
extern void irq_stub_14(void);
extern void irq_stub_15(void);

/* Default handler for unused vectors */
extern void isr_stub_default(void);

/* ===========================================================================
 * Global Data
 * ===========================================================================
 */

/* The IDT itself - 256 entries, 16 bytes each = 4KB */
static idt_entry_t g_idt[IDT_ENTRIES] __attribute__((aligned(16)));

/* IDTR for LIDT instruction */
static idtr_t g_idtr;

/* Registered interrupt handlers */
static interrupt_handler_t g_handlers[IDT_ENTRIES];

/* When true, use Local APIC EOI instead of PIC EOI */
static bool g_use_apic;

/* Kernel code segment selector (from GDT) */
#define KERNEL_CS   0x08

/* ===========================================================================
 * Exception Names
 * ===========================================================================
 */

static const char *exception_names[] = {
    [0]  = "Divide Error (#DE)",
    [1]  = "Debug (#DB)",
    [2]  = "Non-Maskable Interrupt (NMI)",
    [3]  = "Breakpoint (#BP)",
    [4]  = "Overflow (#OF)",
    [5]  = "BOUND Range Exceeded (#BR)",
    [6]  = "Invalid Opcode (#UD)",
    [7]  = "Device Not Available (#NM)",
    [8]  = "Double Fault (#DF)",
    [9]  = "Coprocessor Segment Overrun",
    [10] = "Invalid TSS (#TS)",
    [11] = "Segment Not Present (#NP)",
    [12] = "Stack-Segment Fault (#SS)",
    [13] = "General Protection (#GP)",
    [14] = "Page Fault (#PF)",
    [15] = "Reserved",
    [16] = "x87 FPU Error (#MF)",
    [17] = "Alignment Check (#AC)",
    [18] = "Machine Check (#MC)",
    [19] = "SIMD Floating-Point (#XM)",
    [20] = "Virtualization (#VE)",
    [21] = "Control Protection (#CP)",
    [22] = "Reserved",
    [23] = "Reserved",
    [24] = "Reserved",
    [25] = "Reserved",
    [26] = "Reserved",
    [27] = "Reserved",
    [28] = "Hypervisor Injection (#HV)",
    [29] = "VMM Communication (#VC)",
    [30] = "Security Exception (#SX)",
    [31] = "Reserved"
};

/* ===========================================================================
 * IDT Entry Setup
 * ===========================================================================
 */

/**
 * Set up a single IDT gate entry
 */
void idt_set_gate(uint8_t vector, uint64_t handler, uint16_t selector,
                  uint8_t ist, uint8_t type_attr)
{
    idt_entry_t *entry = &g_idt[vector];
    
    entry->offset_low  = handler & 0xFFFF;
    entry->offset_mid  = (handler >> 16) & 0xFFFF;
    entry->offset_high = (handler >> 32) & 0xFFFFFFFF;
    entry->selector    = selector;
    entry->ist         = ist & 0x07;  /* Only 3 bits for IST */
    entry->type_attr   = type_attr;
    entry->reserved    = 0;
}

/**
 * Load the IDT
 */
void idt_load(void)
{
    g_idtr.limit = sizeof(g_idt) - 1;
    g_idtr.base  = (uint64_t)&g_idt;
    
    __asm__ volatile("lidt %0" :: "m"(g_idtr) : "memory");
}

/* ===========================================================================
 * ISR Stub Table
 * ===========================================================================
 */

/* Array of ISR stub addresses for exceptions (0-31) */
static void (*isr_stubs[32])(void) = {
    isr_stub_0,  isr_stub_1,  isr_stub_2,  isr_stub_3,
    isr_stub_4,  isr_stub_5,  isr_stub_6,  isr_stub_7,
    isr_stub_8,  isr_stub_9,  isr_stub_10, isr_stub_11,
    isr_stub_12, isr_stub_13, isr_stub_14, isr_stub_15,
    isr_stub_16, isr_stub_17, isr_stub_18, isr_stub_19,
    isr_stub_20, isr_stub_21, isr_stub_22, isr_stub_23,
    isr_stub_24, isr_stub_25, isr_stub_26, isr_stub_27,
    isr_stub_28, isr_stub_29, isr_stub_30, isr_stub_31
};

/* Array of IRQ stub addresses (0-15) */
static void (*irq_stubs[16])(void) = {
    irq_stub_0,  irq_stub_1,  irq_stub_2,  irq_stub_3,
    irq_stub_4,  irq_stub_5,  irq_stub_6,  irq_stub_7,
    irq_stub_8,  irq_stub_9,  irq_stub_10, irq_stub_11,
    irq_stub_12, irq_stub_13, irq_stub_14, irq_stub_15
};

/* ===========================================================================
 * Early IDT Initialization (memset-free, no IST)
 * ===========================================================================
 */

/**
 * Minimal IDT init for early boot - avoids memset dependency and IST.
 * Uses byte loops to zero memory (memset may not be linked yet).
 * Sets IST=0 for all entries (safe without TSS).
 * Called before memory subsystem is initialized.
 */
int early_idt_init(void)
{
    /* Zero IDT with a simple byte loop (no memset dependency) */
    volatile uint8_t *p = (volatile uint8_t *)g_idt;
    for (size_t i = 0; i < sizeof(g_idt); i++)
        p[i] = 0;

    volatile uint8_t *q = (volatile uint8_t *)g_handlers;
    for (size_t i = 0; i < sizeof(g_handlers); i++)
        q[i] = 0;

    kprintf("[IDT] Early init (no IST, no memset)...\n");

    /* Set up IDT gates using raw byte writes.
     * This avoids calling idt_set_gate() in a loop which GCC may
     * optimize into implicit memcpy/memset calls that fail in
     * freestanding mode. Volatile prevents optimization. */
    {
        volatile uint8_t *raw = (volatile uint8_t *)g_idt;
        int vec;

        /* Exception handlers (vectors 0-31) */
        for (vec = 0; vec < 32; vec++) {
            uint64_t h = (uint64_t)(uintptr_t)isr_stubs[vec];
            int off = vec * 16;
            raw[off + 0]  = (uint8_t)(h);
            raw[off + 1]  = (uint8_t)(h >> 8);
            raw[off + 2]  = (uint8_t)(KERNEL_CS);
            raw[off + 3]  = (uint8_t)(KERNEL_CS >> 8);
            raw[off + 4]  = 0; /* IST = 0 */
            raw[off + 5]  = IDT_TYPE_INTERRUPT_RING0;
            raw[off + 6]  = (uint8_t)(h >> 16);
            raw[off + 7]  = (uint8_t)(h >> 24);
            raw[off + 8]  = (uint8_t)(h >> 32);
            raw[off + 9]  = (uint8_t)(h >> 40);
            raw[off + 10] = (uint8_t)(h >> 48);
            raw[off + 11] = (uint8_t)(h >> 56);
            raw[off + 12] = 0;
            raw[off + 13] = 0;
            raw[off + 14] = 0;
            raw[off + 15] = 0;
        }

        /* IRQ handlers (vectors 32-47) */
        for (vec = 0; vec < 16; vec++) {
            uint64_t h = (uint64_t)(uintptr_t)irq_stubs[vec];
            int off = (IRQ_BASE + vec) * 16;
            raw[off + 0]  = (uint8_t)(h);
            raw[off + 1]  = (uint8_t)(h >> 8);
            raw[off + 2]  = (uint8_t)(KERNEL_CS);
            raw[off + 3]  = (uint8_t)(KERNEL_CS >> 8);
            raw[off + 4]  = 0;
            raw[off + 5]  = IDT_TYPE_INTERRUPT_RING0;
            raw[off + 6]  = (uint8_t)(h >> 16);
            raw[off + 7]  = (uint8_t)(h >> 24);
            raw[off + 8]  = (uint8_t)(h >> 32);
            raw[off + 9]  = (uint8_t)(h >> 40);
            raw[off + 10] = (uint8_t)(h >> 48);
            raw[off + 11] = (uint8_t)(h >> 56);
            raw[off + 12] = 0;
            raw[off + 13] = 0;
            raw[off + 14] = 0;
            raw[off + 15] = 0;
        }

        /* Default handler (vectors 48-255) */
        for (vec = 48; vec < IDT_ENTRIES; vec++) {
            uint64_t h = (uint64_t)(uintptr_t)isr_stub_default;
            int off = vec * 16;
            raw[off + 0]  = (uint8_t)(h);
            raw[off + 1]  = (uint8_t)(h >> 8);
            raw[off + 2]  = (uint8_t)(KERNEL_CS);
            raw[off + 3]  = (uint8_t)(KERNEL_CS >> 8);
            raw[off + 4]  = 0;
            raw[off + 5]  = IDT_TYPE_INTERRUPT_RING0;
            raw[off + 6]  = (uint8_t)(h >> 16);
            raw[off + 7]  = (uint8_t)(h >> 24);
            raw[off + 8]  = (uint8_t)(h >> 32);
            raw[off + 9]  = (uint8_t)(h >> 40);
            raw[off + 10] = (uint8_t)(h >> 48);
            raw[off + 11] = (uint8_t)(h >> 56);
            raw[off + 12] = 0;
            raw[off + 13] = 0;
            raw[off + 14] = 0;
            raw[off + 15] = 0;
        }
    }

    kprintf("[IDT] All 256 gates configured\n");

    /* Load the IDT */
    idt_load();

    kprintf("[IDT] Early IDT loaded at 0x%lx (%u entries, no IST)\n",
            g_idtr.base, IDT_ENTRIES);

    return 0;
}

/* ===========================================================================
 * IDT Initialization
 * ===========================================================================
 */

/**
 * Initialize the IDT
 */
int idt_init(void)
{
    /* Clear IDT and handler table */
    memset(g_idt, 0, sizeof(g_idt));
    memset(g_handlers, 0, sizeof(g_handlers));
    
    kprintf("[IDT] Initializing Interrupt Descriptor Table...\n");
    
    /* Set up exception handlers (vectors 0-31) */
    for (int i = 0; i < 32; i++) {
        idt_set_gate(i, (uint64_t)isr_stubs[i], KERNEL_CS, 0, 
                     IDT_TYPE_INTERRUPT_RING0);
    }
    
    /* Double Fault (#DF) uses IST 1 for separate stack */
    idt_set_gate(EXCEPTION_DF, (uint64_t)isr_stub_8, KERNEL_CS, 1,
                 IDT_TYPE_INTERRUPT_RING0);
    
    /* Machine Check (#MC) uses IST 2 for separate stack */
    idt_set_gate(EXCEPTION_MC, (uint64_t)isr_stub_18, KERNEL_CS, 2,
                 IDT_TYPE_INTERRUPT_RING0);
    
    /* NMI uses IST 3 for separate stack */
    idt_set_gate(EXCEPTION_NMI, (uint64_t)isr_stub_2, KERNEL_CS, 3,
                 IDT_TYPE_INTERRUPT_RING0);
    
    /* Set up IRQ handlers (vectors 32-47) */
    for (int i = 0; i < 16; i++) {
        idt_set_gate(IRQ_BASE + i, (uint64_t)irq_stubs[i], KERNEL_CS, 0,
                     IDT_TYPE_INTERRUPT_RING0);
    }
    
    /* Set up remaining vectors with default handler */
    for (int i = 48; i < IDT_ENTRIES; i++) {
        idt_set_gate(i, (uint64_t)isr_stub_default, KERNEL_CS, 0,
                     IDT_TYPE_INTERRUPT_RING0);
    }
    
    /* Load the IDT */
    idt_load();
    
    kprintf("[IDT] IDT loaded at 0x%lx, limit %u bytes\n", 
            g_idtr.base, g_idtr.limit + 1);
    kprintf("[IDT] Exception handlers: vectors 0-31\n");
    kprintf("[IDT] IRQ handlers: vectors 32-47\n");
    
    return 0;
}

/* ===========================================================================
 * Handler Registration
 * ===========================================================================
 */

/**
 * Register an interrupt handler
 */
int idt_register_handler(uint8_t vector, interrupt_handler_t handler)
{
    /* vector is uint8_t (0-255), IDT has 256 entries, so all values valid */
    g_handlers[vector] = handler;
    return 0;
}

/**
 * Unregister an interrupt handler
 */
int idt_unregister_handler(uint8_t vector)
{
    /* vector is uint8_t (0-255), IDT has 256 entries, so all values valid */
    g_handlers[vector] = NULL;
    return 0;
}

/* ===========================================================================
 * 8259 PIC Management
 * ===========================================================================
 */

/**
 * Remap the 8259 PIC
 */
void pic_remap(uint8_t offset1, uint8_t offset2)
{
    uint8_t mask1, mask2;
    
    /* Save current masks */
    mask1 = inb(PIC1_DATA);
    mask2 = inb(PIC2_DATA);
    
    /* Start initialization sequence (ICW1) */
    outb(PIC1_CMD, ICW1_INIT | ICW1_ICW4);
    io_wait();
    outb(PIC2_CMD, ICW1_INIT | ICW1_ICW4);
    io_wait();
    
    /* ICW2: Set vector offsets */
    outb(PIC1_DATA, offset1);       /* Master PIC starts at offset1 */
    io_wait();
    outb(PIC2_DATA, offset2);       /* Slave PIC starts at offset2 */
    io_wait();
    
    /* ICW3: Configure cascading */
    outb(PIC1_DATA, 4);             /* Slave on IRQ2 (bit 2) */
    io_wait();
    outb(PIC2_DATA, 2);             /* Slave cascade identity */
    io_wait();
    
    /* ICW4: Set 8086 mode */
    outb(PIC1_DATA, ICW4_8086);
    io_wait();
    outb(PIC2_DATA, ICW4_8086);
    io_wait();
    
    /* Restore saved masks */
    outb(PIC1_DATA, mask1);
    outb(PIC2_DATA, mask2);
}

/**
 * Initialize the PIC
 */
void pic_init(void)
{
    kprintf("[PIC] Initializing 8259 PIC...\n");
    
    /* Remap IRQs to vectors 32-47 */
    pic_remap(IRQ_BASE, IRQ_BASE + 8);
    
    /* Mask all IRQs initially except cascade (IRQ2) */
    outb(PIC1_DATA, 0xFB);  /* Mask all except IRQ2 */
    outb(PIC2_DATA, 0xFF);  /* Mask all on slave */
    
    kprintf("[PIC] PIC remapped: IRQ0-7 -> vectors 32-39, IRQ8-15 -> vectors 40-47\n");
}

/**
 * Disable the 8259 PIC
 */
void pic_disable(void)
{
    /* Mask all interrupts on both PICs */
    outb(PIC1_DATA, 0xFF);
    outb(PIC2_DATA, 0xFF);
}

/**
 * Send End of Interrupt to PIC
 */
void pic_send_eoi(uint8_t irq)
{
    /* If IRQ came from slave PIC, send EOI to both */
    if (irq >= 8) {
        outb(PIC2_CMD, PIC_EOI);
    }
    outb(PIC1_CMD, PIC_EOI);
}

/**
 * Mask (disable) an IRQ
 */
void pic_mask_irq(uint8_t irq)
{
    uint16_t port;
    uint8_t value;
    
    if (irq < 8) {
        port = PIC1_DATA;
    } else {
        port = PIC2_DATA;
        irq -= 8;
    }
    
    value = inb(port) | (1 << irq);
    outb(port, value);
}

/**
 * Unmask (enable) an IRQ
 */
void pic_unmask_irq(uint8_t irq)
{
    uint16_t port;
    uint8_t value;
    
    if (irq < 8) {
        port = PIC1_DATA;
    } else {
        port = PIC2_DATA;
        irq -= 8;
    }
    
    value = inb(port) & ~(1 << irq);
    outb(port, value);
}

/**
 * Get current IRQ mask
 */
uint16_t pic_get_mask(void)
{
    return inb(PIC1_DATA) | (inb(PIC2_DATA) << 8);
}

/* ===========================================================================
 * Common Interrupt Handler
 * ===========================================================================
 */

/**
 * Common interrupt handler (called from assembly stubs)
 * This is the C entry point for all interrupts/exceptions.
 */
void interrupt_handler(interrupt_frame_t *frame)
{
    uint8_t vector = frame->vector;
    
    /* Check if we have a registered handler */
    if (g_handlers[vector]) {
        g_handlers[vector](frame);
        return;
    }

    /* No registered handler - use default behavior */

    /* CPU Exceptions (0-31) */
    if (vector < 32) {
        /* This is an unhandled exception - panic */
        kprintf("\n!!! EXCEPTION !!! Vector %u: %s\n",
                vector, exception_name(vector));
        dump_interrupt_frame(frame);

        /* Halt the system */
        kprintf("\nSystem halted.\n");
        cpu_disable_interrupts();
        while (1) {
            cpu_halt();
        }
    }

    /* Hardware IRQs (32-47+) */
    if (vector >= IRQ_BASE) {
        if (g_use_apic) {
            /* APIC mode: send EOI to Local APIC */
            lapic_eoi();
        } else if (vector < IRQ_BASE + 16) {
            uint8_t irq = vector - IRQ_BASE;

            /* Check for spurious IRQ7 or IRQ15 (PIC only) */
            if (irq == 7) {
                outb(PIC1_CMD, PIC_READ_ISR);
                if (!(inb(PIC1_CMD) & 0x80))
                    return;
            }
            if (irq == 15) {
                outb(PIC2_CMD, PIC_READ_ISR);
                if (!(inb(PIC2_CMD) & 0x80)) {
                    outb(PIC1_CMD, PIC_EOI);
                    return;
                }
            }

            pic_send_eoi(irq);
        }
        return;
    }

    /* Other vectors - ignore */
}

/* ===========================================================================
 * APIC Mode Switch
 * ===========================================================================
 */

void idt_set_use_apic(bool use_apic)
{
    g_use_apic = use_apic;
}

/* ===========================================================================
 * Debugging Functions
 * ===========================================================================
 */

/**
 * Get exception name
 */
const char *exception_name(uint8_t vector)
{
    if (vector < 32) {
        return exception_names[vector];
    }
    return "Unknown";
}

/**
 * Dump interrupt frame
 */
void dump_interrupt_frame(const interrupt_frame_t *frame)
{
    kprintf("\n--- Interrupt Frame ---\n");
    kprintf("Vector: %lu  Error Code: 0x%lx\n", 
            frame->vector, frame->error_code);
    
    /* Instruction pointer and flags */
    kprintf("RIP: 0x%016lx  CS: 0x%04lx\n", frame->rip, frame->cs);
    kprintf("RFLAGS: 0x%016lx\n", frame->rflags);
    kprintf("RSP: 0x%016lx  SS: 0x%04lx\n", frame->rsp, frame->ss);
    
    /* General purpose registers */
    kprintf("\nGeneral Purpose Registers:\n");
    kprintf("RAX: 0x%016lx  RBX: 0x%016lx\n", frame->rax, frame->rbx);
    kprintf("RCX: 0x%016lx  RDX: 0x%016lx\n", frame->rcx, frame->rdx);
    kprintf("RSI: 0x%016lx  RDI: 0x%016lx\n", frame->rsi, frame->rdi);
    kprintf("RBP: 0x%016lx\n", frame->rbp);
    kprintf("R8:  0x%016lx  R9:  0x%016lx\n", frame->r8, frame->r9);
    kprintf("R10: 0x%016lx  R11: 0x%016lx\n", frame->r10, frame->r11);
    kprintf("R12: 0x%016lx  R13: 0x%016lx\n", frame->r12, frame->r13);
    kprintf("R14: 0x%016lx  R15: 0x%016lx\n", frame->r14, frame->r15);
    
    /* Page fault specific info */
    if (frame->vector == EXCEPTION_PF) {
        uint64_t cr2;
        __asm__ volatile("mov %%cr2, %0" : "=r"(cr2));
        kprintf("\nPage Fault Address (CR2): 0x%016lx\n", cr2);
        kprintf("Error Code Breakdown:\n");
        kprintf("  Present:     %s\n", (frame->error_code & PF_PRESENT) ? "Yes" : "No");
        kprintf("  Write:       %s\n", (frame->error_code & PF_WRITE) ? "Yes" : "No");
        kprintf("  User:        %s\n", (frame->error_code & PF_USER) ? "Yes" : "No");
        kprintf("  Reserved:    %s\n", (frame->error_code & PF_RESERVED) ? "Yes" : "No");
        kprintf("  Instr Fetch: %s\n", (frame->error_code & PF_IFETCH) ? "Yes" : "No");
    }
    
    /* Decode RFLAGS */
    kprintf("\nRFLAGS Breakdown:\n");
    kprintf("  CF=%u PF=%u AF=%u ZF=%u SF=%u TF=%u IF=%u DF=%u OF=%u\n",
            (uint32_t)(frame->rflags & 1),
            (uint32_t)((frame->rflags >> 2) & 1),
            (uint32_t)((frame->rflags >> 4) & 1),
            (uint32_t)((frame->rflags >> 6) & 1),
            (uint32_t)((frame->rflags >> 7) & 1),
            (uint32_t)((frame->rflags >> 8) & 1),
            (uint32_t)((frame->rflags >> 9) & 1),
            (uint32_t)((frame->rflags >> 10) & 1),
            (uint32_t)((frame->rflags >> 11) & 1));
    kprintf("  IOPL=%u NT=%u\n",
            (uint32_t)((frame->rflags >> 12) & 3),
            (uint32_t)((frame->rflags >> 14) & 1));
}

/**
 * Dump IDT information
 */
void idt_dump(void)
{
    kprintf("\n=== IDT Information ===\n");
    kprintf("Base: 0x%016lx\n", g_idtr.base);
    kprintf("Limit: %u bytes (%u entries)\n", 
            g_idtr.limit + 1, (g_idtr.limit + 1) / 16);
    
    kprintf("\nFirst 32 entries (CPU Exceptions):\n");
    for (int i = 0; i < 32; i++) {
        idt_entry_t *e = &g_idt[i];
        uint64_t addr = (uint64_t)e->offset_low | 
                        ((uint64_t)e->offset_mid << 16) |
                        ((uint64_t)e->offset_high << 32);
        
        kprintf("  [%2d] %s: 0x%016lx (IST=%u)\n",
                i, exception_names[i] ? exception_names[i] : "Unknown",
                addr, e->ist);
    }
    
    kprintf("\nIRQ entries (32-47):\n");
    for (int i = 32; i < 48; i++) {
        idt_entry_t *e = &g_idt[i];
        uint64_t addr = (uint64_t)e->offset_low | 
                        ((uint64_t)e->offset_mid << 16) |
                        ((uint64_t)e->offset_high << 32);
        
        kprintf("  [%2d] IRQ%d: 0x%016lx\n", i, i - 32, addr);
    }
}
