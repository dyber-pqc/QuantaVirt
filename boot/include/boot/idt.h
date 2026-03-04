/* ===========================================================================
 * QuantaVirt Hypervisor - Interrupt Descriptor Table
 * File: boot/include/boot/idt.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Interrupt Descriptor Table (IDT) for x86-64 long mode.
 * Handles CPU exceptions, hardware interrupts, and software interrupts.
 *
 * IDT Layout (256 entries):
 *   Vectors 0-31:   CPU Exceptions (defined by Intel/AMD)
 *   Vectors 32-47:  IRQs (remapped PIC or I/O APIC)
 *   Vectors 48-255: Software interrupts, IPI, etc.
 *
 * QuantaVirt is a standalone Type 1 hypervisor that can optionally leverage
 * the QUAC100 PQC accelerator for enhanced cryptographic performance.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_BOOT_IDT_H
#define QUANTAVIRT_BOOT_IDT_H

#include <boot/types.h>

/* ===========================================================================
 * IDT Constants
 * ===========================================================================
 */

/* Number of IDT entries */
#define IDT_ENTRIES             256

/* CPU Exception Vectors (0-31) */
#define EXCEPTION_DE            0       /* Divide Error */
#define EXCEPTION_DB            1       /* Debug Exception */
#define EXCEPTION_NMI           2       /* Non-Maskable Interrupt */
#define EXCEPTION_BP            3       /* Breakpoint */
#define EXCEPTION_OF            4       /* Overflow */
#define EXCEPTION_BR            5       /* BOUND Range Exceeded */
#define EXCEPTION_UD            6       /* Invalid Opcode */
#define EXCEPTION_NM            7       /* Device Not Available (No Math Coprocessor) */
#define EXCEPTION_DF            8       /* Double Fault */
#define EXCEPTION_CSO           9       /* Coprocessor Segment Overrun (reserved) */
#define EXCEPTION_TS            10      /* Invalid TSS */
#define EXCEPTION_NP            11      /* Segment Not Present */
#define EXCEPTION_SS            12      /* Stack-Segment Fault */
#define EXCEPTION_GP            13      /* General Protection Fault */
#define EXCEPTION_PF            14      /* Page Fault */
#define EXCEPTION_RESERVED_15   15      /* Reserved */
#define EXCEPTION_MF            16      /* x87 FPU Floating-Point Error */
#define EXCEPTION_AC            17      /* Alignment Check */
#define EXCEPTION_MC            18      /* Machine Check */
#define EXCEPTION_XM            19      /* SIMD Floating-Point Exception */
#define EXCEPTION_VE            20      /* Virtualization Exception */
#define EXCEPTION_CP            21      /* Control Protection Exception */
/* 22-27 reserved */
#define EXCEPTION_HV            28      /* Hypervisor Injection Exception */
#define EXCEPTION_VC            29      /* VMM Communication Exception (SEV-ES) */
#define EXCEPTION_SX            30      /* Security Exception */
/* 31 reserved */

/* Hardware IRQ Vectors (remapped) */
#define IRQ_BASE                32      /* IRQs start at vector 32 */
#define IRQ0                    32      /* Timer */
#define IRQ1                    33      /* Keyboard */
#define IRQ2                    34      /* Cascade (never raised) */
#define IRQ3                    35      /* COM2 */
#define IRQ4                    36      /* COM1 */
#define IRQ5                    37      /* LPT2 */
#define IRQ6                    38      /* Floppy */
#define IRQ7                    39      /* LPT1 / Spurious */
#define IRQ8                    40      /* RTC */
#define IRQ9                    41      /* Free */
#define IRQ10                   42      /* Free */
#define IRQ11                   43      /* Free */
#define IRQ12                   44      /* PS/2 Mouse */
#define IRQ13                   45      /* FPU */
#define IRQ14                   46      /* Primary ATA */
#define IRQ15                   47      /* Secondary ATA */

/* Special vectors */
#define VECTOR_APIC_TIMER       48      /* Local APIC Timer */
#define VECTOR_APIC_ERROR       49      /* Local APIC Error */
#define VECTOR_APIC_SPURIOUS    0xFF    /* APIC Spurious Interrupt */
#define VECTOR_IPI_RESCHEDULE   0xFB    /* IPI for rescheduling */
#define VECTOR_IPI_CALL         0xFC    /* IPI for function call */
#define VECTOR_IPI_HALT         0xFD    /* IPI to halt CPU */

/* ===========================================================================
 * IDT Gate Types (for 64-bit mode)
 * ===========================================================================
 */

/* Gate type field values */
#define IDT_GATE_INTERRUPT      0x0E    /* 64-bit Interrupt Gate */
#define IDT_GATE_TRAP           0x0F    /* 64-bit Trap Gate */

/* Gate attributes */
#define IDT_ATTR_PRESENT        (1 << 7)    /* Present bit */
#define IDT_ATTR_DPL_RING0      (0 << 5)    /* Ring 0 */
#define IDT_ATTR_DPL_RING1      (1 << 5)    /* Ring 1 */
#define IDT_ATTR_DPL_RING2      (2 << 5)    /* Ring 2 */
#define IDT_ATTR_DPL_RING3      (3 << 5)    /* Ring 3 */

/* Common attribute combinations */
#define IDT_TYPE_INTERRUPT_RING0    (IDT_ATTR_PRESENT | IDT_ATTR_DPL_RING0 | IDT_GATE_INTERRUPT)
#define IDT_TYPE_TRAP_RING0         (IDT_ATTR_PRESENT | IDT_ATTR_DPL_RING0 | IDT_GATE_TRAP)
#define IDT_TYPE_INTERRUPT_RING3    (IDT_ATTR_PRESENT | IDT_ATTR_DPL_RING3 | IDT_GATE_INTERRUPT)
#define IDT_TYPE_TRAP_RING3         (IDT_ATTR_PRESENT | IDT_ATTR_DPL_RING3 | IDT_GATE_TRAP)

/* ===========================================================================
 * IDT Structures (x86-64)
 * ===========================================================================
 */

/**
 * IDT Entry (Gate Descriptor) for 64-bit mode
 * 
 * Structure (16 bytes):
 *   Offset 0-1:   Target offset [15:0]
 *   Offset 2-3:   Target segment selector
 *   Offset 4:     IST (bits 0-2), reserved (bits 3-7)
 *   Offset 5:     Type and attributes
 *   Offset 6-7:   Target offset [31:16]
 *   Offset 8-11:  Target offset [63:32]
 *   Offset 12-15: Reserved (must be 0)
 */
typedef struct __attribute__((packed)) {
    uint16_t offset_low;        /* Offset bits 0-15 */
    uint16_t selector;          /* Code segment selector */
    uint8_t  ist;               /* Interrupt Stack Table offset (0 = no IST) */
    uint8_t  type_attr;         /* Type and attributes */
    uint16_t offset_mid;        /* Offset bits 16-31 */
    uint32_t offset_high;       /* Offset bits 32-63 */
    uint32_t reserved;          /* Reserved, must be 0 */
} idt_entry_t;

_Static_assert(sizeof(idt_entry_t) == 16, "IDT entry must be 16 bytes");

/**
 * IDT Register (IDTR) for LIDT instruction
 */
typedef struct __attribute__((packed)) {
    uint16_t limit;             /* Size of IDT - 1 */
    uint64_t base;              /* Linear address of IDT */
} idtr_t;

_Static_assert(sizeof(idtr_t) == 10, "IDTR must be 10 bytes");

/**
 * Interrupt Stack Frame
 * This is the structure pushed by the CPU on interrupt/exception
 * For 64-bit mode, always aligned to 16 bytes
 */
typedef struct __attribute__((packed)) {
    /* Saved by our handler prologue */
    uint64_t r15;
    uint64_t r14;
    uint64_t r13;
    uint64_t r12;
    uint64_t r11;
    uint64_t r10;
    uint64_t r9;
    uint64_t r8;
    uint64_t rbp;
    uint64_t rdi;
    uint64_t rsi;
    uint64_t rdx;
    uint64_t rcx;
    uint64_t rbx;
    uint64_t rax;
    
    /* Vector number (pushed by stub) */
    uint64_t vector;
    
    /* Error code (pushed by CPU or stub) */
    uint64_t error_code;
    
    /* Pushed by CPU automatically */
    uint64_t rip;
    uint64_t cs;
    uint64_t rflags;
    uint64_t rsp;               /* Only valid if privilege level change */
    uint64_t ss;                /* Only valid if privilege level change */
} interrupt_frame_t;

/**
 * Page Fault Error Code bits
 */
#define PF_PRESENT      (1 << 0)    /* 0 = not present, 1 = protection violation */
#define PF_WRITE        (1 << 1)    /* 0 = read access, 1 = write access */
#define PF_USER         (1 << 2)    /* 0 = supervisor mode, 1 = user mode */
#define PF_RESERVED     (1 << 3)    /* 1 = reserved bit violation */
#define PF_IFETCH       (1 << 4)    /* 1 = instruction fetch */
#define PF_PK           (1 << 5)    /* 1 = protection key violation */
#define PF_SS           (1 << 6)    /* 1 = shadow stack access */
#define PF_SGX          (1 << 15)   /* 1 = SGX-specific violation */

/* ===========================================================================
 * 8259 PIC Definitions
 * ===========================================================================
 */

/* PIC I/O ports */
#define PIC1_CMD        0x20        /* Master PIC command port */
#define PIC1_DATA       0x21        /* Master PIC data port */
#define PIC2_CMD        0xA0        /* Slave PIC command port */
#define PIC2_DATA       0xA1        /* Slave PIC data port */

/* PIC Commands */
#define PIC_EOI         0x20        /* End of Interrupt */
#define PIC_READ_IRR    0x0A        /* Read Interrupt Request Register */
#define PIC_READ_ISR    0x0B        /* Read In-Service Register */

/* ICW1 bits */
#define ICW1_INIT       0x10        /* Initialization command */
#define ICW1_ICW4       0x01        /* ICW4 needed */
#define ICW1_SINGLE     0x02        /* Single (vs cascade) mode */
#define ICW1_INTERVAL4  0x04        /* Call address interval 4 (vs 8) */
#define ICW1_LEVEL      0x08        /* Level triggered (vs edge) mode */

/* ICW4 bits */
#define ICW4_8086       0x01        /* 8086/88 mode (vs MCS-80/85) */
#define ICW4_AUTO       0x02        /* Auto EOI */
#define ICW4_BUF_SLAVE  0x08        /* Buffered mode slave */
#define ICW4_BUF_MASTER 0x0C        /* Buffered mode master */
#define ICW4_SFNM       0x10        /* Special fully nested mode */

/* ===========================================================================
 * Interrupt Handler Function Types
 * ===========================================================================
 */

/**
 * Interrupt handler function prototype
 * @param frame     Pointer to interrupt frame on stack
 */
typedef void (*interrupt_handler_t)(interrupt_frame_t *frame);

/* ===========================================================================
 * Public Functions
 * ===========================================================================
 */

/**
 * Early IDT initialization for pre-memory boot.
 * Uses byte loops instead of memset, sets IST=0 for all entries.
 * Safe to call before memory subsystem and TSS are initialized.
 *
 * @return          0 on success, negative error code on failure
 */
int early_idt_init(void);

/**
 * Initialize the Interrupt Descriptor Table
 * Sets up all 256 IDT entries with default handlers.
 *
 * @return          0 on success, negative error code on failure
 */
int idt_init(void);

/**
 * Register an interrupt handler
 * 
 * @param vector    Interrupt vector number (0-255)
 * @param handler   Handler function pointer
 * @return          0 on success, -1 if vector invalid
 */
int idt_register_handler(uint8_t vector, interrupt_handler_t handler);

/**
 * Unregister an interrupt handler (restores default)
 * 
 * @param vector    Interrupt vector number (0-255)
 * @return          0 on success, -1 if vector invalid
 */
int idt_unregister_handler(uint8_t vector);

/**
 * Set IDT gate entry directly
 * 
 * @param vector    Interrupt vector number
 * @param handler   Handler function address
 * @param selector  Code segment selector (usually kernel CS)
 * @param ist       IST index (0 = no IST, 1-7 = use IST)
 * @param type_attr Gate type and attributes
 */
void idt_set_gate(uint8_t vector, uint64_t handler, uint16_t selector,
                  uint8_t ist, uint8_t type_attr);

/**
 * Load the IDT
 * Executes LIDT instruction with current IDT.
 */
void idt_load(void);

/**
 * Initialize the 8259 PIC
 * Remaps IRQs 0-15 to vectors 32-47.
 * After this, hardware interrupts can be enabled.
 */
void pic_init(void);

/**
 * Remap the 8259 PIC IRQs
 * 
 * @param offset1   Master PIC base vector (usually 32)
 * @param offset2   Slave PIC base vector (usually 40)
 */
void pic_remap(uint8_t offset1, uint8_t offset2);

/**
 * Send End of Interrupt to PIC
 * 
 * @param irq       IRQ number (0-15)
 */
void pic_send_eoi(uint8_t irq);

/**
 * Disable the 8259 PIC
 * Used when switching to APIC.
 */
void pic_disable(void);

/**
 * Switch interrupt EOI to use Local APIC instead of 8259 PIC.
 * @param use_apic  true to use APIC EOI, false for PIC EOI
 */
void idt_set_use_apic(bool use_apic);

/**
 * Set PIC IRQ mask (disable specific IRQ)
 * 
 * @param irq       IRQ number (0-15)
 */
void pic_mask_irq(uint8_t irq);

/**
 * Clear PIC IRQ mask (enable specific IRQ)
 * 
 * @param irq       IRQ number (0-15)
 */
void pic_unmask_irq(uint8_t irq);

/**
 * Get the current IRQ mask
 * 
 * @return          16-bit mask (bit N = IRQ N is masked)
 */
uint16_t pic_get_mask(void);

/**
 * Enable hardware interrupts
 * Issues STI instruction.
 */
static inline void interrupts_enable(void)
{
    __asm__ volatile("sti" ::: "memory");
}

/**
 * Disable hardware interrupts
 * Issues CLI instruction.
 * 
 * @return          Previous interrupt flag state (for restoration)
 */
static inline uint64_t interrupts_disable(void)
{
    uint64_t flags;
    __asm__ volatile(
        "pushfq\n\t"
        "pop %0\n\t"
        "cli"
        : "=r"(flags)
        :
        : "memory"
    );
    return flags;
}

/**
 * Restore interrupt state
 * 
 * @param flags     Previously saved flags from interrupts_disable()
 */
static inline void interrupts_restore(uint64_t flags)
{
    __asm__ volatile(
        "push %0\n\t"
        "popfq"
        :
        : "r"(flags)
        : "memory", "cc"
    );
}

/**
 * Check if interrupts are enabled
 * 
 * @return          true if interrupts are enabled
 */
static inline bool interrupts_enabled(void)
{
    uint64_t flags;
    __asm__ volatile("pushfq; pop %0" : "=r"(flags));
    return (flags & (1 << 9)) != 0;
}

/**
 * Dump IDT information to console
 */
void idt_dump(void);

/**
 * Dump interrupt frame for debugging
 * 
 * @param frame     Pointer to interrupt frame
 */
void dump_interrupt_frame(const interrupt_frame_t *frame);

/**
 * Get exception name string
 * 
 * @param vector    Exception vector number
 * @return          Exception name string
 */
const char *exception_name(uint8_t vector);

/* ===========================================================================
 * I/O Port Access (needed for PIC)
 * ===========================================================================
 */

/**
 * Read byte from I/O port
 */
static inline uint8_t inb(uint16_t port)
{
    uint8_t val;
    __asm__ volatile("inb %1, %0" : "=a"(val) : "Nd"(port));
    return val;
}

/**
 * Write byte to I/O port
 */
static inline void outb(uint16_t port, uint8_t val)
{
    __asm__ volatile("outb %0, %1" :: "a"(val), "Nd"(port));
}

/**
 * I/O wait (short delay)
 */
static inline void io_wait(void)
{
    outb(0x80, 0);
}

#endif /* QUANTAVIRT_BOOT_IDT_H */
