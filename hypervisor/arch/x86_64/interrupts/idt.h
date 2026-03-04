/* ===========================================================================
 * QuantaVirt Hypervisor - x86_64 IDT (Interrupt Descriptor Table)
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * IDT entry types, interrupt gate setup, and exception vector definitions.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_ARCH_X86_64_IDT_H
#define QUANTAVIRT_ARCH_X86_64_IDT_H

#include <quantavirt/types.h>

/* ===========================================================================
 * Exception Vectors
 * ===========================================================================
 */

#define EXCEPTION_DE            0   /* Divide Error */
#define EXCEPTION_DB            1   /* Debug */
#define EXCEPTION_NMI           2   /* Non-Maskable Interrupt */
#define EXCEPTION_BP            3   /* Breakpoint */
#define EXCEPTION_OF            4   /* Overflow */
#define EXCEPTION_BR            5   /* Bound Range Exceeded */
#define EXCEPTION_UD            6   /* Invalid Opcode */
#define EXCEPTION_NM            7   /* Device Not Available */
#define EXCEPTION_DF            8   /* Double Fault */
#define EXCEPTION_TS            10  /* Invalid TSS */
#define EXCEPTION_NP            11  /* Segment Not Present */
#define EXCEPTION_SS            12  /* Stack Segment Fault */
#define EXCEPTION_GP            13  /* General Protection */
#define EXCEPTION_PF            14  /* Page Fault */
#define EXCEPTION_MF            16  /* x87 FPU Error */
#define EXCEPTION_AC            17  /* Alignment Check */
#define EXCEPTION_MC            18  /* Machine Check */
#define EXCEPTION_XF            19  /* SIMD Floating-Point */
#define EXCEPTION_VE            20  /* Virtualization Exception */
#define EXCEPTION_CP            21  /* Control Protection */
#define EXCEPTION_HV            28  /* Hypervisor Injection */
#define EXCEPTION_VC            29  /* VMM Communication */
#define EXCEPTION_SX            30  /* Security Exception */

#define NUM_EXCEPTIONS          32
#define NUM_IDT_ENTRIES         256

/* ===========================================================================
 * Gate Types
 * ===========================================================================
 */

#define IDT_TYPE_INTERRUPT      0x0E    /* 64-bit interrupt gate */
#define IDT_TYPE_TRAP           0x0F    /* 64-bit trap gate */
#define IDT_DPL_KERNEL          0       /* Ring 0 */
#define IDT_DPL_USER            3       /* Ring 3 */

/* ===========================================================================
 * IDT Entry Structure (16 bytes for x86-64)
 * ===========================================================================
 */

typedef struct {
    uint16_t    offset_low;     /* Offset bits [15:0] */
    uint16_t    selector;       /* Code segment selector */
    uint8_t     ist;            /* IST index (0 = legacy stack) */
    uint8_t     type_attr;      /* Type and attributes */
    uint16_t    offset_mid;     /* Offset bits [31:16] */
    uint32_t    offset_high;    /* Offset bits [63:32] */
    uint32_t    reserved;       /* Must be zero */
} __attribute__((packed)) idt_entry_t;

/* IDT register (IDTR) */
typedef struct {
    uint16_t    limit;
    uint64_t    base;
} __attribute__((packed)) idt_ptr_t;

/* ===========================================================================
 * IDT API
 * ===========================================================================
 */

/**
 * Initialize the IDT with default exception handlers.
 */
void idt_init(void);

/**
 * Set an IDT entry (install an interrupt/trap gate).
 * @param vector    Interrupt vector (0-255)
 * @param handler   Handler function address
 * @param selector  Code segment selector (typically 0x08)
 * @param type      IDT_TYPE_INTERRUPT or IDT_TYPE_TRAP
 * @param dpl       Privilege level (0 = kernel, 3 = user)
 * @param ist       IST index (0 = no IST)
 */
void idt_set_entry(uint8_t vector, uint64_t handler, uint16_t selector,
                   uint8_t type, uint8_t dpl, uint8_t ist);

/**
 * Load the IDT into the IDTR register.
 */
void idt_load(void);

/**
 * Get the IDT entry for a given vector.
 */
const idt_entry_t *idt_get_entry(uint8_t vector);

/**
 * Register a C-level interrupt handler for a vector.
 * @param vector    Interrupt vector
 * @param handler   Handler function (receives vector and error code)
 * @return          0 on success
 */
typedef void (*interrupt_handler_t)(uint8_t vector, uint64_t error_code,
                                     void *frame);

int idt_register_handler(uint8_t vector, interrupt_handler_t handler);

/**
 * Unregister an interrupt handler.
 */
void idt_unregister_handler(uint8_t vector);

/* ===========================================================================
 * Interrupt Frame (pushed by CPU on interrupt)
 * ===========================================================================
 */

typedef struct {
    /* Registers pushed by our stub */
    uint64_t r15, r14, r13, r12;
    uint64_t r11, r10, r9,  r8;
    uint64_t rbp, rdi, rsi, rdx;
    uint64_t rcx, rbx, rax;
    /* Pushed by ISR stub */
    uint64_t vector;
    uint64_t error_code;
    /* Pushed by CPU */
    uint64_t rip;
    uint64_t cs;
    uint64_t rflags;
    uint64_t rsp;
    uint64_t ss;
} __attribute__((packed)) interrupt_frame_t;

#endif /* QUANTAVIRT_ARCH_X86_64_IDT_H */
