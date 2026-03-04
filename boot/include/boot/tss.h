/* ===========================================================================
 * QuantaVirt Hypervisor - Task State Segment (TSS) Header
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * TSS definitions for x86-64 long mode.
 * 
 * In 64-bit mode, the TSS is used for:
 *   - RSP0-RSP2: Stack pointers for privilege level changes
 *   - IST1-IST7: Interrupt Stack Table for critical interrupts
 *   - I/O permission bitmap (optional)
 * 
 * The TSS is NOT used for hardware task switching in long mode.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_TSS_H
#define QUANTAVIRT_TSS_H

#include <boot/types.h>

/* ===========================================================================
 * TSS Constants
 * ===========================================================================
 */

/**
 * TSS size - 104 bytes minimum for x86-64
 * We use 104 bytes (no I/O permission bitmap)
 */
#define TSS_SIZE            104

/**
 * IST stack size - 16KB per IST stack
 * This is sufficient for exception handling
 */
#define IST_STACK_SIZE      (16 * 1024)

/**
 * Number of IST entries (IST1-IST7)
 */
#define IST_COUNT           7

/**
 * IST indices (used in IDT gate descriptors)
 * These match the IST field values in the IDT
 */
#define IST_NONE            0   /* Don't use IST, use current stack */
#define IST_DOUBLE_FAULT    1   /* IST1: Double fault handler */
#define IST_MACHINE_CHECK   2   /* IST2: Machine check handler */
#define IST_NMI             3   /* IST3: Non-maskable interrupt */
#define IST_DEBUG           4   /* IST4: Debug exceptions (optional) */
#define IST_RESERVED1       5   /* IST5: Reserved for future use */
#define IST_RESERVED2       6   /* IST6: Reserved for future use */
#define IST_RESERVED3       7   /* IST7: Reserved for future use */

/**
 * GDT Selectors
 * These must match the GDT layout in the bootloader
 */
#define GDT_NULL_SEL        0x00    /* Null descriptor */
#define GDT_KERNEL_CODE_SEL 0x08    /* Kernel code segment (64-bit) */
#define GDT_KERNEL_DATA_SEL 0x10    /* Kernel data segment */
#define GDT_USER_CODE_SEL   0x18    /* User code segment (if needed) */
#define GDT_USER_DATA_SEL   0x20    /* User data segment (if needed) */
#define GDT_TSS_SEL         0x28    /* TSS descriptor (16 bytes in 64-bit mode) */

/**
 * TSS Descriptor Type
 * In 64-bit mode, TSS descriptors are 16 bytes (system segment)
 */
#define TSS_TYPE_AVAILABLE  0x09    /* Available 64-bit TSS */
#define TSS_TYPE_BUSY       0x0B    /* Busy 64-bit TSS */

/* ===========================================================================
 * TSS Structures
 * ===========================================================================
 */

/**
 * Task State Segment for x86-64 long mode
 * 
 * This structure is 104 bytes and contains:
 * - Reserved fields for compatibility
 * - RSP0-RSP2 for privilege level stack switching
 * - IST1-IST7 for interrupt stack table
 * - I/O map base address
 * 
 * Note: In long mode, most fields are reserved/ignored.
 * Only RSP0-2, IST1-7, and IOPB are used.
 */
typedef struct __attribute__((packed)) {
    uint32_t reserved0;         /* 0x00: Reserved */
    
    /* Stack pointers for privilege level transitions */
    uint64_t rsp0;              /* 0x04: RSP for ring 0 (from ring 3) */
    uint64_t rsp1;              /* 0x0C: RSP for ring 1 (not used in QuantaVirt) */
    uint64_t rsp2;              /* 0x14: RSP for ring 2 (not used in QuantaVirt) */
    
    uint64_t reserved1;         /* 0x1C: Reserved */
    
    /* Interrupt Stack Table (IST) */
    /* Used for interrupts that need a known-good stack */
    uint64_t ist1;              /* 0x24: IST1 - Double Fault stack */
    uint64_t ist2;              /* 0x2C: IST2 - Machine Check stack */
    uint64_t ist3;              /* 0x34: IST3 - NMI stack */
    uint64_t ist4;              /* 0x3C: IST4 - Debug stack (optional) */
    uint64_t ist5;              /* 0x44: IST5 - Reserved */
    uint64_t ist6;              /* 0x4C: IST6 - Reserved */
    uint64_t ist7;              /* 0x54: IST7 - Reserved */
    
    uint64_t reserved2;         /* 0x5C: Reserved */
    uint16_t reserved3;         /* 0x64: Reserved */
    
    /* I/O Permission Bitmap base address */
    uint16_t iopb_offset;       /* 0x66: Offset to I/O permission bitmap */
                                /*       Set to TSS_SIZE if no IOPB */
} tss_t;

/**
 * TSS Descriptor for 64-bit mode (16 bytes)
 * 
 * In long mode, system segment descriptors (like TSS) are 16 bytes.
 * This is different from 32-bit mode where they are 8 bytes.
 */
typedef struct __attribute__((packed)) {
    /* First 8 bytes (low descriptor) */
    uint16_t limit_low;         /* Segment limit bits 0-15 */
    uint16_t base_low;          /* Base address bits 0-15 */
    uint8_t  base_mid;          /* Base address bits 16-23 */
    uint8_t  type_attr;         /* Type (4 bits) + S + DPL + P */
    uint8_t  limit_high_flags;  /* Limit bits 16-19 + flags */
    uint8_t  base_mid2;         /* Base address bits 24-31 */
    
    /* Second 8 bytes (high descriptor) */
    uint32_t base_high;         /* Base address bits 32-63 */
    uint32_t reserved;          /* Reserved, must be 0 */
} tss_descriptor_t;

/**
 * GDT Pointer structure for LGDT instruction
 */
typedef struct __attribute__((packed)) {
    uint16_t limit;             /* GDT size - 1 */
    uint64_t base;              /* GDT base address */
} gdt_pointer_t;

/**
 * GDT Entry structure (8 bytes for normal segments)
 */
typedef struct __attribute__((packed)) {
    uint16_t limit_low;
    uint16_t base_low;
    uint8_t  base_mid;
    uint8_t  access;
    uint8_t  granularity;
    uint8_t  base_high;
} gdt_entry_t;

/* ===========================================================================
 * TSS Public Interface
 * ===========================================================================
 */

/**
 * tss_init - Initialize the Task State Segment
 * 
 * This function:
 *   1. Allocates memory for TSS structure
 *   2. Allocates IST stacks
 *   3. Sets up the TSS with IST pointers
 *   4. Updates the GDT with TSS descriptor
 *   5. Loads the TSS with LTR instruction
 * 
 * Must be called before enabling interrupts if using IST.
 * 
 * @return: 0 on success, negative error code on failure
 */
int tss_init(void);

/**
 * tss_set_rsp0 - Set the ring 0 stack pointer
 * @rsp0: Stack pointer for ring 0
 * 
 * This is used when transitioning from ring 3 to ring 0.
 * In a Type 1 hypervisor, this may not be used if we
 * never run ring 3 code in the host.
 */
void tss_set_rsp0(uint64_t rsp0);

/**
 * tss_set_ist - Set an IST entry
 * @ist_index: IST index (1-7)
 * @stack_top: Top of the stack (stacks grow down)
 * 
 * @return: 0 on success, -1 if index is invalid
 */
int tss_set_ist(uint32_t ist_index, uint64_t stack_top);

/**
 * tss_get_ist - Get an IST entry value
 * @ist_index: IST index (1-7)
 * 
 * @return: IST stack pointer, or 0 if index is invalid
 */
uint64_t tss_get_ist(uint32_t ist_index);

/**
 * tss_load - Load the TSS using LTR instruction
 * @selector: GDT selector for TSS (typically GDT_TSS_SEL)
 * 
 * This must be called after the TSS descriptor is set up in the GDT.
 */
void tss_load(uint16_t selector);

/**
 * tss_get - Get pointer to the TSS structure
 * 
 * @return: Pointer to the current TSS
 */
tss_t *tss_get(void);

/**
 * tss_dump - Dump TSS information for debugging
 */
void tss_dump(void);

/* ===========================================================================
 * GDT Management
 * ===========================================================================
 */

/**
 * gdt_init - Initialize the Global Descriptor Table
 * 
 * Sets up a minimal GDT for 64-bit mode with:
 *   - Null descriptor
 *   - Kernel code segment (64-bit)
 *   - Kernel data segment
 *   - TSS descriptor (16 bytes)
 * 
 * @return: 0 on success, negative error code on failure
 */
int gdt_init(void);

/**
 * gdt_set_tss_descriptor - Set up the TSS descriptor in the GDT
 * @tss_addr: Physical address of the TSS
 * @tss_size: Size of the TSS structure
 */
void gdt_set_tss_descriptor(uint64_t tss_addr, uint32_t tss_size);

/**
 * gdt_load - Load the GDT using LGDT instruction
 */
void gdt_load(void);

/**
 * gdt_dump - Dump GDT information for debugging
 */
void gdt_dump(void);

/* ===========================================================================
 * Assembly Helper Functions
 * ===========================================================================
 */

/**
 * Load Task Register with TSS selector
 * Implemented in assembly
 */
static inline void ltr(uint16_t selector)
{
    __asm__ volatile("ltr %0" : : "r"(selector));
}

/**
 * Store Task Register
 */
static inline uint16_t str(void)
{
    uint16_t selector;
    __asm__ volatile("str %0" : "=r"(selector));
    return selector;
}

/**
 * Load GDT
 */
static inline void lgdt(const gdt_pointer_t *gdtp)
{
    __asm__ volatile("lgdt (%0)" : : "r"(gdtp) : "memory");
}

/**
 * Store GDT
 */
static inline void sgdt(gdt_pointer_t *gdtp)
{
    __asm__ volatile("sgdt (%0)" : : "r"(gdtp) : "memory");
}

/**
 * Reload segment registers after GDT change
 * This is necessary after loading a new GDT to update the cached descriptors
 */
void reload_segments(void);

#endif /* QUANTAVIRT_TSS_H */
