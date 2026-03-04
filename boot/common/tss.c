/* ===========================================================================
 * QuantaVirt Hypervisor - Task State Segment (TSS) Implementation
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * TSS and GDT management for x86-64 long mode.
 * ===========================================================================
 */

#include <boot/tss.h>
#include <boot/print.h>
#include <boot/page_alloc.h>
#include <boot/string.h>
#include <boot/memory.h>

/* ===========================================================================
 * Static Data
 * ===========================================================================
 */

/**
 * Global Descriptor Table
 * 
 * Layout (must match GDT selectors in header):
 *   0x00: Null descriptor
 *   0x08: Kernel code segment (64-bit)
 *   0x10: Kernel data segment
 *   0x18: User code segment (placeholder)
 *   0x20: User data segment (placeholder)
 *   0x28: TSS descriptor (16 bytes, occupies 0x28 and 0x30)
 *   0x38: End of GDT
 * 
 * Total size: 56 bytes (7 entries, but TSS takes 2 slots)
 */
#define GDT_ENTRIES     7
#define GDT_SIZE        (GDT_ENTRIES * 8)

static uint64_t gdt[GDT_ENTRIES] __attribute__((aligned(16)));
static gdt_pointer_t gdt_ptr;

/**
 * Task State Segment
 * Must be 16-byte aligned for performance
 */
static tss_t tss __attribute__((aligned(16)));

/**
 * IST Stacks
 * Each stack is IST_STACK_SIZE bytes
 * We allocate 3 IST stacks: Double Fault, Machine Check, NMI
 */
static uint8_t *ist_stacks[IST_COUNT];
static bool tss_initialized = false;

/* ===========================================================================
 * GDT Management
 * ===========================================================================
 */

/**
 * Create a 64-bit GDT code segment descriptor
 */
static uint64_t gdt_create_code_segment(uint8_t dpl, bool long_mode)
{
    uint64_t descriptor = 0;
    
    /* 
     * 64-bit code segment:
     * - Base and limit are ignored in long mode
     * - Access byte: Present(1) | DPL(2) | S=1 | Type=1010 (execute/read)
     * - Flags: L=1 for long mode, D=0 for 64-bit
     */
    
    /* Access byte */
    uint8_t access = 0x9A;  /* P=1, DPL=0, S=1, Type=1010 */
    access |= (dpl & 0x03) << 5;
    
    /* Flags: Granularity=1, D/B=0, L=1 (for 64-bit), AVL=0 */
    uint8_t flags = 0x20;  /* L=1 for long mode */
    if (long_mode) {
        flags |= 0x20;
    }
    flags |= 0x80;  /* Granularity = 1 (4KB pages) */
    
    /* Build descriptor */
    /* Limit 0-15 (bits 0-15) */
    descriptor |= 0xFFFF;
    /* Limit 16-19 in flags byte (bits 48-51) */
    descriptor |= ((uint64_t)(0x0F | flags) << 48);
    /* Access byte (bits 40-47) */
    descriptor |= ((uint64_t)access << 40);
    
    return descriptor;
}

/**
 * Create a 64-bit GDT data segment descriptor
 */
static uint64_t gdt_create_data_segment(uint8_t dpl)
{
    uint64_t descriptor = 0;
    
    /* 
     * 64-bit data segment:
     * - Base and limit are ignored in long mode
     * - Access byte: Present(1) | DPL(2) | S=1 | Type=0010 (read/write)
     */
    
    /* Access byte */
    uint8_t access = 0x92;  /* P=1, DPL=0, S=1, Type=0010 */
    access |= (dpl & 0x03) << 5;
    
    /* Flags: Granularity=1, D/B=0, L=0, AVL=0 */
    uint8_t flags = 0x80;  /* Granularity = 1 */
    
    /* Build descriptor */
    descriptor |= 0xFFFF;  /* Limit 0-15 */
    descriptor |= ((uint64_t)(0x0F | flags) << 48);  /* Limit 16-19 + flags */
    descriptor |= ((uint64_t)access << 40);  /* Access byte */
    
    return descriptor;
}

/**
 * gdt_set_tss_descriptor - Set up the TSS descriptor in the GDT
 */
void gdt_set_tss_descriptor(uint64_t tss_addr, uint32_t tss_size)
{
    tss_descriptor_t *tss_desc = (tss_descriptor_t *)&gdt[5];  /* Index 5 = 0x28 */
    
    /* Clear the descriptor */
    memset(tss_desc, 0, sizeof(tss_descriptor_t));
    
    /* Set limit (size - 1) */
    uint32_t limit = tss_size - 1;
    tss_desc->limit_low = limit & 0xFFFF;
    tss_desc->limit_high_flags = (limit >> 16) & 0x0F;
    
    /* Set base address */
    tss_desc->base_low = tss_addr & 0xFFFF;
    tss_desc->base_mid = (tss_addr >> 16) & 0xFF;
    tss_desc->base_mid2 = (tss_addr >> 24) & 0xFF;
    tss_desc->base_high = (tss_addr >> 32) & 0xFFFFFFFF;
    
    /* Set type and attributes */
    /* Type = 1001 (64-bit TSS available), P=1, DPL=0 */
    tss_desc->type_attr = TSS_TYPE_AVAILABLE | 0x80;  /* Present bit */
    
    /* Reserved must be 0 */
    tss_desc->reserved = 0;
}

/**
 * gdt_init - Initialize the Global Descriptor Table
 */
int gdt_init(void)
{
    kprintf("[GDT] Initializing Global Descriptor Table...\n");
    
    /* Clear GDT */
    memset(gdt, 0, sizeof(gdt));
    
    /* Entry 0: Null descriptor (required) */
    gdt[0] = 0;
    
    /* Entry 1 (0x08): Kernel code segment - 64-bit, DPL 0 */
    gdt[1] = gdt_create_code_segment(0, true);
    
    /* Entry 2 (0x10): Kernel data segment - DPL 0 */
    gdt[2] = gdt_create_data_segment(0);
    
    /* Entry 3 (0x18): User code segment - 64-bit, DPL 3 (placeholder) */
    gdt[3] = gdt_create_code_segment(3, true);
    
    /* Entry 4 (0x20): User data segment - DPL 3 (placeholder) */
    gdt[4] = gdt_create_data_segment(3);
    
    /* Entries 5-6 (0x28-0x30): TSS descriptor (16 bytes) */
    /* Will be set up by tss_init() */
    gdt[5] = 0;
    gdt[6] = 0;
    
    /* Set up GDT pointer */
    gdt_ptr.limit = GDT_SIZE - 1;
    gdt_ptr.base = (uint64_t)gdt;
    
    kprintf("[GDT] GDT at 0x%016llx, size %u bytes\n", 
            gdt_ptr.base, gdt_ptr.limit + 1);
    
    return 0;
}

/**
 * gdt_load - Load the GDT and reload segment registers
 */
void gdt_load(void)
{
    lgdt(&gdt_ptr);
    reload_segments();
}

/**
 * reload_segments - Reload segment registers after GDT change
 * 
 * In long mode, we need to:
 * 1. Far jump to reload CS
 * 2. Reload DS, ES, FS, GS, SS
 */
void reload_segments(void)
{
    __asm__ volatile(
        /* Reload CS via far return */
        "pushq %0\n\t"           /* Push new CS */
        "leaq 1f(%%rip), %%rax\n\t"  /* Get address of label 1 */
        "pushq %%rax\n\t"        /* Push return address */
        "lretq\n\t"              /* Far return to reload CS */
        "1:\n\t"
        /* Reload data segments */
        "movw %1, %%ax\n\t"
        "movw %%ax, %%ds\n\t"
        "movw %%ax, %%es\n\t"
        "movw %%ax, %%ss\n\t"
        /* FS and GS can be 0 or kernel data */
        "xorw %%ax, %%ax\n\t"
        "movw %%ax, %%fs\n\t"
        "movw %%ax, %%gs\n\t"
        :
        : "i"((uint64_t)GDT_KERNEL_CODE_SEL), "i"((uint16_t)GDT_KERNEL_DATA_SEL)
        : "rax", "memory"
    );
}

/**
 * gdt_dump - Dump GDT information for debugging
 */
void gdt_dump(void)
{
    gdt_pointer_t current_gdt;
    sgdt(&current_gdt);
    
    kprintf("\n--- GDT Dump ---\n");
    kprintf("GDT Base:  0x%016llx\n", current_gdt.base);
    kprintf("GDT Limit: 0x%04x (%u bytes)\n", current_gdt.limit, current_gdt.limit + 1);
    
    kprintf("\nGDT Entries:\n");
    kprintf("  [0x00] Null:        0x%016llx\n", gdt[0]);
    kprintf("  [0x08] Kernel Code: 0x%016llx\n", gdt[1]);
    kprintf("  [0x10] Kernel Data: 0x%016llx\n", gdt[2]);
    kprintf("  [0x18] User Code:   0x%016llx\n", gdt[3]);
    kprintf("  [0x20] User Data:   0x%016llx\n", gdt[4]);
    kprintf("  [0x28] TSS Low:     0x%016llx\n", gdt[5]);
    kprintf("  [0x30] TSS High:    0x%016llx\n", gdt[6]);
}

/* ===========================================================================
 * TSS Management
 * ===========================================================================
 */

/**
 * Allocate IST stacks
 */
static int allocate_ist_stacks(void)
{
    /* We need IST stacks for:
     * IST1: Double Fault
     * IST2: Machine Check
     * IST3: NMI
     * IST4-7: Reserved (not allocated)
     */
    
    kprintf("[TSS] Allocating IST stacks (%u KB each)...\n", 
            IST_STACK_SIZE / 1024);
    
    /* Calculate pages needed per stack */
    uint64_t pages_per_stack = (IST_STACK_SIZE + PAGE_SIZE - 1) / PAGE_SIZE;
    
    /* Allocate stacks for IST 1-3 */
    for (int i = 0; i < 3; i++) {
        uint64_t stack_base = page_alloc_contiguous(pages_per_stack);
        if (stack_base == 0) {
            kprintf("[TSS] Error: Failed to allocate IST%d stack\n", i + 1);
            /* Free already allocated stacks */
            for (int j = 0; j < i; j++) {
                if (ist_stacks[j]) {
                    page_free_contiguous((uint64_t)ist_stacks[j], pages_per_stack);
                    ist_stacks[j] = NULL;
                }
            }
            return -1;
        }
        
        ist_stacks[i] = (uint8_t *)stack_base;
        
        /* Zero the stack for security */
        memset(ist_stacks[i], 0, IST_STACK_SIZE);
        
        kprintf("[TSS]   IST%d: 0x%016llx - 0x%016llx\n",
                i + 1, stack_base, stack_base + IST_STACK_SIZE);
    }
    
    /* Initialize remaining IST entries to NULL */
    for (int i = 3; i < IST_COUNT; i++) {
        ist_stacks[i] = NULL;
    }
    
    return 0;
}

/**
 * tss_init - Initialize the Task State Segment
 */
int tss_init(void)
{
    int ret;
    
    if (tss_initialized) {
        kprintf("[TSS] Warning: TSS already initialized\n");
        return 0;
    }
    
    kprintf("\n=== Initializing Task State Segment ===\n");
    
    /* Initialize GDT first */
    ret = gdt_init();
    if (ret != 0) {
        kprintf("[TSS] Error: GDT initialization failed\n");
        return ret;
    }
    
    /* Allocate IST stacks */
    ret = allocate_ist_stacks();
    if (ret != 0) {
        kprintf("[TSS] Error: IST stack allocation failed\n");
        return ret;
    }
    
    /* Initialize TSS structure */
    kprintf("[TSS] Setting up TSS structure...\n");
    memset(&tss, 0, sizeof(tss_t));
    
    /* Set RSP0 - we don't use ring 3 in Type 1 hypervisor, 
     * but set it to current stack anyway */
    uint64_t current_rsp;
    __asm__ volatile("mov %%rsp, %0" : "=r"(current_rsp));
    tss.rsp0 = current_rsp;
    
    /* Set IST entries (point to TOP of stack, stacks grow down) */
    tss.ist1 = (uint64_t)(ist_stacks[0] + IST_STACK_SIZE);  /* Double Fault */
    tss.ist2 = (uint64_t)(ist_stacks[1] + IST_STACK_SIZE);  /* Machine Check */
    tss.ist3 = (uint64_t)(ist_stacks[2] + IST_STACK_SIZE);  /* NMI */
    
    /* IST 4-7 not used, leave as 0 */
    tss.ist4 = 0;
    tss.ist5 = 0;
    tss.ist6 = 0;
    tss.ist7 = 0;
    
    /* Set IOPB offset to TSS size (no I/O permission bitmap) */
    tss.iopb_offset = TSS_SIZE;
    
    kprintf("[TSS] TSS at 0x%016llx, size %u bytes\n", 
            (uint64_t)&tss, TSS_SIZE);
    kprintf("[TSS] RSP0: 0x%016llx\n", tss.rsp0);
    kprintf("[TSS] IST1 (DF):  0x%016llx\n", tss.ist1);
    kprintf("[TSS] IST2 (MCE): 0x%016llx\n", tss.ist2);
    kprintf("[TSS] IST3 (NMI): 0x%016llx\n", tss.ist3);
    
    /* Set up TSS descriptor in GDT */
    kprintf("[TSS] Adding TSS descriptor to GDT...\n");
    gdt_set_tss_descriptor((uint64_t)&tss, TSS_SIZE);
    
    /* Load the new GDT */
    kprintf("[TSS] Loading GDT...\n");
    gdt_load();
    
    /* Load TSS */
    kprintf("[TSS] Loading TSS (selector 0x%02x)...\n", GDT_TSS_SEL);
    tss_load(GDT_TSS_SEL);
    
    /* Verify TSS was loaded */
    uint16_t loaded_tr = str();
    if (loaded_tr != GDT_TSS_SEL) {
        kprintf("[TSS] Error: TR mismatch! Expected 0x%02x, got 0x%02x\n",
                GDT_TSS_SEL, loaded_tr);
        return -1;
    }
    
    tss_initialized = true;
    
    kprintf("\n[TSS] Task State Segment initialized successfully!\n");
    
    return 0;
}

/**
 * tss_set_rsp0 - Set the ring 0 stack pointer
 */
void tss_set_rsp0(uint64_t rsp0)
{
    tss.rsp0 = rsp0;
}

/**
 * tss_set_ist - Set an IST entry
 */
int tss_set_ist(uint32_t ist_index, uint64_t stack_top)
{
    if (ist_index < 1 || ist_index > 7) {
        return -1;
    }
    
    uint64_t *ist_ptr = &tss.ist1 + (ist_index - 1);
    *ist_ptr = stack_top;
    
    return 0;
}

/**
 * tss_get_ist - Get an IST entry value
 */
uint64_t tss_get_ist(uint32_t ist_index)
{
    if (ist_index < 1 || ist_index > 7) {
        return 0;
    }
    
    uint64_t *ist_ptr = &tss.ist1 + (ist_index - 1);
    return *ist_ptr;
}

/**
 * tss_load - Load the TSS using LTR instruction
 */
void tss_load(uint16_t selector)
{
    ltr(selector);
}

/**
 * tss_get - Get pointer to the TSS structure
 */
tss_t *tss_get(void)
{
    return &tss;
}

/**
 * tss_dump - Dump TSS information for debugging
 */
void tss_dump(void)
{
    kprintf("\n--- TSS Dump ---\n");
    kprintf("TSS Address: 0x%016llx\n", (uint64_t)&tss);
    kprintf("TSS Size:    %u bytes\n", TSS_SIZE);
    kprintf("Initialized: %s\n", tss_initialized ? "YES" : "NO");
    
    /* Check if TSS is loaded */
    uint16_t current_tr = str();
    kprintf("Task Register: 0x%04x\n", current_tr);
    
    kprintf("\nStack Pointers:\n");
    kprintf("  RSP0: 0x%016llx\n", tss.rsp0);
    kprintf("  RSP1: 0x%016llx\n", tss.rsp1);
    kprintf("  RSP2: 0x%016llx\n", tss.rsp2);
    
    kprintf("\nInterrupt Stack Table (IST):\n");
    kprintf("  IST1 (Double Fault): 0x%016llx", tss.ist1);
    if (ist_stacks[0]) {
        kprintf(" [base: 0x%016llx]\n", (uint64_t)ist_stacks[0]);
    } else {
        kprintf(" [not allocated]\n");
    }
    
    kprintf("  IST2 (Machine Check): 0x%016llx", tss.ist2);
    if (ist_stacks[1]) {
        kprintf(" [base: 0x%016llx]\n", (uint64_t)ist_stacks[1]);
    } else {
        kprintf(" [not allocated]\n");
    }
    
    kprintf("  IST3 (NMI):           0x%016llx", tss.ist3);
    if (ist_stacks[2]) {
        kprintf(" [base: 0x%016llx]\n", (uint64_t)ist_stacks[2]);
    } else {
        kprintf(" [not allocated]\n");
    }
    
    kprintf("  IST4 (Debug):         0x%016llx\n", tss.ist4);
    kprintf("  IST5:                 0x%016llx\n", tss.ist5);
    kprintf("  IST6:                 0x%016llx\n", tss.ist6);
    kprintf("  IST7:                 0x%016llx\n", tss.ist7);
    
    kprintf("\nI/O Permission Bitmap:\n");
    kprintf("  IOPB Offset: 0x%04x (%s)\n", 
            tss.iopb_offset,
            tss.iopb_offset >= TSS_SIZE ? "disabled" : "enabled");
    
    /* Dump GDT as well */
    gdt_dump();
}
