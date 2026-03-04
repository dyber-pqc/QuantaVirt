/* ===========================================================================
 * QuantaVirt Hypervisor - Bootloader Linker Script
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * This linker script controls the memory layout of the bootloader.
 * 
 * Memory Layout:
 *   0x7C00 - 0x7DFF : Stage 1 (MBR, 512 bytes)
 *   0x7E00 - 0xFFFF : Stage 2 (~32KB)
 *   0x1000 - 0x4FFF : Page Tables (16KB)
 *   0x9FC00         : Stack (grows down)
 *   0xB8000         : VGA Text Buffer
 *   0x100000        : Kernel Load Address (1MB)
 * =========================================================================== */

OUTPUT_FORMAT("elf64-x86-64")
OUTPUT_ARCH(i386:x86-64)
ENTRY(_start)

/* Memory regions */
MEMORY
{
    /* Stage 1 - MBR */
    stage1 (rwx) : ORIGIN = 0x7C00, LENGTH = 512
    
    /* Stage 2 - Second stage bootloader */
    stage2 (rwx) : ORIGIN = 0x7E00, LENGTH = 32K
    
    /* Page tables region */
    pagetables (rw) : ORIGIN = 0x1000, LENGTH = 16K
    
    /* Low memory for data structures */
    lowmem (rw) : ORIGIN = 0x5000, LENGTH = 0x2C00
}

SECTIONS
{
    /* ===== Stage 1 (MBR) ===== */
    .stage1 0x7C00 :
    {
        boot/bios/stage1.o(.text)
        boot/bios/stage1.o(.data)
        boot/bios/stage1.o(.rodata)
        
        /* Ensure boot signature at offset 510 */
        . = 510;
        SHORT(0xAA55)
    } > stage1
    
    ASSERT(SIZEOF(.stage1) == 512, "Stage 1 must be exactly 512 bytes")

    /* ===== Stage 2 ===== */
    .stage2 0x7E00 :
    {
        *stage2*.o(.text)
        *stage2*.o(.text.*)
        
        /* Include other bootloader modules */
        *a20*.o(.text)
        *gdt*.o(.text)
        *protected_mode*.o(.text)
        *long_mode*.o(.text)
    } > stage2
    
    .stage2.data :
    {
        *stage2*.o(.data)
        *stage2*.o(.rodata)
        *a20*.o(.data)
        *gdt*.o(.data)
        *protected_mode*.o(.data)
        *long_mode*.o(.data)
        
        /* GDT must be aligned */
        . = ALIGN(16);
        *gdt*.o(.gdt)
    } > stage2

    .stage2.bss (NOLOAD) :
    {
        *stage2*.o(.bss)
        *(COMMON)
    } > stage2

    /* ===== Page Tables ===== */
    .pagetables 0x1000 (NOLOAD) :
    {
        __pml4_base = .;
        . += 0x1000;                /* PML4 - 4KB */
        
        __pdpt_base = .;
        . += 0x1000;                /* PDPT - 4KB */
        
        __pd_base = .;
        . += 0x1000;                /* PD - 4KB */
        
        __pt_base = .;
        . += 0x1000;                /* PT - 4KB */
    } > pagetables

    /* ===== Boot Info and Memory Map ===== */
    .bootdata 0x5000 (NOLOAD) :
    {
        __boot_info = .;
        . += 256;                   /* Boot info structure */
        
        __memory_map = .;
        . += 24 * 64;               /* Memory map (64 entries max) */
        
        __memory_map_entries = .;
        . += 8;
    } > lowmem

    /* ===== Debug Sections ===== */
    .debug_info     0 : { *(.debug_info) }
    .debug_abbrev   0 : { *(.debug_abbrev) }
    .debug_line     0 : { *(.debug_line) }
    .debug_frame    0 : { *(.debug_frame) }
    .debug_str      0 : { *(.debug_str) }
    .debug_loc      0 : { *(.debug_loc) }
    .debug_ranges   0 : { *(.debug_ranges) }

    /* Discard unnecessary sections */
    /DISCARD/ :
    {
        *(.note*)
        *(.comment*)
        *(.eh_frame*)
        *(.gnu.hash)
        *(.dynsym)
        *(.dynstr)
        *(.dynamic)
        *(.plt*)
        *(.interp)
        *(.gnu*)
    }
}

/* Symbol exports for assembly code */
PROVIDE(__stage1_start = 0x7C00);
PROVIDE(__stage2_start = 0x7E00);
PROVIDE(__stage2_end = ADDR(.stage2) + SIZEOF(.stage2) + SIZEOF(.stage2.data));
PROVIDE(__stack_top = 0x9FC00);
PROVIDE(__vga_buffer = 0xB8000);
PROVIDE(__kernel_load_addr = 0x100000);