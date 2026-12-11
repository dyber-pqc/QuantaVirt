/* ===========================================================================
 * QuantaVirt Hypervisor - Multiboot Linker Script
 * File: boot/multiboot/linker.ld
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Linker script for Multiboot2-compliant QuantaVirt loader.
 * The hypervisor is loaded at 1MB (0x100000) by the bootloader.
 * 
 * CRITICAL: The multiboot2 header MUST be within the first 32KB of the image!
 * ===========================================================================
 */

/* Entry point - defined in entry.asm */
ENTRY(_start)

/* Load address - standard location for Multiboot kernels */
LOAD_ADDR = 0x100000;

SECTIONS
{
    /* Start at 1MB physical address */
    . = LOAD_ADDR;
    __kernel_start = .;
    
    /* ===================================================================== */
    /* Multiboot Headers - MUST BE FIRST */
    /* MB1 header first: QEMU -kernel scans for MB1 magic (first 8KB) */
    /* MB2 header second: GRUB2 scans for MB2 magic (first 32KB) */
    /* ===================================================================== */

    .multiboot ALIGN(4) :
    {
        KEEP(*(.multiboot))
    }

    .multiboot2 ALIGN(8) :
    {
        KEEP(*(.multiboot2))
    }
    
    /* ===================================================================== */
    /* Code Section */
    /* ===================================================================== */
    
    .text ALIGN(4K) :
    {
        __text_start = .;
        
        /* Entry point code first */
        *(.text.entry)
        *(.text.boot)
        
        /* Main code */
        *(.text)
        *(.text.*)
        
        /* GNU linkonce sections */
        *(.gnu.linkonce.t.*)

        /* SRSO safe RET, aliased pair (AMD family 0x19, boot/common/
         * retbleed.asm): the untraining entry on a 2 MiB boundary, the safe
         * RET at the same address with bits 2, 8, 14 and 20 set, which Zen
         * 3/4's branch predictor maps to the same entry (Linux's
         * vmlinux.lds.S). Inside .text, so the padding is file content: the
         * signed range __kernel_start..__trampoline_end stays one loaded
         * segment (tools/pqc-sign) and hv_harden_memory keeps the pair
         * executable. Costs up to ~3 MiB of padding; the layout does not
         * depend on the CPU. The section names do not match *(.text.*). */
        . = ALIGN(0x200000);
        KEEP(*(.srso_alias_untrain))
        . = qv_srso_alias_untrain + 0x104104;
        KEEP(*(.srso_alias_safe))

        __text_end = .;
    }

    /* ===================================================================== */
    /* Trampoline Code (AP startup, copied to <1MB at runtime) */
    /* ===================================================================== */

    .trampoline ALIGN(4K) :
    {
        __trampoline_start = .;
        *(.trampoline)
        __trampoline_end = .;
    }

    /* ===================================================================== */
    /* Read-Only Data */
    /* ===================================================================== */

    .rodata ALIGN(4K) :
    {
        __rodata_start = .;
        
        *(.rodata)
        *(.rodata.*)
        *(.gnu.linkonce.r.*)
        
        /* String literals */
        *(.rodata.str1.1)
        *(.rodata.str1.4)
        *(.rodata.str1.8)
        
        __rodata_end = .;
    }
    
    /* ===================================================================== */
    /* Data Section */
    /* ===================================================================== */
    
    .data ALIGN(4K) :
    {
        __data_start = .;
        
        *(.data)
        *(.data.*)
        *(.gnu.linkonce.d.*)
        
        __data_end = .;
    }
    
    /* ===================================================================== */
    /* BSS Section (uninitialized data) */
    /* ===================================================================== */
    
    .bss ALIGN(4K) :
    {
        __bss_start = .;
        
        *(.bss)
        *(.bss.*)
        *(.gnu.linkonce.b.*)
        *(COMMON)
        
        __bss_end = .;
    }
    
    /* ===================================================================== */
    /* Boot Stack */
    /* ===================================================================== */
    
    .boot_stack ALIGN(4K) (NOLOAD) :
    {
        __stack_bottom = .;
        . += 512K;  /* 512KB boot stack — ML-KEM-1024 keygen+encaps needs ~300KB */
        __stack_top = .;
    }
    
    /* ===================================================================== */
    /* Page Tables (identity mapping for boot) */
    /* ===================================================================== */
    
    .page_tables ALIGN(4K) (NOLOAD) :
    {
        __page_tables_start = .;
        
        /* PML4 (Page Map Level 4) - 4KB */
        __pml4 = .;
        . += 4K;
        
        /* PDPT (Page Directory Pointer Table) - 4KB */
        __pdpt = .;
        . += 4K;
        
        /* PD (Page Directory) - 4KB */
        __pd = .;
        . += 4K;
        
        /* PT (Page Table) - enough for first 2MB */
        __pt = .;
        . += 4K;
        
        __page_tables_end = .;
    }
    
    /* ===================================================================== */
    /* End of Kernel */
    /* ===================================================================== */
    
    . = ALIGN(4K);
    __kernel_end = .;
    __kernel_size = __kernel_end - LOAD_ADDR;
    
    /* ===================================================================== */
    /* Debug Sections (stripped in release) */
    /* ===================================================================== */
    
    .comment 0 : { *(.comment) }
    .debug 0 : { *(.debug) }
    .debug_line 0 : { *(.debug_line) }
    .debug_info 0 : { *(.debug_info) }
    .debug_abbrev 0 : { *(.debug_abbrev) }
    .debug_aranges 0 : { *(.debug_aranges) }
    .debug_str 0 : { *(.debug_str) }
    .debug_ranges 0 : { *(.debug_ranges) }
    .debug_loc 0 : { *(.debug_loc) }
    
    /* ===================================================================== */
    /* Discard Unwanted Sections */
    /* ===================================================================== */
    
    /DISCARD/ :
    {
        *(.note.GNU-stack)
        *(.note.gnu.build-id)
        *(.eh_frame)
        *(.eh_frame_hdr)
        *(.gcc_except_table)
    }
}

/* =========================================================================== */
/* Symbol Assertions */
/* =========================================================================== */

/* Ensure multiboot header is within first 32KB (Multiboot2 requirement) */
ASSERT(. - LOAD_ADDR < 32768 || __text_start - LOAD_ADDR < 32768, 
       "Multiboot2 header must be within first 32KB")

/* Ensure we don't exceed reasonable size for bootloader */
ASSERT(__kernel_size < 64M,
       "Kernel image exceeds 64MB - check for bloat")

/* ===========================================================================
 * Return-thunk layout the SRSO and Retbleed mitigations depend on
 * (boot/common/retbleed.asm; checked again by
 * scripts/testing/check-kernel-retpoline.sh)
 * =========================================================================== */
ASSERT((qv_srso_safe_ret & 0x3f) == 0, "qv_srso_safe_ret must start a 64-byte line")
ASSERT(qv_srso_untrain == qv_srso_safe_ret - 2, "qv_srso_untrain must be the MOVABS 2 bytes before qv_srso_safe_ret")
ASSERT((qv_srso_alias_untrain & 0x1fffff) == 0, "qv_srso_alias_untrain must be 2 MiB aligned")
ASSERT(qv_srso_alias_safe_ret == (qv_srso_alias_untrain | 0x104104), "SRSO alias pair must differ only in bits 2, 8, 14 and 20")
