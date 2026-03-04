/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/* Copyright (c) 2024 Dyber, Inc. */
/* QuantaVirt Hypervisor Linker Script - x86_64 */

OUTPUT_FORMAT("elf64-x86-64")
OUTPUT_ARCH(i386:x86-64)
ENTRY(_start)

/* Hypervisor loads at higher-half virtual address */
KERNEL_VMA = 0xFFFFFFFF80000000;
KERNEL_LMA = 0x100000;  /* 1 MB physical load address */

SECTIONS
{
    . = KERNEL_VMA;

    /* Text section - executable code */
    .text ALIGN(4096) : AT(KERNEL_LMA)
    {
        _text_start = .;
        *(.text.boot)        /* Boot entry point first */
        *(.text.init)        /* Initialization code */
        *(.text .text.*)     /* All other code */
        _text_end = .;
    }

    /* Read-only data */
    .rodata ALIGN(4096) : AT(KERNEL_LMA + (_rodata_start - _text_start))
    {
        _rodata_start = .;
        *(.rodata .rodata.*)
        _rodata_end = .;
    }

    /* Initialization arrays */
    .init_array ALIGN(8) : AT(KERNEL_LMA + (_init_array_start - _text_start))
    {
        _init_array_start = .;
        KEEP(*(.init_array))
        KEEP(*(SORT(.init_array.*)))
        _init_array_end = .;
    }

    /* Read-write data */
    .data ALIGN(4096) : AT(KERNEL_LMA + (_data_start - _text_start))
    {
        _data_start = .;
        *(.data .data.*)
        _data_end = .;
    }

    /* Per-CPU data template */
    .percpu ALIGN(4096) : AT(KERNEL_LMA + (_percpu_start - _text_start))
    {
        _percpu_start = .;
        *(.percpu .percpu.*)
        _percpu_end = .;
    }

    /* BSS - zero-initialized data */
    .bss ALIGN(4096) : AT(KERNEL_LMA + (_bss_start - _text_start))
    {
        _bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        _bss_end = .;
    }

    /* Hypervisor stack */
    . = ALIGN(4096);
    _stack_bottom = .;
    . += 64K;  /* 64 KB boot stack */
    _stack_top = .;

    /* IST stacks for NMI, #DF, #MC */
    . = ALIGN(4096);
    _ist_stack_nmi_bottom = .;
    . += 16K;
    _ist_stack_nmi_top = .;

    _ist_stack_df_bottom = .;
    . += 16K;
    _ist_stack_df_top = .;

    _ist_stack_mc_bottom = .;
    . += 16K;
    _ist_stack_mc_top = .;

    /* End of hypervisor image */
    . = ALIGN(4096);
    _kernel_end = .;

    /* Physical size of the hypervisor image */
    _kernel_size = _kernel_end - KERNEL_VMA;

    /* Discard unnecessary sections */
    /DISCARD/ :
    {
        *(.comment)
        *(.note .note.*)
        *(.eh_frame)
        *(.eh_frame_hdr)
        *(.gnu.hash)
        *(.dynsym)
        *(.dynstr)
    }
}
