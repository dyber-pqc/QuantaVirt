/* ===========================================================================
 * QuantaVirt Hypervisor - Boot Common Header
 * File: boot/include/boot/boot.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Main header for QuantaVirt boot components.
 * Includes all common boot headers.
 *
 * QuantaVirt is a standalone Type 1 hypervisor that can optionally leverage
 * the QUAC100 PQC accelerator for enhanced cryptographic performance.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_BOOT_BOOT_H
#define QUANTAVIRT_BOOT_BOOT_H

/* Core type definitions */
#include <boot/types.h>

/* String functions */
#include <boot/string.h>

/* Memory functions */
#include <boot/memory.h>

/* Print/console functions */
#include <boot/print.h>

/* Multiboot2 definitions */
#include <boot/multiboot2.h>

/* ===========================================================================
 * QuantaVirt Boot Information
 * ===========================================================================
 */

/* Boot protocol types */
#define BOOT_PROTOCOL_BIOS          1   /* Legacy BIOS boot */
#define BOOT_PROTOCOL_UEFI          2   /* UEFI boot */
#define BOOT_PROTOCOL_MULTIBOOT     3   /* Multiboot/Multiboot2 */

/* QuantaVirt boot magic (passed to hypervisor) */
#define QUANTAVIRT_BOOT_MAGIC       0x51564254  /* "QVBT" */

/**
 * QuantaVirt boot parameters
 * 
 * This structure is passed from the bootloader to the hypervisor.
 * Contains all information needed for hypervisor initialization.
 */
typedef struct quantavirt_boot_params {
    /* Magic and version */
    uint32_t    magic;              /* Must be QUANTAVIRT_BOOT_MAGIC */
    uint32_t    version;            /* Boot params version */
    uint32_t    size;               /* Size of this structure */
    uint32_t    boot_protocol;      /* How we were booted */
    
    /* Command line */
    uint64_t    cmdline;            /* Physical address of command line */
    uint32_t    cmdline_size;       /* Length of command line */
    uint32_t    reserved1;
    
    /* Memory information */
    uint64_t    total_memory;       /* Total system memory in bytes */
    uint64_t    mmap_addr;          /* Physical address of memory map */
    uint32_t    mmap_entries;       /* Number of memory map entries */
    uint32_t    mmap_entry_size;    /* Size of each memory map entry */
    
    /* Framebuffer (if available) */
    uint64_t    fb_addr;            /* Framebuffer physical address */
    uint32_t    fb_width;           /* Framebuffer width in pixels */
    uint32_t    fb_height;          /* Framebuffer height in pixels */
    uint32_t    fb_pitch;           /* Bytes per scanline */
    uint8_t     fb_bpp;             /* Bits per pixel */
    uint8_t     fb_type;            /* Framebuffer type */
    uint16_t    reserved2;
    
    /* ACPI */
    uint64_t    acpi_rsdp;          /* Physical address of ACPI RSDP */
    uint32_t    acpi_version;       /* ACPI version (1 or 2) */
    uint32_t    reserved3;
    
    /* SMBIOS */
    uint64_t    smbios_addr;        /* Physical address of SMBIOS entry */
    uint32_t    smbios_version;     /* SMBIOS version */
    uint32_t    reserved4;
    
    /* Hypervisor load information */
    uint64_t    hv_load_addr;       /* Where hypervisor was loaded */
    uint64_t    hv_size;            /* Hypervisor image size */
    uint64_t    hv_entry;           /* Hypervisor entry point */
    
    /* Initial page tables */
    uint64_t    pml4_addr;          /* Physical address of PML4 */
    uint64_t    page_table_end;     /* End of page table region */
    
    /* Boot stack */
    uint64_t    stack_top;          /* Top of boot stack */
    uint64_t    stack_size;         /* Stack size in bytes */
    
    /* UEFI-specific (if boot_protocol == BOOT_PROTOCOL_UEFI) */
    uint64_t    efi_system_table;   /* EFI System Table pointer */
    uint64_t    efi_mmap_addr;      /* EFI memory map */
    uint32_t    efi_mmap_size;      /* EFI memory map size */
    uint32_t    efi_mmap_desc_size; /* EFI memory descriptor size */
    uint32_t    efi_mmap_desc_ver;  /* EFI memory descriptor version */
    uint32_t    reserved5;
    
    /* QUAC100 detection (optional accelerator) */
    uint8_t     quac100_present;    /* QUAC100 detected during boot */
    uint8_t     quac100_bus;        /* PCI bus number */
    uint8_t     quac100_dev;        /* PCI device number */
    uint8_t     quac100_func;       /* PCI function number */
    uint32_t    quac100_flags;      /* QUAC100 capability flags */
    
    /* Reserved for future use */
    uint64_t    reserved[8];
    
} PACKED quantavirt_boot_params_t;

/* Boot params version */
#define QUANTAVIRT_BOOT_PARAMS_VERSION  1

/* QUAC100 capability flags */
#define QUAC100_FLAG_DETECTED       (1 << 0)
#define QUAC100_FLAG_MLKEM          (1 << 1)
#define QUAC100_FLAG_MLDSA          (1 << 2)
#define QUAC100_FLAG_QRNG           (1 << 3)
#define QUAC100_FLAG_KEYSTORE       (1 << 4)

/* ===========================================================================
 * Boot Entry Point
 * ===========================================================================
 */

/**
 * QuantaVirt bootloader entry point (from assembly)
 * 
 * Called after CPU is in 64-bit long mode with identity mapping.
 * 
 * @param boot_params   Pointer to boot parameters
 */
NORETURN void quantavirt_boot_main(quantavirt_boot_params_t *boot_params);

/**
 * Multiboot2 entry point
 * 
 * Called by GRUB or other Multiboot2-compliant bootloader.
 * 
 * @param magic         Multiboot2 magic (must be MULTIBOOT2_BOOTLOADER_MAGIC)
 * @param info_addr     Physical address of multiboot2 info structure
 */
NORETURN void multiboot2_entry(uint32_t magic, uint32_t info_addr);

/**
 * UEFI entry point
 * 
 * Called as UEFI application.
 * 
 * @param image_handle  EFI image handle
 * @param system_table  EFI system table pointer
 * @return              EFI status
 */
uint64_t uefi_main(void *image_handle, void *system_table);

/* ===========================================================================
 * Boot Utilities
 * ===========================================================================
 */

/**
 * Initialize boot parameters structure
 * 
 * @param params        Structure to initialize
 */
void boot_params_init(quantavirt_boot_params_t *params);

/**
 * Validate boot parameters
 * 
 * @param params        Parameters to validate
 * @return              0 if valid, error code otherwise
 */
int boot_params_validate(const quantavirt_boot_params_t *params);

/**
 * Print boot parameters summary
 * 
 * @param params        Parameters to print
 */
void boot_params_dump(const quantavirt_boot_params_t *params);

/**
 * Detect QUAC100 accelerator during boot
 * 
 * @param params        Boot params to update with QUAC100 info
 * @return              true if QUAC100 found
 */
bool boot_detect_quac100(quantavirt_boot_params_t *params);

/**
 * Set up initial page tables for 64-bit mode
 * 
 * Creates identity mapping for first 4GB.
 * 
 * @param pml4_addr     Physical address for PML4 (4KB aligned)
 * @return              0 on success, error code on failure
 */
int boot_setup_page_tables(uint64_t pml4_addr);

/**
 * Switch to long mode (64-bit)
 * 
 * Called from 32-bit protected mode.
 * 
 * @param pml4_addr     Physical address of PML4
 * @param entry64       64-bit entry point
 * @param stack_top     Stack pointer for 64-bit mode
 */
NORETURN void boot_enter_long_mode(uint64_t pml4_addr, uint64_t entry64, uint64_t stack_top);

/**
 * Halt the system
 */
NORETURN void boot_halt(void);

/* ===========================================================================
 * x86-64 Specific Boot Functions
 * ===========================================================================
 */

/**
 * Enable A20 line
 * 
 * @return              0 on success, -1 on failure
 */
int boot_enable_a20(void);

/**
 * Check if A20 is enabled
 * 
 * @return              true if A20 is enabled
 */
bool boot_is_a20_enabled(void);

/**
 * Load GDT
 * 
 * @param gdt_base      Base address of GDT
 * @param gdt_limit     GDT limit (size - 1)
 */
void boot_load_gdt(uint64_t gdt_base, uint16_t gdt_limit);

/**
 * Load IDT
 * 
 * @param idt_base      Base address of IDT
 * @param idt_limit     IDT limit (size - 1)
 */
void boot_load_idt(uint64_t idt_base, uint16_t idt_limit);

/**
 * Enable paging
 * 
 * @param pml4_addr     Physical address of PML4
 */
void boot_enable_paging(uint64_t pml4_addr);

/**
 * Disable interrupts
 */
static inline void boot_cli(void)
{
    __asm__ __volatile__("cli" ::: "memory");
}

/**
 * Enable interrupts
 */
static inline void boot_sti(void)
{
    __asm__ __volatile__("sti" ::: "memory");
}

/**
 * Halt processor
 */
static inline void boot_hlt(void)
{
    __asm__ __volatile__("hlt" ::: "memory");
}

/**
 * Read CR0
 */
static inline uint64_t boot_read_cr0(void)
{
    uint64_t val;
    __asm__ __volatile__("mov %%cr0, %0" : "=r"(val));
    return val;
}

/**
 * Write CR0
 */
static inline void boot_write_cr0(uint64_t val)
{
    __asm__ __volatile__("mov %0, %%cr0" :: "r"(val));
}

/**
 * Read CR3
 */
static inline uint64_t boot_read_cr3(void)
{
    uint64_t val;
    __asm__ __volatile__("mov %%cr3, %0" : "=r"(val));
    return val;
}

/**
 * Write CR3
 */
static inline void boot_write_cr3(uint64_t val)
{
    __asm__ __volatile__("mov %0, %%cr3" :: "r"(val));
}

/**
 * Read CR4
 */
static inline uint64_t boot_read_cr4(void)
{
    uint64_t val;
    __asm__ __volatile__("mov %%cr4, %0" : "=r"(val));
    return val;
}

/**
 * Write CR4
 */
static inline void boot_write_cr4(uint64_t val)
{
    __asm__ __volatile__("mov %0, %%cr4" :: "r"(val));
}

/**
 * Read MSR
 */
static inline uint64_t boot_rdmsr(uint32_t msr)
{
    uint32_t lo, hi;
    __asm__ __volatile__("rdmsr" : "=a"(lo), "=d"(hi) : "c"(msr));
    return ((uint64_t)hi << 32) | lo;
}

/**
 * Write MSR
 */
static inline void boot_wrmsr(uint32_t msr, uint64_t val)
{
    uint32_t lo = (uint32_t)val;
    uint32_t hi = (uint32_t)(val >> 32);
    __asm__ __volatile__("wrmsr" :: "c"(msr), "a"(lo), "d"(hi));
}

/**
 * CPUID
 */
static inline void boot_cpuid(uint32_t leaf, uint32_t *eax, uint32_t *ebx, 
                              uint32_t *ecx, uint32_t *edx)
{
    __asm__ __volatile__("cpuid"
        : "=a"(*eax), "=b"(*ebx), "=c"(*ecx), "=d"(*edx)
        : "a"(leaf), "c"(0));
}

/**
 * CPUID with subleaf
 */
static inline void boot_cpuid_count(uint32_t leaf, uint32_t subleaf,
                                    uint32_t *eax, uint32_t *ebx,
                                    uint32_t *ecx, uint32_t *edx)
{
    __asm__ __volatile__("cpuid"
        : "=a"(*eax), "=b"(*ebx), "=c"(*ecx), "=d"(*edx)
        : "a"(leaf), "c"(subleaf));
}

#endif /* QUANTAVIRT_BOOT_BOOT_H */
