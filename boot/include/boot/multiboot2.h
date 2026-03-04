/* ===========================================================================
 * QuantaVirt Hypervisor - Multiboot2 Header Definitions
 * File: boot/include/boot/multiboot2.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Multiboot2 Specification definitions for QuantaVirt bootloader.
 * Based on Multiboot2 Specification version 2.0.
 *
 * QuantaVirt is a standalone Type 1 hypervisor that can optionally leverage
 * the QUAC100 PQC accelerator for enhanced cryptographic performance.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_BOOT_MULTIBOOT2_H
#define QUANTAVIRT_BOOT_MULTIBOOT2_H

#include <boot/types.h>

/* ===========================================================================
 * Multiboot2 Header Constants
 * ===========================================================================
 */

/* Multiboot2 magic number (in OS image) */
#define MULTIBOOT2_HEADER_MAGIC         0xE85250D6

/* Multiboot2 bootloader magic (passed to kernel in EAX) */
#define MULTIBOOT2_BOOTLOADER_MAGIC     0x36D76289

/* Multiboot2 header alignment */
#define MULTIBOOT2_HEADER_ALIGN         8

/* Multiboot2 tag alignment */
#define MULTIBOOT2_TAG_ALIGN            8

/* Multiboot2 architecture: i386 (32-bit protected mode) */
#define MULTIBOOT2_ARCHITECTURE_I386    0

/* Multiboot2 architecture: MIPS32 */
#define MULTIBOOT2_ARCHITECTURE_MIPS32  4

/* ===========================================================================
 * Multiboot2 Header Tag Types
 * ===========================================================================
 */

#define MULTIBOOT2_HEADER_TAG_END                   0
#define MULTIBOOT2_HEADER_TAG_INFORMATION_REQUEST   1
#define MULTIBOOT2_HEADER_TAG_ADDRESS               2
#define MULTIBOOT2_HEADER_TAG_ENTRY_ADDRESS         3
#define MULTIBOOT2_HEADER_TAG_CONSOLE_FLAGS         4
#define MULTIBOOT2_HEADER_TAG_FRAMEBUFFER           5
#define MULTIBOOT2_HEADER_TAG_MODULE_ALIGN          6
#define MULTIBOOT2_HEADER_TAG_EFI_BS                7
#define MULTIBOOT2_HEADER_TAG_ENTRY_ADDRESS_EFI32   8
#define MULTIBOOT2_HEADER_TAG_ENTRY_ADDRESS_EFI64   9
#define MULTIBOOT2_HEADER_TAG_RELOCATABLE           10

/* Header tag flags */
#define MULTIBOOT2_HEADER_TAG_OPTIONAL              1

/* ===========================================================================
 * Multiboot2 Information Tag Types
 * ===========================================================================
 */

#define MULTIBOOT2_TAG_TYPE_END                 0
#define MULTIBOOT2_TAG_TYPE_CMDLINE             1
#define MULTIBOOT2_TAG_TYPE_BOOT_LOADER_NAME    2
#define MULTIBOOT2_TAG_TYPE_MODULE              3
#define MULTIBOOT2_TAG_TYPE_BASIC_MEMINFO       4
#define MULTIBOOT2_TAG_TYPE_BOOTDEV             5
#define MULTIBOOT2_TAG_TYPE_MMAP                6
#define MULTIBOOT2_TAG_TYPE_VBE                 7
#define MULTIBOOT2_TAG_TYPE_FRAMEBUFFER         8
#define MULTIBOOT2_TAG_TYPE_ELF_SECTIONS        9
#define MULTIBOOT2_TAG_TYPE_APM                 10
#define MULTIBOOT2_TAG_TYPE_EFI32               11
#define MULTIBOOT2_TAG_TYPE_EFI64               12
#define MULTIBOOT2_TAG_TYPE_SMBIOS              13
#define MULTIBOOT2_TAG_TYPE_ACPI_OLD            14
#define MULTIBOOT2_TAG_TYPE_ACPI_NEW            15
#define MULTIBOOT2_TAG_TYPE_NETWORK             16
#define MULTIBOOT2_TAG_TYPE_EFI_MMAP            17
#define MULTIBOOT2_TAG_TYPE_EFI_BS              18
#define MULTIBOOT2_TAG_TYPE_EFI32_IH            19
#define MULTIBOOT2_TAG_TYPE_EFI64_IH            20
#define MULTIBOOT2_TAG_TYPE_LOAD_BASE_ADDR      21

/* ===========================================================================
 * Multiboot2 Memory Map Entry Types
 * ===========================================================================
 */

#define MULTIBOOT2_MEMORY_AVAILABLE         1
#define MULTIBOOT2_MEMORY_RESERVED          2
#define MULTIBOOT2_MEMORY_ACPI_RECLAIMABLE  3
#define MULTIBOOT2_MEMORY_NVS               4
#define MULTIBOOT2_MEMORY_BADRAM            5

/* ===========================================================================
 * Multiboot2 Framebuffer Types
 * ===========================================================================
 */

#define MULTIBOOT2_FRAMEBUFFER_TYPE_INDEXED     0
#define MULTIBOOT2_FRAMEBUFFER_TYPE_RGB         1
#define MULTIBOOT2_FRAMEBUFFER_TYPE_EGA_TEXT    2

/* ===========================================================================
 * Multiboot2 Header Structures
 * ===========================================================================
 */

/**
 * Multiboot2 header
 */
typedef struct multiboot2_header {
    uint32_t    magic;          /* Must be MULTIBOOT2_HEADER_MAGIC */
    uint32_t    architecture;   /* Architecture (0 = i386) */
    uint32_t    header_length;  /* Total header length */
    uint32_t    checksum;       /* -(magic + architecture + header_length) */
} PACKED multiboot2_header_t;

/**
 * Multiboot2 header tag (generic)
 */
typedef struct multiboot2_header_tag {
    uint16_t    type;
    uint16_t    flags;
    uint32_t    size;
} PACKED multiboot2_header_tag_t;

/**
 * Information request tag
 */
typedef struct multiboot2_header_tag_info_request {
    uint16_t    type;           /* MULTIBOOT2_HEADER_TAG_INFORMATION_REQUEST */
    uint16_t    flags;
    uint32_t    size;
    uint32_t    requests[];     /* Array of requested tag types */
} PACKED multiboot2_header_tag_info_request_t;

/**
 * Address tag
 */
typedef struct multiboot2_header_tag_address {
    uint16_t    type;           /* MULTIBOOT2_HEADER_TAG_ADDRESS */
    uint16_t    flags;
    uint32_t    size;
    uint32_t    header_addr;
    uint32_t    load_addr;
    uint32_t    load_end_addr;
    uint32_t    bss_end_addr;
} PACKED multiboot2_header_tag_address_t;

/**
 * Entry address tag
 */
typedef struct multiboot2_header_tag_entry_address {
    uint16_t    type;           /* MULTIBOOT2_HEADER_TAG_ENTRY_ADDRESS */
    uint16_t    flags;
    uint32_t    size;
    uint32_t    entry_addr;
} PACKED multiboot2_header_tag_entry_address_t;

/**
 * Framebuffer tag
 */
typedef struct multiboot2_header_tag_framebuffer {
    uint16_t    type;           /* MULTIBOOT2_HEADER_TAG_FRAMEBUFFER */
    uint16_t    flags;
    uint32_t    size;
    uint32_t    width;
    uint32_t    height;
    uint32_t    depth;
} PACKED multiboot2_header_tag_framebuffer_t;

/**
 * Relocatable tag
 */
typedef struct multiboot2_header_tag_relocatable {
    uint16_t    type;           /* MULTIBOOT2_HEADER_TAG_RELOCATABLE */
    uint16_t    flags;
    uint32_t    size;
    uint32_t    min_addr;
    uint32_t    max_addr;
    uint32_t    align;
    uint32_t    preference;     /* 0=none, 1=min, 2=max */
} PACKED multiboot2_header_tag_relocatable_t;

/* ===========================================================================
 * Multiboot2 Information Structures (passed by bootloader)
 * ===========================================================================
 */

/**
 * Multiboot2 information start
 */
typedef struct multiboot2_info {
    uint32_t    total_size;
    uint32_t    reserved;
} PACKED multiboot2_info_t;

/**
 * Generic information tag
 */
typedef struct multiboot2_tag {
    uint32_t    type;
    uint32_t    size;
} PACKED multiboot2_tag_t;

/**
 * Command line tag
 */
typedef struct multiboot2_tag_string {
    uint32_t    type;           /* MULTIBOOT2_TAG_TYPE_CMDLINE or BOOT_LOADER_NAME */
    uint32_t    size;
    char        string[];
} PACKED multiboot2_tag_string_t;

/**
 * Module tag
 */
typedef struct multiboot2_tag_module {
    uint32_t    type;           /* MULTIBOOT2_TAG_TYPE_MODULE */
    uint32_t    size;
    uint32_t    mod_start;
    uint32_t    mod_end;
    char        cmdline[];
} PACKED multiboot2_tag_module_t;

/**
 * Basic memory info tag
 */
typedef struct multiboot2_tag_basic_meminfo {
    uint32_t    type;           /* MULTIBOOT2_TAG_TYPE_BASIC_MEMINFO */
    uint32_t    size;
    uint32_t    mem_lower;      /* KB of lower memory (below 1MB) */
    uint32_t    mem_upper;      /* KB of upper memory (above 1MB) */
} PACKED multiboot2_tag_basic_meminfo_t;

/**
 * Boot device tag
 */
typedef struct multiboot2_tag_bootdev {
    uint32_t    type;           /* MULTIBOOT2_TAG_TYPE_BOOTDEV */
    uint32_t    size;
    uint32_t    biosdev;
    uint32_t    slice;
    uint32_t    part;
} PACKED multiboot2_tag_bootdev_t;

/**
 * Memory map entry
 */
typedef struct multiboot2_mmap_entry {
    uint64_t    addr;
    uint64_t    len;
    uint32_t    type;
    uint32_t    zero;           /* Reserved, must be zero */
} PACKED multiboot2_mmap_entry_t;

/**
 * Memory map tag
 */
typedef struct multiboot2_tag_mmap {
    uint32_t    type;           /* MULTIBOOT2_TAG_TYPE_MMAP */
    uint32_t    size;
    uint32_t    entry_size;
    uint32_t    entry_version;
    multiboot2_mmap_entry_t entries[];
} PACKED multiboot2_tag_mmap_t;

/**
 * VBE info tag
 */
typedef struct multiboot2_tag_vbe {
    uint32_t    type;           /* MULTIBOOT2_TAG_TYPE_VBE */
    uint32_t    size;
    uint16_t    vbe_mode;
    uint16_t    vbe_interface_seg;
    uint16_t    vbe_interface_off;
    uint16_t    vbe_interface_len;
    uint8_t     vbe_control_info[512];
    uint8_t     vbe_mode_info[256];
} PACKED multiboot2_tag_vbe_t;

/**
 * Framebuffer color info (indexed)
 */
typedef struct multiboot2_color {
    uint8_t     red;
    uint8_t     green;
    uint8_t     blue;
} PACKED multiboot2_color_t;

/**
 * Framebuffer tag
 */
typedef struct multiboot2_tag_framebuffer {
    uint32_t    type;           /* MULTIBOOT2_TAG_TYPE_FRAMEBUFFER */
    uint32_t    size;
    uint64_t    framebuffer_addr;
    uint32_t    framebuffer_pitch;
    uint32_t    framebuffer_width;
    uint32_t    framebuffer_height;
    uint8_t     framebuffer_bpp;
    uint8_t     framebuffer_type;
    uint16_t    reserved;
    /* Color info follows (type-dependent) */
} PACKED multiboot2_tag_framebuffer_t;

/**
 * ELF sections tag
 */
typedef struct multiboot2_tag_elf_sections {
    uint32_t    type;           /* MULTIBOOT2_TAG_TYPE_ELF_SECTIONS */
    uint32_t    size;
    uint32_t    num;
    uint32_t    entsize;
    uint32_t    shndx;
    char        sections[];
} PACKED multiboot2_tag_elf_sections_t;

/**
 * APM tag
 */
typedef struct multiboot2_tag_apm {
    uint32_t    type;           /* MULTIBOOT2_TAG_TYPE_APM */
    uint32_t    size;
    uint16_t    version;
    uint16_t    cseg;
    uint32_t    offset;
    uint16_t    cseg_16;
    uint16_t    dseg;
    uint16_t    flags;
    uint16_t    cseg_len;
    uint16_t    cseg_16_len;
    uint16_t    dseg_len;
} PACKED multiboot2_tag_apm_t;

/**
 * EFI 32-bit system table tag
 */
typedef struct multiboot2_tag_efi32 {
    uint32_t    type;           /* MULTIBOOT2_TAG_TYPE_EFI32 */
    uint32_t    size;
    uint32_t    pointer;
} PACKED multiboot2_tag_efi32_t;

/**
 * EFI 64-bit system table tag
 */
typedef struct multiboot2_tag_efi64 {
    uint32_t    type;           /* MULTIBOOT2_TAG_TYPE_EFI64 */
    uint32_t    size;
    uint64_t    pointer;
} PACKED multiboot2_tag_efi64_t;

/**
 * SMBIOS tag
 */
typedef struct multiboot2_tag_smbios {
    uint32_t    type;           /* MULTIBOOT2_TAG_TYPE_SMBIOS */
    uint32_t    size;
    uint8_t     major;
    uint8_t     minor;
    uint8_t     reserved[6];
    uint8_t     tables[];
} PACKED multiboot2_tag_smbios_t;

/**
 * ACPI old RSDP tag
 */
typedef struct multiboot2_tag_old_acpi {
    uint32_t    type;           /* MULTIBOOT2_TAG_TYPE_ACPI_OLD */
    uint32_t    size;
    uint8_t     rsdp[];
} PACKED multiboot2_tag_old_acpi_t;

/**
 * ACPI new RSDP tag
 */
typedef struct multiboot2_tag_new_acpi {
    uint32_t    type;           /* MULTIBOOT2_TAG_TYPE_ACPI_NEW */
    uint32_t    size;
    uint8_t     rsdp[];
} PACKED multiboot2_tag_new_acpi_t;

/**
 * Network tag
 */
typedef struct multiboot2_tag_network {
    uint32_t    type;           /* MULTIBOOT2_TAG_TYPE_NETWORK */
    uint32_t    size;
    uint8_t     dhcpack[];
} PACKED multiboot2_tag_network_t;

/**
 * EFI memory map tag
 */
typedef struct multiboot2_tag_efi_mmap {
    uint32_t    type;           /* MULTIBOOT2_TAG_TYPE_EFI_MMAP */
    uint32_t    size;
    uint32_t    descr_size;
    uint32_t    descr_vers;
    uint8_t     efi_mmap[];
} PACKED multiboot2_tag_efi_mmap_t;

/**
 * EFI image handle tag (32-bit)
 */
typedef struct multiboot2_tag_efi32_ih {
    uint32_t    type;           /* MULTIBOOT2_TAG_TYPE_EFI32_IH */
    uint32_t    size;
    uint32_t    pointer;
} PACKED multiboot2_tag_efi32_ih_t;

/**
 * EFI image handle tag (64-bit)
 */
typedef struct multiboot2_tag_efi64_ih {
    uint32_t    type;           /* MULTIBOOT2_TAG_TYPE_EFI64_IH */
    uint32_t    size;
    uint64_t    pointer;
} PACKED multiboot2_tag_efi64_ih_t;

/**
 * Load base address tag
 */
typedef struct multiboot2_tag_load_base_addr {
    uint32_t    type;           /* MULTIBOOT2_TAG_TYPE_LOAD_BASE_ADDR */
    uint32_t    size;
    uint32_t    load_base_addr;
} PACKED multiboot2_tag_load_base_addr_t;

/* ===========================================================================
 * Multiboot2 Information Parsing Functions
 * ===========================================================================
 */

/**
 * Get first tag from multiboot2 info
 * 
 * @param info          Pointer to multiboot2 info structure
 * @return              Pointer to first tag
 */
static inline multiboot2_tag_t *multiboot2_first_tag(multiboot2_info_t *info)
{
    return (multiboot2_tag_t *)((uint8_t *)info + 8);
}

/**
 * Get next tag
 * 
 * @param tag           Current tag
 * @return              Pointer to next tag, or NULL if end
 */
static inline multiboot2_tag_t *multiboot2_next_tag(multiboot2_tag_t *tag)
{
    if (tag->type == MULTIBOOT2_TAG_TYPE_END)
        return NULL;
    
    /* Tags are 8-byte aligned */
    uint32_t size = (tag->size + 7) & ~7;
    return (multiboot2_tag_t *)((uint8_t *)tag + size);
}

/**
 * Find tag by type
 * 
 * @param info          Pointer to multiboot2 info structure
 * @param type          Tag type to find
 * @return              Pointer to tag, or NULL if not found
 */
multiboot2_tag_t *multiboot2_find_tag(multiboot2_info_t *info, uint32_t type);

/**
 * Get command line string
 * 
 * @param info          Pointer to multiboot2 info structure
 * @return              Command line string, or NULL if not present
 */
const char *multiboot2_get_cmdline(multiboot2_info_t *info);

/**
 * Get bootloader name
 * 
 * @param info          Pointer to multiboot2 info structure
 * @return              Bootloader name, or NULL if not present
 */
const char *multiboot2_get_bootloader(multiboot2_info_t *info);

/**
 * Get memory map
 * 
 * @param info          Pointer to multiboot2 info structure
 * @return              Memory map tag, or NULL if not present
 */
multiboot2_tag_mmap_t *multiboot2_get_mmap(multiboot2_info_t *info);

/**
 * Get framebuffer info
 * 
 * @param info          Pointer to multiboot2 info structure
 * @return              Framebuffer tag, or NULL if not present
 */
multiboot2_tag_framebuffer_t *multiboot2_get_framebuffer(multiboot2_info_t *info);

/**
 * Get ACPI RSDP
 * 
 * @param info          Pointer to multiboot2 info structure
 * @param version       Output: ACPI version (1 or 2)
 * @return              Pointer to RSDP, or NULL if not present
 */
void *multiboot2_get_acpi_rsdp(multiboot2_info_t *info, int *version);

/**
 * Iterate over modules
 * 
 * @param info          Pointer to multiboot2 info structure
 * @param callback      Callback function for each module
 * @param user_data     User data passed to callback
 */
void multiboot2_foreach_module(multiboot2_info_t *info,
    void (*callback)(multiboot2_tag_module_t *mod, void *user_data),
    void *user_data);

/**
 * Iterate over memory map entries
 * 
 * @param mmap          Memory map tag
 * @param callback      Callback function for each entry
 * @param user_data     User data passed to callback
 */
void multiboot2_foreach_mmap_entry(multiboot2_tag_mmap_t *mmap,
    void (*callback)(multiboot2_mmap_entry_t *entry, void *user_data),
    void *user_data);

/**
 * Print multiboot2 info summary (for debugging)
 * 
 * @param info          Pointer to multiboot2 info structure
 */
void multiboot2_dump_info(multiboot2_info_t *info);

#endif /* QUANTAVIRT_BOOT_MULTIBOOT2_H */
