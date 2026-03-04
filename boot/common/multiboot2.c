/* ===========================================================================
 * QuantaVirt Hypervisor - Multiboot2 Information Parsing
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Multiboot2 boot information parsing and utility functions.
 * Provides helpers for extracting memory map, ACPI tables, and other
 * information passed by the bootloader.
 * ===========================================================================
 */

#include <boot/multiboot2.h>
#include <boot/print.h>
#include <boot/string.h>

/* ===========================================================================
 * Tag Finding Functions
 * ===========================================================================
 */

/**
 * multiboot2_find_tag - Find a tag by type in multiboot2 info
 * @info: Pointer to multiboot2 info structure
 * @type: Tag type to find
 *
 * Iterates through all tags in the multiboot2 info structure looking
 * for the first tag with the specified type.
 *
 * Returns: Pointer to tag if found, NULL otherwise
 */
multiboot2_tag_t *multiboot2_find_tag(multiboot2_info_t *info, uint32_t type)
{
    if (!info)
        return NULL;
    
    multiboot2_tag_t *tag = multiboot2_first_tag(info);
    
    while (tag && tag->type != MULTIBOOT2_TAG_TYPE_END) {
        if (tag->type == type)
            return tag;
        tag = multiboot2_next_tag(tag);
    }
    
    return NULL;
}

/* ===========================================================================
 * Convenience Accessor Functions
 * ===========================================================================
 */

/**
 * multiboot2_get_cmdline - Get command line string
 * @info: Pointer to multiboot2 info structure
 *
 * Returns: Command line string, or NULL if not present
 */
const char *multiboot2_get_cmdline(multiboot2_info_t *info)
{
    multiboot2_tag_string_t *tag = (multiboot2_tag_string_t *)
        multiboot2_find_tag(info, MULTIBOOT2_TAG_TYPE_CMDLINE);
    
    if (tag)
        return tag->string;
    
    return NULL;
}

/**
 * multiboot2_get_bootloader - Get bootloader name
 * @info: Pointer to multiboot2 info structure
 *
 * Returns: Bootloader name, or NULL if not present
 */
const char *multiboot2_get_bootloader(multiboot2_info_t *info)
{
    multiboot2_tag_string_t *tag = (multiboot2_tag_string_t *)
        multiboot2_find_tag(info, MULTIBOOT2_TAG_TYPE_BOOT_LOADER_NAME);
    
    if (tag)
        return tag->string;
    
    return NULL;
}

/**
 * multiboot2_get_mmap - Get memory map tag
 * @info: Pointer to multiboot2 info structure
 *
 * Returns: Memory map tag, or NULL if not present
 */
multiboot2_tag_mmap_t *multiboot2_get_mmap(multiboot2_info_t *info)
{
    return (multiboot2_tag_mmap_t *)
        multiboot2_find_tag(info, MULTIBOOT2_TAG_TYPE_MMAP);
}

/**
 * multiboot2_get_framebuffer - Get framebuffer info
 * @info: Pointer to multiboot2 info structure
 *
 * Returns: Framebuffer tag, or NULL if not present
 */
multiboot2_tag_framebuffer_t *multiboot2_get_framebuffer(multiboot2_info_t *info)
{
    return (multiboot2_tag_framebuffer_t *)
        multiboot2_find_tag(info, MULTIBOOT2_TAG_TYPE_FRAMEBUFFER);
}

/**
 * multiboot2_get_acpi_rsdp - Get ACPI RSDP pointer
 * @info: Pointer to multiboot2 info structure
 * @version: Output parameter for ACPI version (1 for old, 2 for new RSDP)
 *
 * Searches for ACPI RSDP in multiboot2 tags. Prefers ACPI 2.0+ (XSDT)
 * over ACPI 1.0 (RSDT) if both are present.
 *
 * Returns: Pointer to RSDP structure, or NULL if not present
 */
void *multiboot2_get_acpi_rsdp(multiboot2_info_t *info, int *version)
{
    /* Try ACPI 2.0+ first (has XSDT with 64-bit pointers) */
    multiboot2_tag_new_acpi_t *new_tag = (multiboot2_tag_new_acpi_t *)
        multiboot2_find_tag(info, MULTIBOOT2_TAG_TYPE_ACPI_NEW);
    
    if (new_tag) {
        if (version)
            *version = 2;
        return new_tag->rsdp;
    }
    
    /* Fall back to ACPI 1.0 */
    multiboot2_tag_old_acpi_t *old_tag = (multiboot2_tag_old_acpi_t *)
        multiboot2_find_tag(info, MULTIBOOT2_TAG_TYPE_ACPI_OLD);
    
    if (old_tag) {
        if (version)
            *version = 1;
        return old_tag->rsdp;
    }
    
    if (version)
        *version = 0;
    return NULL;
}

/* ===========================================================================
 * Iteration Functions
 * ===========================================================================
 */

/**
 * multiboot2_foreach_module - Iterate over boot modules
 * @info: Pointer to multiboot2 info structure
 * @callback: Callback function for each module
 * @user_data: User data passed to callback
 */
void multiboot2_foreach_module(multiboot2_info_t *info,
    void (*callback)(multiboot2_tag_module_t *mod, void *user_data),
    void *user_data)
{
    if (!info || !callback)
        return;
    
    multiboot2_tag_t *tag = multiboot2_first_tag(info);
    
    while (tag && tag->type != MULTIBOOT2_TAG_TYPE_END) {
        if (tag->type == MULTIBOOT2_TAG_TYPE_MODULE) {
            callback((multiboot2_tag_module_t *)tag, user_data);
        }
        tag = multiboot2_next_tag(tag);
    }
}

/**
 * multiboot2_foreach_mmap_entry - Iterate over memory map entries
 * @mmap: Memory map tag
 * @callback: Callback function for each entry
 * @user_data: User data passed to callback
 */
void multiboot2_foreach_mmap_entry(multiboot2_tag_mmap_t *mmap,
    void (*callback)(multiboot2_mmap_entry_t *entry, void *user_data),
    void *user_data)
{
    if (!mmap || !callback)
        return;
    
    uint32_t entry_count = (mmap->size - sizeof(multiboot2_tag_mmap_t)) / mmap->entry_size;
    
    for (uint32_t i = 0; i < entry_count; i++) {
        multiboot2_mmap_entry_t *entry = (multiboot2_mmap_entry_t *)
            ((uint8_t *)mmap->entries + i * mmap->entry_size);
        callback(entry, user_data);
    }
}

/* ===========================================================================
 * Debug/Dump Functions
 * ===========================================================================
 */

/**
 * memory_type_to_string - Convert memory type to string
 */
static const char *memory_type_to_string(uint32_t type)
{
    switch (type) {
    case MULTIBOOT2_MEMORY_AVAILABLE:
        return "Available";
    case MULTIBOOT2_MEMORY_RESERVED:
        return "Reserved";
    case MULTIBOOT2_MEMORY_ACPI_RECLAIMABLE:
        return "ACPI Reclaimable";
    case MULTIBOOT2_MEMORY_NVS:
        return "ACPI NVS";
    case MULTIBOOT2_MEMORY_BADRAM:
        return "Bad RAM";
    default:
        return "Unknown";
    }
}

/**
 * multiboot2_dump_info - Print multiboot2 info summary
 * @info: Pointer to multiboot2 info structure
 *
 * Dumps a human-readable summary of the multiboot2 boot information
 * for debugging purposes.
 */
void multiboot2_dump_info(multiboot2_info_t *info)
{
    if (!info) {
        kprintf("[MB2] Error: NULL multiboot2 info pointer\n");
        return;
    }
    
    kprintf("[MB2] Multiboot2 Info at 0x%p, total size: %u bytes\n",
            info, info->total_size);
    
    /* Bootloader name */
    const char *bootloader = multiboot2_get_bootloader(info);
    if (bootloader) {
        kprintf("[MB2] Bootloader: %s\n", bootloader);
    }
    
    /* Command line */
    const char *cmdline = multiboot2_get_cmdline(info);
    if (cmdline && cmdline[0]) {
        kprintf("[MB2] Command line: %s\n", cmdline);
    }
    
    /* Basic memory info */
    multiboot2_tag_basic_meminfo_t *meminfo = (multiboot2_tag_basic_meminfo_t *)
        multiboot2_find_tag(info, MULTIBOOT2_TAG_TYPE_BASIC_MEMINFO);
    if (meminfo) {
        kprintf("[MB2] Basic memory: lower=%u KB, upper=%u KB\n",
                meminfo->mem_lower, meminfo->mem_upper);
    }
    
    /* Memory map */
    multiboot2_tag_mmap_t *mmap = multiboot2_get_mmap(info);
    if (mmap) {
        uint32_t entry_count = (mmap->size - sizeof(multiboot2_tag_mmap_t)) / mmap->entry_size;
        uint64_t total_available = 0;
        uint64_t highest_addr = 0;
        
        kprintf("[MB2] Memory map (%u entries, entry_size=%u):\n",
                entry_count, mmap->entry_size);
        
        for (uint32_t i = 0; i < entry_count; i++) {
            multiboot2_mmap_entry_t *entry = (multiboot2_mmap_entry_t *)
                ((uint8_t *)mmap->entries + i * mmap->entry_size);
            
            uint64_t end = entry->addr + entry->len;
            
            kprintf("      [%2u] 0x%016llx - 0x%016llx (%8llu MB) %s\n",
                    i,
                    entry->addr,
                    end - 1,
                    entry->len / (1024 * 1024),
                    memory_type_to_string(entry->type));
            
            if (entry->type == MULTIBOOT2_MEMORY_AVAILABLE) {
                total_available += entry->len;
            }
            
            if (end > highest_addr) {
                highest_addr = end;
            }
        }
        
        kprintf("[MB2] Total available: %llu MB, highest address: 0x%llx\n",
                total_available / (1024 * 1024), highest_addr);
    }
    
    /* ACPI info */
    int acpi_version = 0;
    void *rsdp = multiboot2_get_acpi_rsdp(info, &acpi_version);
    if (rsdp) {
        kprintf("[MB2] ACPI RSDP: 0x%p (version %d)\n", rsdp, acpi_version);
    }
    
    /* Framebuffer */
    multiboot2_tag_framebuffer_t *fb = multiboot2_get_framebuffer(info);
    if (fb) {
        kprintf("[MB2] Framebuffer: %ux%u @ 0x%llx, %u bpp, type %u\n",
                fb->framebuffer_width,
                fb->framebuffer_height,
                fb->framebuffer_addr,
                fb->framebuffer_bpp,
                fb->framebuffer_type);
    }
    
    /* EFI info */
    multiboot2_tag_efi64_t *efi64 = (multiboot2_tag_efi64_t *)
        multiboot2_find_tag(info, MULTIBOOT2_TAG_TYPE_EFI64);
    if (efi64) {
        kprintf("[MB2] EFI 64-bit System Table: 0x%llx\n", efi64->pointer);
    }
    
    multiboot2_tag_efi32_t *efi32 = (multiboot2_tag_efi32_t *)
        multiboot2_find_tag(info, MULTIBOOT2_TAG_TYPE_EFI32);
    if (efi32) {
        kprintf("[MB2] EFI 32-bit System Table: 0x%x\n", efi32->pointer);
    }
    
    /* SMBIOS */
    multiboot2_tag_smbios_t *smbios = (multiboot2_tag_smbios_t *)
        multiboot2_find_tag(info, MULTIBOOT2_TAG_TYPE_SMBIOS);
    if (smbios) {
        kprintf("[MB2] SMBIOS: version %u.%u\n", smbios->major, smbios->minor);
    }
    
    /* Count modules */
    int module_count = 0;
    multiboot2_tag_t *tag = multiboot2_first_tag(info);
    while (tag && tag->type != MULTIBOOT2_TAG_TYPE_END) {
        if (tag->type == MULTIBOOT2_TAG_TYPE_MODULE) {
            multiboot2_tag_module_t *mod = (multiboot2_tag_module_t *)tag;
            if (module_count == 0) {
                kprintf("[MB2] Boot modules:\n");
            }
            kprintf("      [%d] 0x%08x - 0x%08x: %s\n",
                    module_count,
                    mod->mod_start,
                    mod->mod_end,
                    mod->cmdline);
            module_count++;
        }
        tag = multiboot2_next_tag(tag);
    }
    if (module_count > 0) {
        kprintf("[MB2] Total modules: %d\n", module_count);
    }
    
    kprintf("[MB2] Parsing complete.\n\n");
}
