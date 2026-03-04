/* ===========================================================================
 * QuantaVirt Hypervisor - Multiboot2 Information Parser
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Parses the Multiboot2 boot information structure provided by GRUB or other
 * Multiboot2-compliant bootloaders. Extracts memory map, command line,
 * framebuffer info, ACPI tables, and other boot-time information.
 *
 * Reference: Multiboot2 Specification version 2.0
 * https://www.gnu.org/software/grub/manual/multiboot2/multiboot.html
 * ===========================================================================
 */

#include <boot/types.h>
#include <boot/memory.h>
#include <boot/print.h>
#include <boot/string.h>
#include <boot/multiboot2.h>

/* ============================================================================
 * Helper Functions
 * ============================================================================
 */

/**
 * multiboot2_find_tag - Find a tag by type in multiboot2 info
 * @info: Pointer to multiboot2 info structure
 * @type: Tag type to find
 *
 * Returns: Pointer to tag, or NULL if not found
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
 * multiboot2_get_mmap - Get memory map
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
 * multiboot2_get_acpi_rsdp - Get ACPI RSDP
 * @info: Pointer to multiboot2 info structure
 * @version: Output: ACPI version (1 or 2)
 *
 * Returns: Pointer to RSDP, or NULL if not present
 */
void *multiboot2_get_acpi_rsdp(multiboot2_info_t *info, int *version)
{
    /* Try ACPI 2.0 first */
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

/**
 * multiboot2_foreach_module - Iterate over modules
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

    uint8_t *entry_ptr = (uint8_t *)mmap->entries;
    uint8_t *end_ptr = (uint8_t *)mmap + mmap->size;

    while (entry_ptr < end_ptr) {
        multiboot2_mmap_entry_t *entry = (multiboot2_mmap_entry_t *)entry_ptr;
        callback(entry, user_data);
        entry_ptr += mmap->entry_size;
    }
}

/**
 * get_memory_type_string - Get string representation of memory type
 * @type: Memory type value
 *
 * Returns: String describing the memory type
 */
static const char *get_memory_type_string(uint32_t type)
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
 * multiboot2_dump_info - Print multiboot2 info summary (for debugging)
 * @info: Pointer to multiboot2 info structure
 */
void multiboot2_dump_info(multiboot2_info_t *info)
{
    if (!info) {
        kprintf("Multiboot2: No boot information available\n");
        return;
    }

    kprintf("\n=== Multiboot2 Boot Information ===\n");
    kprintf("Total size: %u bytes\n\n", info->total_size);

    /* Boot loader name */
    const char *bootloader = multiboot2_get_bootloader(info);
    if (bootloader) {
        kprintf("Boot loader: %s\n", bootloader);
    }

    /* Command line */
    const char *cmdline = multiboot2_get_cmdline(info);
    if (cmdline) {
        kprintf("Command line: %s\n", cmdline);
    }

    /* Basic memory info */
    multiboot2_tag_basic_meminfo_t *meminfo = (multiboot2_tag_basic_meminfo_t *)
        multiboot2_find_tag(info, MULTIBOOT2_TAG_TYPE_BASIC_MEMINFO);
    if (meminfo) {
        kprintf("Lower memory: %u KB\n", meminfo->mem_lower);
        kprintf("Upper memory: %u KB\n", meminfo->mem_upper);
    }

    /* Memory map */
    multiboot2_tag_mmap_t *mmap = multiboot2_get_mmap(info);
    if (mmap) {
        kprintf("\nMemory Map (entry size: %u):\n", mmap->entry_size);

        uint64_t total_memory = 0;
        uint64_t usable_memory = 0;

        uint8_t *entry_ptr = (uint8_t *)mmap->entries;
        uint8_t *end_ptr = (uint8_t *)mmap + mmap->size;
        int index = 0;

        while (entry_ptr < end_ptr) {
            multiboot2_mmap_entry_t *entry = (multiboot2_mmap_entry_t *)entry_ptr;

            kprintf("  [%2d] 0x%016lx - 0x%016lx (%s)\n",
                    index,
                    (unsigned long)entry->addr,
                    (unsigned long)(entry->addr + entry->len - 1),
                    get_memory_type_string(entry->type));

            uint64_t end = entry->addr + entry->len;
            if (end > total_memory)
                total_memory = end;

            if (entry->type == MULTIBOOT2_MEMORY_AVAILABLE)
                usable_memory += entry->len;

            entry_ptr += mmap->entry_size;
            index++;
        }

        kprintf("Total memory: %lu MB\n", (unsigned long)(total_memory / (1024 * 1024)));
        kprintf("Usable memory: %lu MB\n", (unsigned long)(usable_memory / (1024 * 1024)));
    }

    /* Framebuffer */
    multiboot2_tag_framebuffer_t *fb = multiboot2_get_framebuffer(info);
    if (fb) {
        kprintf("\nFramebuffer:\n");
        kprintf("  Address: 0x%lx\n", (unsigned long)fb->framebuffer_addr);
        kprintf("  Resolution: %ux%u, %u bpp\n", fb->framebuffer_width, fb->framebuffer_height, fb->framebuffer_bpp);
        kprintf("  Pitch: %u bytes\n", fb->framebuffer_pitch);
        kprintf("  Type: %u\n", fb->framebuffer_type);
    }

    /* ACPI */
    int acpi_version = 0;
    void *rsdp = multiboot2_get_acpi_rsdp(info, &acpi_version);
    if (rsdp) {
        kprintf("\nACPI RSDP: %p (version %d)\n", rsdp, acpi_version);
    }

    /* EFI system table */
    multiboot2_tag_efi64_t *efi64 = (multiboot2_tag_efi64_t *)
        multiboot2_find_tag(info, MULTIBOOT2_TAG_TYPE_EFI64);
    if (efi64) {
        kprintf("EFI System Table (64-bit): 0x%lx\n", (unsigned long)efi64->pointer);
    } else {
        multiboot2_tag_efi32_t *efi32 = (multiboot2_tag_efi32_t *)
            multiboot2_find_tag(info, MULTIBOOT2_TAG_TYPE_EFI32);
        if (efi32) {
            kprintf("EFI System Table (32-bit): 0x%x\n", efi32->pointer);
        }
    }

    /* SMBIOS */
    multiboot2_tag_smbios_t *smbios = (multiboot2_tag_smbios_t *)
        multiboot2_find_tag(info, MULTIBOOT2_TAG_TYPE_SMBIOS);
    if (smbios) {
        kprintf("SMBIOS: version %u.%u\n", smbios->major, smbios->minor);
    }

    /* Modules */
    kprintf("\nModules:\n");
    int module_count = 0;
    multiboot2_tag_t *tag = multiboot2_first_tag(info);
    while (tag && tag->type != MULTIBOOT2_TAG_TYPE_END) {
        if (tag->type == MULTIBOOT2_TAG_TYPE_MODULE) {
            multiboot2_tag_module_t *mod = (multiboot2_tag_module_t *)tag;
            kprintf("  [%d] 0x%08x - 0x%08x (%u bytes)\n",
                    module_count,
                    mod->mod_start,
                    mod->mod_end,
                    mod->mod_end - mod->mod_start);
            if (mod->cmdline[0]) {
                kprintf("       Cmdline: %s\n", mod->cmdline);
            }
            module_count++;
        }
        tag = multiboot2_next_tag(tag);
    }
    if (module_count == 0) {
        kprintf("  (none)\n");
    }

    kprintf("\n");
}

/* ============================================================================
 * Entry Point Called from Assembly
 * ============================================================================
 */

/**
 * parse_multiboot2_info - Entry point called from assembly
 * @magic: Multiboot2 magic number (should be MULTIBOOT2_BOOTLOADER_MAGIC)
 * @info_addr: Physical address of multiboot2 info structure
 *
 * This function is called from entry.asm after switching to long mode.
 * It validates the multiboot2 magic and parses the boot information.
 */
void parse_multiboot2_info(uint32_t magic, uintptr_t info_addr)
{
    /* Validate magic number */
    if (magic != MULTIBOOT2_BOOTLOADER_MAGIC) {
        kprintf("ERROR: Invalid Multiboot2 magic: 0x%x (expected 0x%x)\n",
                magic, MULTIBOOT2_BOOTLOADER_MAGIC);
        return;
    }

    /* Validate alignment */
    if (info_addr & 7) {
        kprintf("ERROR: Multiboot2 info not 8-byte aligned: 0x%lx\n",
                (unsigned long)info_addr);
        return;
    }

    multiboot2_info_t *info = (multiboot2_info_t *)info_addr;

    kprintf("Multiboot2: Boot info at 0x%lx (size=%u)\n",
            (unsigned long)info_addr, info->total_size);

    /* Dump all boot information for debugging */
    multiboot2_dump_info(info);
}
