/* ===========================================================================
 * QuantaVirt Hypervisor - BIOS ROM Loader
 * File: devices/firmware/bios_loader.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Loads the Dyber BIOS (or any legacy BIOS ROM) into guest physical memory
 * for VM firmware boot. Supports both 64KB and 256KB ROMs.
 *
 * Memory layout after loading:
 *   0x00000000 - 0x000003FF  IVT (zeroed, BIOS POST populates)
 *   0x00000400 - 0x000004FF  BDA (zeroed, BIOS POST populates)
 *   0x000C0000 - 0x000CFFFF  VGA BIOS (optional)
 *   0x000F0000 - 0x000FFFFF  BIOS shadow (top 64KB of ROM)
 *   0xFFFC0000 - 0xFFFFFFFF  Full BIOS ROM (256KB)
 * ===========================================================================
 */

#include "bios_loader.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

/* ---------------------------------------------------------------------------
 * bios_load_rom — Load BIOS ROM into guest memory
 * ---------------------------------------------------------------------------
 */
int bios_load_rom(void *guest_mem, size_t guest_size, const char *rom_path)
{
    FILE *fp;
    long rom_size;
    uint8_t *rom_data;
    uint8_t *mem = (uint8_t *)guest_mem;
    size_t shadow_offset;
    size_t shadow_size;

    if (!guest_mem || !rom_path) {
        return -EINVAL;
    }

    /* Open ROM file */
    fp = fopen(rom_path, "rb");
    if (!fp) {
        printf("[BIOS] Failed to open ROM: %s\n", rom_path);
        return -ENOENT;
    }

    /* Get ROM size */
    fseek(fp, 0, SEEK_END);
    rom_size = ftell(fp);
    fseek(fp, 0, SEEK_SET);

    if (rom_size <= 0 || (size_t)rom_size > BIOS_ROM_MAX_SIZE) {
        printf("[BIOS] Invalid ROM size: %ld (max %llu)\n",
               rom_size, (unsigned long long)BIOS_ROM_MAX_SIZE);
        fclose(fp);
        return -EINVAL;
    }

    /* Allocate and read ROM */
    rom_data = (uint8_t *)malloc(rom_size);
    if (!rom_data) {
        fclose(fp);
        return -ENOMEM;
    }

    if (fread(rom_data, 1, rom_size, fp) != (size_t)rom_size) {
        printf("[BIOS] Failed to read ROM file\n");
        free(rom_data);
        fclose(fp);
        return -EIO;
    }
    fclose(fp);

    printf("[BIOS] Loaded ROM: %s (%ld bytes)\n", rom_path, rom_size);

    /* ---------------------------------------------------------------------------
     * Map ROM to high address (0xFFFC0000 - 0xFFFFFFFF)
     *
     * For a 256KB ROM: maps at 0xFFFC0000
     * For a 64KB ROM:  maps at 0xFFFF0000
     *
     * Note: In a real Type 1 hypervisor, this would set up EPT/NPT mappings.
     * For now, we copy into the guest memory region if it's large enough,
     * or just set up the shadow copy in the legacy area.
     * ---------------------------------------------------------------------------
     */

    /* Shadow copy: top 64KB of ROM → legacy BIOS area (0xF0000 - 0xFFFFF) */
    if (guest_size > BIOS_ROM_LEGACY_BASE + BIOS_ROM_LEGACY_SIZE) {
        if ((size_t)rom_size >= BIOS_ROM_LEGACY_SIZE) {
            /* Copy top 64KB of ROM to legacy area */
            shadow_offset = (size_t)rom_size - BIOS_ROM_LEGACY_SIZE;
            shadow_size = BIOS_ROM_LEGACY_SIZE;
        } else {
            /* ROM is smaller than 64KB — copy entire ROM */
            shadow_offset = 0;
            shadow_size = (size_t)rom_size;
        }

        memcpy(mem + BIOS_ROM_LEGACY_BASE + (BIOS_ROM_LEGACY_SIZE - shadow_size),
               rom_data + shadow_offset,
               shadow_size);

        printf("[BIOS] Shadow: 0x%llX - 0x%llX (%zu bytes)\n",
               (unsigned long long)(BIOS_ROM_LEGACY_BASE +
                                    BIOS_ROM_LEGACY_SIZE - shadow_size),
               (unsigned long long)(BIOS_ROM_LEGACY_BASE +
                                    BIOS_ROM_LEGACY_SIZE - 1),
               shadow_size);
    }

    /* Zero out IVT and BDA (BIOS POST will populate these) */
    if (guest_size > IVT_BASE + IVT_SIZE) {
        memset(mem + IVT_BASE, 0, IVT_SIZE);
    }
    if (guest_size > BDA_BASE + BDA_SIZE) {
        memset(mem + BDA_BASE, 0, BDA_SIZE);
    }

    /* Zero out VGA text buffer area (0xB8000) */
    if (guest_size > 0xB8000 + 0x1000) {
        /* Fill with spaces + white-on-black attribute */
        uint16_t *vga = (uint16_t *)(mem + 0xB8000);
        for (int i = 0; i < 80 * 25; i++) {
            vga[i] = 0x0720; /* space + white-on-black */
        }
    }

    printf("[BIOS] Guest memory prepared for firmware boot\n");
    printf("[BIOS]   IVT:    0x%08llX (zeroed)\n",
           (unsigned long long)IVT_BASE);
    printf("[BIOS]   BDA:    0x%08llX (zeroed)\n",
           (unsigned long long)BDA_BASE);
    printf("[BIOS]   VGA:    0x%08X (cleared)\n", 0xB8000);
    printf("[BIOS]   Shadow: 0x%08llX\n",
           (unsigned long long)BIOS_ROM_LEGACY_BASE);

    free(rom_data);
    return 0;
}

/* ---------------------------------------------------------------------------
 * bios_load_vga_rom — Load VGA option ROM into guest memory
 * ---------------------------------------------------------------------------
 */
int bios_load_vga_rom(void *guest_mem, size_t guest_size,
                      const char *rom_path)
{
    FILE *fp;
    long rom_size;
    uint8_t *mem = (uint8_t *)guest_mem;

    if (!guest_mem || !rom_path) {
        return -EINVAL;
    }

    fp = fopen(rom_path, "rb");
    if (!fp) {
        printf("[BIOS] VGA ROM not found: %s (optional)\n", rom_path);
        return -ENOENT;
    }

    fseek(fp, 0, SEEK_END);
    rom_size = ftell(fp);
    fseek(fp, 0, SEEK_SET);

    if (rom_size <= 0 || (size_t)rom_size > VGA_BIOS_MAX_SIZE) {
        printf("[BIOS] Invalid VGA ROM size: %ld\n", rom_size);
        fclose(fp);
        return -EINVAL;
    }

    if (guest_size < VGA_BIOS_BASE + (size_t)rom_size) {
        fclose(fp);
        return -ENOMEM;
    }

    if (fread(mem + VGA_BIOS_BASE, 1, rom_size, fp) != (size_t)rom_size) {
        fclose(fp);
        return -EIO;
    }

    fclose(fp);
    printf("[BIOS] VGA ROM: 0x%08llX (%ld bytes)\n",
           (unsigned long long)VGA_BIOS_BASE, rom_size);
    return 0;
}

/* ---------------------------------------------------------------------------
 * bios_setup_guest_state — Configure vCPU for BIOS boot
 *
 * x86 reset vector: CPU starts at physical address 0xFFFFFFF0 in real mode.
 * This is CS:IP = F000:FFF0 with CS.base = 0xFFFF0000 (not 0xF0000).
 *
 * After the first far jump (in the reset vector code), CS.base reloads
 * to the normal real-mode value of selector * 16.
 * ---------------------------------------------------------------------------
 */
void bios_setup_guest_state(uint64_t *cs_base, uint16_t *cs_selector,
                            uint64_t *rip, uint64_t *rsp)
{
    /* CS selector = 0xF000, but base = 0xFFFF0000 for reset vector */
    *cs_base = 0xFFFF0000ULL;
    *cs_selector = 0xF000;

    /* IP = 0xFFF0: physical = CS.base + IP = 0xFFFF0000 + 0xFFF0 = 0xFFFFFFF0 */
    *rip = 0xFFF0;

    /* Temporary stack below boot sector area */
    *rsp = 0x7C00;

    printf("[BIOS] Guest state: CS=%04X (base=%08llX) IP=%04llX SP=%04llX\n",
           *cs_selector, (unsigned long long)*cs_base,
           (unsigned long long)*rip, (unsigned long long)*rsp);
    printf("[BIOS] Reset vector: physical 0x%08llX\n",
           (unsigned long long)(*cs_base + *rip));
}
