/* ===========================================================================
 * QuantaVirt Hypervisor - BIOS ROM Loader
 * File: devices/firmware/bios_loader.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Loads a legacy BIOS ROM (e.g., Dyber BIOS) into guest physical memory.
 *
 * The BIOS ROM is mapped at two locations:
 *   1. High address: 0xFFFC0000 - 0xFFFFFFFF (256KB below 4GB)
 *      This is where the CPU fetches the reset vector (0xFFFFFFF0).
 *   2. Shadow copy:  0x000F0000 - 0x000FFFFF (64KB legacy BIOS area)
 *      This is the traditional BIOS area accessed by real-mode code.
 *
 * For a 256KB ROM, the full ROM goes to the high area, and the top
 * 64KB is shadowed to the legacy area.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_BIOS_LOADER_H
#define QUANTAVIRT_BIOS_LOADER_H

#include <stddef.h>
#include <stdint.h>

/* Standard BIOS memory layout */
#define BIOS_ROM_HIGH_BASE   0xFFFC0000ULL  /* 256KB ROM at top of 4GB */
#define BIOS_ROM_HIGH_END    0x100000000ULL /* 4GB */
#define BIOS_ROM_LEGACY_BASE 0x000F0000ULL  /* 64KB legacy BIOS area */
#define BIOS_ROM_LEGACY_SIZE 0x00010000ULL  /* 64KB */
#define BIOS_ROM_MAX_SIZE    0x00040000ULL  /* 256KB max */

/* VGA BIOS (option ROM) location */
#define VGA_BIOS_BASE        0x000C0000ULL  /* Standard VGA BIOS address */
#define VGA_BIOS_MAX_SIZE    0x00010000ULL  /* 64KB max */

/* BIOS Data Area */
#define BDA_BASE             0x00000400ULL  /* BIOS Data Area */
#define BDA_SIZE             0x00000100ULL  /* 256 bytes */

/* Interrupt Vector Table */
#define IVT_BASE             0x00000000ULL  /* Interrupt Vector Table */
#define IVT_SIZE             0x00000400ULL  /* 1024 bytes (256 vectors) */

/* Boot sector load address */
#define BOOT_SECTOR_ADDR     0x00007C00ULL  /* Where MBR/boot sector loads */

/**
 * bios_load_rom - Load a BIOS ROM file into guest memory
 * @guest_mem:   Pointer to guest physical memory base
 * @guest_size:  Total guest memory size in bytes
 * @rom_path:    Path to the BIOS ROM binary file
 *
 * Maps the ROM at the high address (0xFFFC0000) and shadows the top
 * 64KB to the legacy area (0xF0000). Also initializes the BDA and IVT
 * memory regions to zero.
 *
 * Returns: 0 on success, negative errno on failure
 */
int bios_load_rom(void *guest_mem, size_t guest_size, const char *rom_path);

/**
 * bios_load_vga_rom - Load a VGA option ROM into guest memory
 * @guest_mem:   Pointer to guest physical memory base
 * @guest_size:  Total guest memory size in bytes
 * @rom_path:    Path to the VGA BIOS ROM file
 *
 * Maps the VGA ROM at 0xC0000 (standard VGA BIOS address).
 *
 * Returns: 0 on success, negative errno on failure
 */
int bios_load_vga_rom(void *guest_mem, size_t guest_size,
                      const char *rom_path);

/**
 * bios_setup_guest_state - Configure vCPU initial state for BIOS boot
 * @cs_base:     Output: CS segment base (0xFFFF0000 for reset vector)
 * @cs_selector: Output: CS selector (0xF000)
 * @rip:         Output: Initial RIP (0xFFF0 — offset in CS segment)
 * @rsp:         Output: Initial RSP (0x7C00 — temporary stack)
 *
 * Sets up the vCPU register state matching x86 reset vector conventions:
 *   CS:IP = F000:FFF0 → physical 0xFFFFFFF0 (reset vector)
 *   Real mode (PE=0 in CR0)
 *   Interrupts disabled
 */
void bios_setup_guest_state(uint64_t *cs_base, uint16_t *cs_selector,
                            uint64_t *rip, uint64_t *rsp);

#endif /* QUANTAVIRT_BIOS_LOADER_H */
