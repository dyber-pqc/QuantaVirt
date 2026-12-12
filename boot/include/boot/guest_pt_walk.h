/* ===========================================================================
 * QuantaVirt Hypervisor - Guest Page-Table Walk and Instruction Fetch
 * File: boot/include/boot/guest_pt_walk.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Shared by the VMX (EPT) and SVM (NPT) exit handlers. Every guest-controlled
 * address (CR3, each page-table entry, the final GPA) is read through a
 * bounded reader, so a malicious guest page table cannot make the hypervisor
 * read host memory.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_BOOT_GUEST_PT_WALK_H
#define QUANTAVIRT_BOOT_GUEST_PT_WALK_H

#include <stdint.h>
#include <stdbool.h>

/* Copy len bytes of guest RAM at gpa into dst. Returns false, copying
 * nothing, unless all of [gpa, gpa+len) is guest RAM. */
typedef bool (*guest_ram_read_fn)(void *ctx, uint64_t gpa, void *dst, uint64_t len);

typedef struct guest_ram {
    guest_ram_read_fn read;
    void *ctx;
} guest_ram_t;

/* Flat guest RAM: GPA 0 at host_base, size bytes long. */
typedef struct guest_ram_flat {
    uint64_t host_base;
    uint64_t size;
} guest_ram_flat_t;

bool guest_ram_flat_read(void *ctx, uint64_t gpa, void *dst, uint64_t len);

/* Reader over the published guest RAM window (guest_mem_window.h). */
bool guest_ram_window_read(void *ctx, uint64_t gpa, void *dst, uint64_t len);

/* Guest paging mode, from CR0.PG / CR4.PAE / CR4.PSE / EFER.LMA. */
#define GUEST_PAGING_OFF        0   /* linear address == guest physical */
#define GUEST_PAGING_4LEVEL     1   /* IA-32e 4-level paging */
#define GUEST_PAGING_UNSUPPORTED 2  /* LMA without PAE (not a valid state) */
#define GUEST_PAGING_5LEVEL     3   /* IA-32e 5-level paging (CR4.LA57) */
#define GUEST_PAGING_32BIT      4   /* 32-bit paging, CR4.PSE clear */
#define GUEST_PAGING_32BIT_PSE  5   /* 32-bit paging with 4 MiB pages */
#define GUEST_PAGING_PAE        6   /* PAE paging (CR4.PAE, not long mode) */

int guest_paging_mode(uint64_t cr0, uint64_t cr4, bool lma);

/**
 * Translate a guest linear address through 4-level guest page tables.
 * Rejects non-canonical addresses, non-present entries, reserved PS bits,
 * and any table that is not entirely inside guest RAM.
 * @return 0 and *gpa_out on success, -1 on failure.
 */
int guest_walk_gva(const guest_ram_t *ram, uint64_t cr3, uint64_t gva,
                   uint64_t *gpa_out);

/**
 * Translate @la in paging mode @paging (any GUEST_PAGING_* but
 * _UNSUPPORTED; GUEST_PAGING_OFF: @la itself). 5-level addresses are
 * canonical in 57 bits; the 32-bit and PAE modes use @la's low 32 bits and
 * read the PDPTEs from memory at CR3. Same checks as guest_walk_gva().
 * @return 0 and *gpa_out on success, -1 on failure.
 */
int guest_walk_la(const guest_ram_t *ram, int paging, uint64_t cr3,
                  uint64_t la, uint64_t *gpa_out);

/**
 * Fetch up to len bytes of guest memory starting at linear address la,
 * translating each page separately (an instruction may span two pages that
 * are not physically adjacent).
 * @return number of bytes fetched (0 if none), stopping at the first byte
 *         that cannot be translated or is outside guest RAM.
 */
int guest_fetch(const guest_ram_t *ram, int paging, uint64_t cr3, uint64_t la,
                uint8_t *buf, int len);

#endif /* QUANTAVIRT_BOOT_GUEST_PT_WALK_H */
