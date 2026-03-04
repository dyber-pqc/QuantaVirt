/* ===========================================================================
 * QuantaVirt Hypervisor - Global Descriptor Table
 * File: boot/include/boot/gdt.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * GDT segment selector definitions and initialization interface for
 * the QuantaVirt boot sequence on x86_64 platforms.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_BOOT_GDT_H
#define QUANTAVIRT_BOOT_GDT_H

#include <boot/types.h>

/* ===========================================================================
 * GDT Segment Selectors
 * ===========================================================================
 */

#define GDT_KERNEL_CODE     0x08    /* Ring 0 code segment */
#define GDT_KERNEL_DATA     0x10    /* Ring 0 data segment */
#define GDT_USER_CODE       0x18    /* Ring 3 code segment */
#define GDT_USER_DATA       0x20    /* Ring 3 data segment */
#define GDT_TSS             0x28    /* Task State Segment */

/* ===========================================================================
 * Function Declarations
 * ===========================================================================
 */

/**
 * gdt_init - Build and populate the GDT entries
 *
 * Sets up null descriptor, kernel code/data, user code/data, and TSS.
 */
int gdt_init(void);

/**
 * gdt_load - Load the GDT register and reload segment selectors
 *
 * Issues LGDT and performs a far return to activate the new segments.
 */
void gdt_load(void);

#endif /* QUANTAVIRT_BOOT_GDT_H */
