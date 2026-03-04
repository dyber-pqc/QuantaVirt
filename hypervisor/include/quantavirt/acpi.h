/* ===========================================================================
 * QuantaVirt Hypervisor - ACPI Table Interface
 * File: hypervisor/include/quantavirt/acpi.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Forward declarations and interface for parsing ACPI tables (RSDP, RSDT,
 * XSDT, MADT, FADT, etc.) during early hypervisor initialization.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_ACPI_H
#define QUANTAVIRT_ACPI_H

#include <quantavirt/types.h>

/* ===========================================================================
 * ACPI Type Forward Declarations
 * ===========================================================================
 */

struct acpi_table_header;

/* ===========================================================================
 * Function Declarations
 * ===========================================================================
 */

/**
 * acpi_init - Initialize the ACPI subsystem
 * @rsdp_addr: Physical address of the RSDP structure (from bootloader or EFI)
 *
 * Parses RSDP, validates RSDT/XSDT, and builds the internal table cache.
 * Returns 0 on success, negative errno on failure.
 */
int acpi_init(uint64_t rsdp_addr);

/**
 * acpi_find_table - Look up an ACPI table by its 4-byte signature
 * @signature: NUL-terminated 4-character table signature (e.g. "APIC", "FACP")
 *
 * Returns a pointer to the table header, or NULL if the table is not found.
 */
void *acpi_find_table(const char *signature);

#endif /* QUANTAVIRT_ACPI_H */
