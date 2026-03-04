/* ===========================================================================
 * QuantaVirt Hypervisor - UEFI Memory Map Header
 * File: boot/uefi/memory_map.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 */

#ifndef QUANTAVIRT_MEMORY_MAP_H
#define QUANTAVIRT_MEMORY_MAP_H

#include &lt;Uefi.h&gt;

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

/* Maximum number of memory map entries */
#define QUANTAVIRT_MAX_MEMORY_ENTRIES   512

/* Memory region types (QuantaVirt internal) */
typedef enum {
    QVMEM_TYPE_USABLE           = 0,    /* Usable RAM */
    QVMEM_TYPE_RESERVED         = 1,    /* Reserved by firmware */
    QVMEM_TYPE_ACPI_RECLAIM     = 2,    /* ACPI tables (reclaimable) */
    QVMEM_TYPE_ACPI_NVS         = 3,    /* ACPI NVS (must preserve) */
    QVMEM_TYPE_MMIO             = 4,    /* Memory-mapped I/O */
    QVMEM_TYPE_RUNTIME          = 5,    /* UEFI Runtime services */
    QVMEM_TYPE_PERSISTENT       = 6,    /* Persistent memory */
    QVMEM_TYPE_BOOTLOADER       = 7,    /* Bootloader code/data */
    QVMEM_TYPE_HYPERVISOR       = 8,    /* Reserved for hypervisor */
    QVMEM_TYPE_UNKNOWN          = 255,  /* Unknown type */
} QUANTAVIRT_MEMORY_TYPE;

/* Memory region flags */
#define QVMEM_FLAG_USABLE           (1 << 0)    /* Can be used for allocation */
#define QVMEM_FLAG_RUNTIME          (1 << 1)    /* Runtime services memory */
#define QVMEM_FLAG_WRITE_PROTECT    (1 << 2)    /* Write-protected */
#define QVMEM_FLAG_CACHE_WB         (1 << 3)    /* Write-back cacheable */
#define QVMEM_FLAG_CACHE_WT         (1 << 4)    /* Write-through cacheable */
#define QVMEM_FLAG_CACHE_UC         (1 << 5)    /* Uncacheable */
#define QVMEM_FLAG_PERSISTENT       (1 << 6)    /* Persistent memory */
#define QVMEM_FLAG_CRYPTO_CAPABLE   (1 << 7)    /* Supports hardware encryption */

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/**
 * Memory region descriptor
 */
typedef struct {
    UINT64                      PhysicalStart;  /* Physical address */
    UINT64                      NumberOfPages;  /* Size in 4KB pages */
    QUANTAVIRT_MEMORY_TYPE      Type;           /* Region type */
    UINT32                      Flags;          /* Region flags */
    UINT32                      Reserved;       /* Alignment padding */
} QUANTAVIRT_MEMORY_REGION;

/**
 * Complete memory map
 */
typedef struct {
    UINT32                      EntryCount;     /* Number of entries */
    UINT32                      Reserved;       /* Alignment padding */
    UINT64                      TotalMemory;    /* Total usable memory */
    UINT64                      HighestAddress; /* Highest physical address */
    UINT64                      LowestUsable;   /* Lowest usable address */
    QUANTAVIRT_MEMORY_REGION    Entries[QUANTAVIRT_MAX_MEMORY_ENTRIES];
} QUANTAVIRT_MEMORY_MAP;

/* ===========================================================================
 * Function Prototypes
 * ===========================================================================
 */

/**
 * Retrieve UEFI memory map
 *
 * @param MemoryMap         Buffer to receive memory map
 * @param MemoryMapSize     Pointer to buffer size
 * @param MapKey            Pointer to receive map key
 * @param DescriptorSize    Pointer to receive descriptor size
 * @param DescriptorVersion Pointer to receive descriptor version
 *
 * @return EFI_SUCCESS on success
 */
EFI_STATUS
EFIAPI
GetUefiMemoryMap(
    OUT EFI_MEMORY_DESCRIPTOR   **MemoryMap,
    OUT UINTN                   *MemoryMapSize,
    OUT UINTN                   *MapKey,
    OUT UINTN                   *DescriptorSize,
    OUT UINT32                  *DescriptorVersion
    );

/**
 * Convert UEFI memory map to QuantaVirt format
 *
 * @param UefiMap           UEFI memory map
 * @param UefiMapSize       Size of UEFI memory map
 * @param DescriptorSize    Size of each descriptor
 * @param QvMap             QuantaVirt memory map to fill
 *
 * @return EFI_SUCCESS on success
 */
EFI_STATUS
EFIAPI
ConvertToQuantaVirtMemoryMap(
    IN  EFI_MEMORY_DESCRIPTOR   *UefiMap,
    IN  UINTN                   UefiMapSize,
    IN  UINTN                   DescriptorSize,
    OUT QUANTAVIRT_MEMORY_MAP   *QvMap
    );

/**
 * Find usable memory region above specified address
 *
 * @param Map               Memory map to search
 * @param MinAddress        Minimum physical address
 * @param RequiredPages     Required number of pages
 * @param FoundAddress      Pointer to receive found address
 *
 * @return EFI_SUCCESS if suitable region found
 */
EFI_STATUS
EFIAPI
FindUsableMemoryAbove(
    IN  QUANTAVIRT_MEMORY_MAP   *Map,
    IN  UINT64                  MinAddress,
    IN  UINT64                  RequiredPages,
    OUT UINT64                  *FoundAddress
    );

/**
 * Print memory map to console
 *
 * @param Map   Memory map to print
 */
VOID
EFIAPI
PrintMemoryMap(
    IN QUANTAVIRT_MEMORY_MAP *Map
    );

/**
 * Get total usable memory
 *
 * @param Map   Memory map
 *
 * @return Total usable memory in bytes
 */
UINT64
EFIAPI
GetTotalUsableMemory(
    IN QUANTAVIRT_MEMORY_MAP *Map
    );

/**
 * Free UEFI memory map buffer
 *
 * @param MemoryMap Buffer to free
 */
VOID
EFIAPI
FreeUefiMemoryMap(
    IN EFI_MEMORY_DESCRIPTOR *MemoryMap
    );

/**
 * Sort memory map by physical address
 *
 * @param Map   Memory map to sort
 */
VOID
EFIAPI
SortMemoryMap(
    IN OUT QUANTAVIRT_MEMORY_MAP *Map
    );

/**
 * Merge adjacent memory regions of same type
 *
 * @param Map   Memory map to optimize
 */
VOID
EFIAPI
MergeMemoryRegions(
    IN OUT QUANTAVIRT_MEMORY_MAP *Map
    );

#endif /* QUANTAVIRT_MEMORY_MAP_H */
