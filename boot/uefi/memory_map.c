/* ===========================================================================
 * QuantaVirt Hypervisor - UEFI Memory Map Retrieval
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Retrieves and processes the UEFI memory map. The memory map is essential
 * for the hypervisor to understand physical memory layout, reserved regions,
 * and available memory for guest VM allocation.
 * ===========================================================================
 * File: boot/uefi/memory_map.c
 * ===========================================================================
 */

#ifdef QUANTAVIRT_UEFI_BUILD

#include <Uefi.h>
#include <Library/UefiLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/BaseMemoryLib.h>

/* ===========================================================================
 * Constants and Definitions
 * ===========================================================================
 */

/* Memory map version for QuantaVirt internal use */
#define QUANTAVIRT_MEMMAP_VERSION       1

/* Maximum number of memory map entries we support */
#define MAX_MEMORY_MAP_ENTRIES          512

/* Memory map entry flags for QuantaVirt */
#define QVMEM_FLAG_USABLE               0x0001
#define QVMEM_FLAG_RESERVED             0x0002
#define QVMEM_FLAG_ACPI_RECLAIM         0x0004
#define QVMEM_FLAG_ACPI_NVS             0x0008
#define QVMEM_FLAG_MMIO                 0x0010
#define QVMEM_FLAG_RUNTIME              0x0020
#define QVMEM_FLAG_PERSISTENT           0x0040

/* ===========================================================================
 * Type Definitions
 * ===========================================================================
 */

/**
 * QuantaVirt Memory Region
 * 
 * Simplified memory region structure used by the hypervisor after boot.
 * This is our internal format, converted from UEFI memory descriptors.
 */
typedef struct _QUANTAVIRT_MEMORY_REGION {
    UINT64              PhysicalStart;      /* Physical address start */
    UINT64              PhysicalEnd;        /* Physical address end */
    UINT64              VirtualStart;       /* Virtual address (if mapped) */
    UINT64              NumberOfPages;      /* Size in 4KB pages */
    UINT32              Type;               /* UEFI memory type */
    UINT32              Flags;              /* QuantaVirt flags */
    UINT64              Attributes;         /* UEFI memory attributes */
} QUANTAVIRT_MEMORY_REGION;

/**
 * QuantaVirt Memory Map Header
 * 
 * Header structure placed at the beginning of the memory map buffer
 * passed to the hypervisor.
 */
typedef struct _QUANTAVIRT_MEMORY_MAP {
    UINT32                      Signature;          /* 'QVMM' */
    UINT32                      Version;            /* Structure version */
    UINT32                      EntryCount;         /* Number of entries */
    UINT32                      EntrySize;          /* Size of each entry */
    UINT64                      TotalMemory;        /* Total usable memory */
    UINT64                      HighestAddress;     /* Highest physical address */
    UINT64                      LowestAddress;      /* Lowest usable address */
    UINT64                      Reserved[4];        /* Reserved for future use */
    QUANTAVIRT_MEMORY_REGION    Entries[0];         /* Variable length array */
} QUANTAVIRT_MEMORY_MAP;

/* ===========================================================================
 * Global Variables
 * ===========================================================================
 */

/* UEFI memory map storage */
STATIC UINT8                *gMemoryMap = NULL;
STATIC UINTN                gMemoryMapSize = 0;
STATIC UINTN                gMapKey = 0;
STATIC UINTN                gDescriptorSize = 0;
STATIC UINT32               gDescriptorVersion = 0;

/* QuantaVirt converted memory map */
STATIC QUANTAVIRT_MEMORY_MAP    *gQuantaVirtMemMap = NULL;

/* ===========================================================================
 * Private Functions
 * ===========================================================================
 */

/**
 * Convert UEFI memory type to QuantaVirt flags
 *
 * @param[in]   Type    UEFI memory type
 *
 * @return      QuantaVirt memory flags
 */
STATIC
UINT32
ConvertMemoryTypeToFlags(
    IN  UINT32  Type
    )
{
    switch (Type) {
        case EfiLoaderCode:
        case EfiLoaderData:
        case EfiBootServicesCode:
        case EfiBootServicesData:
        case EfiConventionalMemory:
            return QVMEM_FLAG_USABLE;

        case EfiReservedMemoryType:
        case EfiUnusableMemory:
            return QVMEM_FLAG_RESERVED;

        case EfiACPIReclaimMemory:
            return QVMEM_FLAG_ACPI_RECLAIM;

        case EfiACPIMemoryNVS:
            return QVMEM_FLAG_ACPI_NVS;

        case EfiMemoryMappedIO:
        case EfiMemoryMappedIOPortSpace:
            return QVMEM_FLAG_MMIO;

        case EfiRuntimeServicesCode:
        case EfiRuntimeServicesData:
            return QVMEM_FLAG_RUNTIME;

        case EfiPersistentMemory:
            return QVMEM_FLAG_PERSISTENT | QVMEM_FLAG_USABLE;

        case EfiPalCode:
        default:
            return QVMEM_FLAG_RESERVED;
    }
}

/**
 * Get memory type name for debug output
 *
 * @param[in]   Type    UEFI memory type
 *
 * @return      String name of memory type
 */
STATIC
CONST CHAR16*
GetMemoryTypeName(
    IN  UINT32  Type
    )
{
    switch (Type) {
        case EfiReservedMemoryType:     return L"Reserved";
        case EfiLoaderCode:             return L"LoaderCode";
        case EfiLoaderData:             return L"LoaderData";
        case EfiBootServicesCode:       return L"BootServicesCode";
        case EfiBootServicesData:       return L"BootServicesData";
        case EfiRuntimeServicesCode:    return L"RuntimeServicesCode";
        case EfiRuntimeServicesData:    return L"RuntimeServicesData";
        case EfiConventionalMemory:     return L"ConventionalMemory";
        case EfiUnusableMemory:         return L"UnusableMemory";
        case EfiACPIReclaimMemory:      return L"ACPIReclaimMemory";
        case EfiACPIMemoryNVS:          return L"ACPIMemoryNVS";
        case EfiMemoryMappedIO:         return L"MemoryMappedIO";
        case EfiMemoryMappedIOPortSpace: return L"MemoryMappedIOPortSpace";
        case EfiPalCode:                return L"PalCode";
        case EfiPersistentMemory:       return L"PersistentMemory";
        default:                        return L"Unknown";
    }
}

/**
 * Sort memory map entries by physical address
 *
 * Simple bubble sort - memory map is typically small enough that
 * this is efficient enough.
 *
 * @param[in,out]   MemMap      Memory map to sort
 */
STATIC
VOID
SortMemoryMap(
    IN OUT  QUANTAVIRT_MEMORY_MAP   *MemMap
    )
{
    UINTN                       i, j;
    QUANTAVIRT_MEMORY_REGION    Temp;
    BOOLEAN                     Swapped;

    if (MemMap == NULL || MemMap->EntryCount < 2) {
        return;
    }

    for (i = 0; i < MemMap->EntryCount - 1; i++) {
        Swapped = FALSE;
        for (j = 0; j < MemMap->EntryCount - i - 1; j++) {
            if (MemMap->Entries[j].PhysicalStart > 
                MemMap->Entries[j + 1].PhysicalStart) {
                /* Swap entries */
                CopyMem(&Temp, &MemMap->Entries[j], 
                        sizeof(QUANTAVIRT_MEMORY_REGION));
                CopyMem(&MemMap->Entries[j], &MemMap->Entries[j + 1], 
                        sizeof(QUANTAVIRT_MEMORY_REGION));
                CopyMem(&MemMap->Entries[j + 1], &Temp, 
                        sizeof(QUANTAVIRT_MEMORY_REGION));
                Swapped = TRUE;
            }
        }
        if (!Swapped) {
            break;
        }
    }
}

/**
 * Merge adjacent memory regions of the same type
 *
 * This reduces the number of entries in the memory map by combining
 * adjacent regions with the same type and attributes.
 *
 * @param[in,out]   MemMap      Memory map to optimize
 */
STATIC
VOID
MergeMemoryRegions(
    IN OUT  QUANTAVIRT_MEMORY_MAP   *MemMap
    )
{
    UINTN   i, j;
    UINT64  EndAddress;

    if (MemMap == NULL || MemMap->EntryCount < 2) {
        return;
    }

    i = 0;
    while (i < MemMap->EntryCount - 1) {
        EndAddress = MemMap->Entries[i].PhysicalEnd;

        /* Check if next region is adjacent and has same type/attributes */
        if (MemMap->Entries[i + 1].PhysicalStart == EndAddress &&
            MemMap->Entries[i + 1].Type == MemMap->Entries[i].Type &&
            MemMap->Entries[i + 1].Attributes == MemMap->Entries[i].Attributes) {
            
            /* Merge regions */
            MemMap->Entries[i].PhysicalEnd = MemMap->Entries[i + 1].PhysicalEnd;
            MemMap->Entries[i].NumberOfPages += MemMap->Entries[i + 1].NumberOfPages;

            /* Shift remaining entries down */
            for (j = i + 1; j < MemMap->EntryCount - 1; j++) {
                CopyMem(&MemMap->Entries[j], &MemMap->Entries[j + 1],
                        sizeof(QUANTAVIRT_MEMORY_REGION));
            }
            MemMap->EntryCount--;
        } else {
            i++;
        }
    }
}

/* ===========================================================================
 * Public Functions
 * ===========================================================================
 */

/**
 * Get the UEFI memory map
 *
 * Retrieves the memory map from UEFI boot services. This function
 * allocates the necessary buffer and can be called multiple times
 * to get an updated map.
 *
 * @param[out]  MemoryMap           Pointer to receive memory map buffer
 * @param[out]  MemoryMapSize       Size of the memory map
 * @param[out]  MapKey              Map key for ExitBootServices
 * @param[out]  DescriptorSize      Size of each descriptor
 * @param[out]  DescriptorVersion   Descriptor version
 *
 * @retval  EFI_SUCCESS             Memory map retrieved successfully
 * @retval  EFI_INVALID_PARAMETER   Invalid parameter
 * @retval  EFI_OUT_OF_RESOURCES    Failed to allocate memory
 * @retval  EFI_*                   Other UEFI errors
 */
EFI_STATUS
EFIAPI
GetUefiMemoryMap(
    OUT VOID        **MemoryMap,
    OUT UINTN       *MemoryMapSize,
    OUT UINTN       *MapKey,
    OUT UINTN       *DescriptorSize,
    OUT UINT32      *DescriptorVersion
    )
{
    EFI_STATUS  Status;
    UINTN       LocalMapSize;
    UINTN       LocalMapKey;
    UINTN       LocalDescSize;
    UINT32      LocalDescVer;

    if (MemoryMap == NULL || MemoryMapSize == NULL || 
        MapKey == NULL || DescriptorSize == NULL || 
        DescriptorVersion == NULL) {
        return EFI_INVALID_PARAMETER;
    }

    /* Free any previously allocated buffer */
    if (gMemoryMap != NULL) {
        FreePool(gMemoryMap);
        gMemoryMap = NULL;
        gMemoryMapSize = 0;
    }

    /* First call to get required size */
    LocalMapSize = 0;
    Status = gBS->GetMemoryMap(
        &LocalMapSize,
        NULL,
        &LocalMapKey,
        &LocalDescSize,
        &LocalDescVer
    );

    if (Status != EFI_BUFFER_TOO_SMALL) {
        return Status;
    }

    /* 
     * Add extra space for additional entries that may be created
     * by our allocation. The allocation itself may add entries.
     */
    LocalMapSize += (4 * LocalDescSize);

    /* Allocate buffer */
    gMemoryMap = AllocatePool(LocalMapSize);
    if (gMemoryMap == NULL) {
        return EFI_OUT_OF_RESOURCES;
    }

    /* Get the actual memory map */
    Status = gBS->GetMemoryMap(
        &LocalMapSize,
        (EFI_MEMORY_DESCRIPTOR *)gMemoryMap,
        &LocalMapKey,
        &LocalDescSize,
        &LocalDescVer
    );

    if (EFI_ERROR(Status)) {
        FreePool(gMemoryMap);
        gMemoryMap = NULL;
        return Status;
    }

    /* Store values */
    gMemoryMapSize = LocalMapSize;
    gMapKey = LocalMapKey;
    gDescriptorSize = LocalDescSize;
    gDescriptorVersion = LocalDescVer;

    /* Return to caller */
    *MemoryMap = gMemoryMap;
    *MemoryMapSize = gMemoryMapSize;
    *MapKey = gMapKey;
    *DescriptorSize = gDescriptorSize;
    *DescriptorVersion = gDescriptorVersion;

    return EFI_SUCCESS;
}

/**
 * Get the map key for ExitBootServices
 *
 * Returns the map key from the most recent memory map retrieval.
 * This key is required for ExitBootServices().
 *
 * @return  Map key value
 */
UINTN
EFIAPI
GetMemoryMapKey(
    VOID
    )
{
    return gMapKey;
}

/**
 * Convert UEFI memory map to QuantaVirt format
 *
 * Converts the UEFI memory map to our internal format for use by
 * the hypervisor. The converted map is sorted and optimized.
 *
 * @param[out]  QuantaVirtMap       Pointer to receive converted map
 * @param[out]  MapSize             Size of the converted map
 *
 * @retval  EFI_SUCCESS             Conversion successful
 * @retval  EFI_INVALID_PARAMETER   Invalid parameter
 * @retval  EFI_NOT_READY           Memory map not yet retrieved
 * @retval  EFI_OUT_OF_RESOURCES    Failed to allocate memory
 */
EFI_STATUS
EFIAPI
ConvertToQuantaVirtMemoryMap(
    OUT QUANTAVIRT_MEMORY_MAP   **QuantaVirtMap,
    OUT UINTN                   *MapSize
    )
{
    EFI_MEMORY_DESCRIPTOR   *Desc;
    UINTN                   EntryCount;
    UINTN                   BufferSize;
    UINTN                   Index;
    UINTN                   OutIndex;
    UINT64                  TotalMemory;
    UINT64                  HighestAddress;
    UINT64                  LowestAddress;

    if (QuantaVirtMap == NULL || MapSize == NULL) {
        return EFI_INVALID_PARAMETER;
    }

    if (gMemoryMap == NULL || gMemoryMapSize == 0) {
        return EFI_NOT_READY;
    }

    /* Free any previous conversion */
    if (gQuantaVirtMemMap != NULL) {
        FreePool(gQuantaVirtMemMap);
        gQuantaVirtMemMap = NULL;
    }

    /* Calculate number of entries */
    EntryCount = gMemoryMapSize / gDescriptorSize;
    if (EntryCount > MAX_MEMORY_MAP_ENTRIES) {
        EntryCount = MAX_MEMORY_MAP_ENTRIES;
    }

    /* Allocate buffer for converted map */
    BufferSize = sizeof(QUANTAVIRT_MEMORY_MAP) + 
                 (EntryCount * sizeof(QUANTAVIRT_MEMORY_REGION));
    gQuantaVirtMemMap = AllocateZeroPool(BufferSize);
    if (gQuantaVirtMemMap == NULL) {
        return EFI_OUT_OF_RESOURCES;
    }

    /* Initialize header */
    gQuantaVirtMemMap->Signature = 0x4D4D5651;  /* 'QVMM' */
    gQuantaVirtMemMap->Version = QUANTAVIRT_MEMMAP_VERSION;
    gQuantaVirtMemMap->EntrySize = sizeof(QUANTAVIRT_MEMORY_REGION);

    /* Convert entries */
    TotalMemory = 0;
    HighestAddress = 0;
    LowestAddress = (UINT64)-1;
    OutIndex = 0;

    for (Index = 0; Index < EntryCount; Index++) {
        Desc = (EFI_MEMORY_DESCRIPTOR *)((UINT8 *)gMemoryMap + 
                                         (Index * gDescriptorSize));

        /* Convert entry */
        gQuantaVirtMemMap->Entries[OutIndex].PhysicalStart = 
            Desc->PhysicalStart;
        gQuantaVirtMemMap->Entries[OutIndex].PhysicalEnd = 
            Desc->PhysicalStart + (Desc->NumberOfPages * EFI_PAGE_SIZE);
        gQuantaVirtMemMap->Entries[OutIndex].VirtualStart = 
            Desc->VirtualStart;
        gQuantaVirtMemMap->Entries[OutIndex].NumberOfPages = 
            Desc->NumberOfPages;
        gQuantaVirtMemMap->Entries[OutIndex].Type = 
            Desc->Type;
        gQuantaVirtMemMap->Entries[OutIndex].Flags = 
            ConvertMemoryTypeToFlags(Desc->Type);
        gQuantaVirtMemMap->Entries[OutIndex].Attributes = 
            Desc->Attribute;

        /* Track highest address */
        if (gQuantaVirtMemMap->Entries[OutIndex].PhysicalEnd > HighestAddress) {
            HighestAddress = gQuantaVirtMemMap->Entries[OutIndex].PhysicalEnd;
        }

        /* Track lowest usable address */
        if ((gQuantaVirtMemMap->Entries[OutIndex].Flags & QVMEM_FLAG_USABLE) &&
            gQuantaVirtMemMap->Entries[OutIndex].PhysicalStart < LowestAddress) {
            LowestAddress = gQuantaVirtMemMap->Entries[OutIndex].PhysicalStart;
        }

        /* Sum usable memory */
        if (gQuantaVirtMemMap->Entries[OutIndex].Flags & QVMEM_FLAG_USABLE) {
            TotalMemory += Desc->NumberOfPages * EFI_PAGE_SIZE;
        }

        OutIndex++;
    }

    gQuantaVirtMemMap->EntryCount = (UINT32)OutIndex;
    gQuantaVirtMemMap->TotalMemory = TotalMemory;
    gQuantaVirtMemMap->HighestAddress = HighestAddress;
    gQuantaVirtMemMap->LowestAddress = (LowestAddress == (UINT64)-1) ? 
                                        0 : LowestAddress;

    /* Sort by physical address */
    SortMemoryMap(gQuantaVirtMemMap);

    /* Merge adjacent regions */
    MergeMemoryRegions(gQuantaVirtMemMap);

    /* Recalculate buffer size after merge */
    BufferSize = sizeof(QUANTAVIRT_MEMORY_MAP) + 
                 (gQuantaVirtMemMap->EntryCount * sizeof(QUANTAVIRT_MEMORY_REGION));

    /* Return results */
    *QuantaVirtMap = gQuantaVirtMemMap;
    *MapSize = BufferSize;

    return EFI_SUCCESS;
}

/**
 * Print the memory map for debugging
 *
 * Outputs the memory map to the UEFI console for debugging purposes.
 */
VOID
EFIAPI
PrintMemoryMap(
    VOID
    )
{
    EFI_MEMORY_DESCRIPTOR   *Desc;
    UINTN                   Index;
    UINTN                   EntryCount;
    UINT64                  TotalUsable;

    if (gMemoryMap == NULL) {
        Print(L"Memory map not available\n");
        return;
    }

    EntryCount = gMemoryMapSize / gDescriptorSize;
    TotalUsable = 0;

    Print(L"\nUEFI Memory Map (%d entries):\n", EntryCount);
    Print(L"%-20s %-18s %-12s %-20s\n", 
          L"Type", L"Physical Start", L"Pages", L"Attributes");
    Print(L"------------------------------------------------------------\n");

    for (Index = 0; Index < EntryCount; Index++) {
        Desc = (EFI_MEMORY_DESCRIPTOR *)((UINT8 *)gMemoryMap + 
                                         (Index * gDescriptorSize));

        Print(L"%-20s 0x%016lx %10ld  0x%016lx\n",
              GetMemoryTypeName(Desc->Type),
              Desc->PhysicalStart,
              Desc->NumberOfPages,
              Desc->Attribute);

        /* Count usable memory */
        if (Desc->Type == EfiConventionalMemory ||
            Desc->Type == EfiLoaderCode ||
            Desc->Type == EfiLoaderData ||
            Desc->Type == EfiBootServicesCode ||
            Desc->Type == EfiBootServicesData) {
            TotalUsable += Desc->NumberOfPages * EFI_PAGE_SIZE;
        }
    }

    Print(L"------------------------------------------------------------\n");
    Print(L"Total usable memory: %ld MB (%ld bytes)\n", 
          TotalUsable / (1024 * 1024), TotalUsable);
    Print(L"Map key: 0x%lx, Descriptor size: %d, Version: %d\n\n",
          gMapKey, gDescriptorSize, gDescriptorVersion);
}

/**
 * Print the QuantaVirt memory map for debugging
 *
 * Outputs the converted memory map to the UEFI console.
 */
VOID
EFIAPI
PrintQuantaVirtMemoryMap(
    VOID
    )
{
    UINTN   Index;

    if (gQuantaVirtMemMap == NULL) {
        Print(L"QuantaVirt memory map not available\n");
        return;
    }

    Print(L"\nQuantaVirt Memory Map (v%d, %d entries):\n",
          gQuantaVirtMemMap->Version,
          gQuantaVirtMemMap->EntryCount);
    Print(L"Total Memory: %ld MB, Range: 0x%lx - 0x%lx\n",
          gQuantaVirtMemMap->TotalMemory / (1024 * 1024),
          gQuantaVirtMemMap->LowestAddress,
          gQuantaVirtMemMap->HighestAddress);
    Print(L"%-18s %-18s %-12s %-8s\n",
          L"Start", L"End", L"Pages", L"Flags");
    Print(L"------------------------------------------------------------\n");

    for (Index = 0; Index < gQuantaVirtMemMap->EntryCount; Index++) {
        Print(L"0x%016lx 0x%016lx %10ld  0x%04x\n",
              gQuantaVirtMemMap->Entries[Index].PhysicalStart,
              gQuantaVirtMemMap->Entries[Index].PhysicalEnd,
              gQuantaVirtMemMap->Entries[Index].NumberOfPages,
              gQuantaVirtMemMap->Entries[Index].Flags);
    }

    Print(L"------------------------------------------------------------\n\n");
}

/**
 * Find usable memory region above a given address
 *
 * Searches the memory map for a usable region of the specified size
 * above the given minimum address.
 *
 * @param[in]   MinAddress      Minimum physical address
 * @param[in]   Size            Required size in bytes
 * @param[out]  FoundAddress    Address of found region
 *
 * @retval  EFI_SUCCESS         Region found
 * @retval  EFI_NOT_FOUND       No suitable region found
 */
EFI_STATUS
EFIAPI
FindUsableMemoryAbove(
    IN  UINT64      MinAddress,
    IN  UINT64      Size,
    OUT UINT64      *FoundAddress
    )
{
    UINTN   Index;
    UINT64  RegionSize;
    UINT64  StartAddress;

    if (FoundAddress == NULL || gQuantaVirtMemMap == NULL) {
        return EFI_INVALID_PARAMETER;
    }

    for (Index = 0; Index < gQuantaVirtMemMap->EntryCount; Index++) {
        /* Skip non-usable regions */
        if (!(gQuantaVirtMemMap->Entries[Index].Flags & QVMEM_FLAG_USABLE)) {
            continue;
        }

        /* Check if region is above minimum address */
        if (gQuantaVirtMemMap->Entries[Index].PhysicalEnd <= MinAddress) {
            continue;
        }

        /* Calculate usable portion */
        StartAddress = gQuantaVirtMemMap->Entries[Index].PhysicalStart;
        if (StartAddress < MinAddress) {
            StartAddress = MinAddress;
        }

        RegionSize = gQuantaVirtMemMap->Entries[Index].PhysicalEnd - StartAddress;
        if (RegionSize >= Size) {
            *FoundAddress = StartAddress;
            return EFI_SUCCESS;
        }
    }

    return EFI_NOT_FOUND;
}

/**
 * Get total usable memory
 *
 * @return  Total usable memory in bytes
 */
UINT64
EFIAPI
GetTotalUsableMemory(
    VOID
    )
{
    if (gQuantaVirtMemMap == NULL) {
        return 0;
    }
    return gQuantaVirtMemMap->TotalMemory;
}

/**
 * Get highest physical address
 *
 * @return  Highest physical address in the system
 */
UINT64
EFIAPI
GetHighestPhysicalAddress(
    VOID
    )
{
    if (gQuantaVirtMemMap == NULL) {
        return 0;
    }
    return gQuantaVirtMemMap->HighestAddress;
}

/**
 * Cleanup memory map resources
 *
 * Frees all allocated memory map buffers. Should be called before
 * ExitBootServices if the buffers are no longer needed in their
 * current form.
 */
VOID
EFIAPI
CleanupMemoryMap(
    VOID
    )
{
    if (gMemoryMap != NULL) {
        FreePool(gMemoryMap);
        gMemoryMap = NULL;
        gMemoryMapSize = 0;
        gMapKey = 0;
        gDescriptorSize = 0;
        gDescriptorVersion = 0;
    }

    if (gQuantaVirtMemMap != NULL) {
        FreePool(gQuantaVirtMemMap);
        gQuantaVirtMemMap = NULL;
    }
}

#endif /* QUANTAVIRT_UEFI_BUILD */
