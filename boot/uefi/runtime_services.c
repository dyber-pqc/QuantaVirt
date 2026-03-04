/* ===========================================================================
 * QuantaVirt Hypervisor - UEFI Runtime Services Wrapper
 * File: boot/uefi/runtime_services.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Wrapper functions for UEFI Runtime Services. These services remain
 * available after ExitBootServices() and provide access to system
 * variables, time, and virtual address mapping.
 * ===========================================================================
 */

#ifdef QUANTAVIRT_UEFI_BUILD

#include <Uefi.h>
#include <Library/UefiLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Guid/GlobalVariable.h>

#include "runtime_services.h"

/* ===========================================================================
 * Global State
 * ===========================================================================
 */

/* Cached runtime services pointer (valid after ExitBootServices) */
static EFI_RUNTIME_SERVICES *gCachedRuntimeServices = NULL;

/* Runtime services availability flag */
static BOOLEAN gRuntimeServicesAvailable = FALSE;

/* Virtual address conversion performed flag */
static BOOLEAN gVirtualAddressMapSet = FALSE;

/* ===========================================================================
 * Initialization
 * ===========================================================================
 */

/**
 * Initialize runtime services wrapper
 * 
 * Must be called before ExitBootServices() to cache the runtime
 * services table pointer.
 *
 * @return EFI_SUCCESS on success
 */
EFI_STATUS
EFIAPI
RuntimeServicesInit(
    VOID
    )
{
    if (gRT == NULL) {
        return EFI_NOT_READY;
    }

    /* Cache the runtime services pointer */
    gCachedRuntimeServices = gRT;
    gRuntimeServicesAvailable = TRUE;
    gVirtualAddressMapSet = FALSE;

    return EFI_SUCCESS;
}

/**
 * Check if runtime services are available
 *
 * @return TRUE if runtime services can be used
 */
BOOLEAN
EFIAPI
RuntimeServicesAvailable(
    VOID
    )
{
    return gRuntimeServicesAvailable;
}

/* ===========================================================================
 * Time Services
 * ===========================================================================
 */

/**
 * Get current time from RTC
 *
 * @param Time          Pointer to receive current time
 * @param Capabilities  Optional pointer to receive RTC capabilities
 *
 * @return EFI_SUCCESS on success
 */
EFI_STATUS
EFIAPI
RtGetTime(
    OUT EFI_TIME                *Time,
    OUT EFI_TIME_CAPABILITIES   *Capabilities OPTIONAL
    )
{
    if (!gRuntimeServicesAvailable || gCachedRuntimeServices == NULL) {
        return EFI_NOT_READY;
    }

    if (Time == NULL) {
        return EFI_INVALID_PARAMETER;
    }

    return gCachedRuntimeServices->GetTime(Time, Capabilities);
}

/**
 * Set current time in RTC
 *
 * @param Time  Pointer to time to set
 *
 * @return EFI_SUCCESS on success
 */
EFI_STATUS
EFIAPI
RtSetTime(
    IN EFI_TIME *Time
    )
{
    if (!gRuntimeServicesAvailable || gCachedRuntimeServices == NULL) {
        return EFI_NOT_READY;
    }

    if (Time == NULL) {
        return EFI_INVALID_PARAMETER;
    }

    return gCachedRuntimeServices->SetTime(Time);
}

/**
 * Get wakeup time alarm settings
 *
 * @param Enabled   Pointer to receive enabled status
 * @param Pending   Pointer to receive pending status
 * @param Time      Pointer to receive alarm time
 *
 * @return EFI_SUCCESS on success
 */
EFI_STATUS
EFIAPI
RtGetWakeupTime(
    OUT BOOLEAN     *Enabled,
    OUT BOOLEAN     *Pending,
    OUT EFI_TIME    *Time
    )
{
    if (!gRuntimeServicesAvailable || gCachedRuntimeServices == NULL) {
        return EFI_NOT_READY;
    }

    if (Enabled == NULL || Pending == NULL || Time == NULL) {
        return EFI_INVALID_PARAMETER;
    }

    return gCachedRuntimeServices->GetWakeupTime(Enabled, Pending, Time);
}

/**
 * Set wakeup time alarm
 *
 * @param Enable    TRUE to enable alarm
 * @param Time      Pointer to alarm time (NULL to disable)
 *
 * @return EFI_SUCCESS on success
 */
EFI_STATUS
EFIAPI
RtSetWakeupTime(
    IN BOOLEAN      Enable,
    IN EFI_TIME     *Time OPTIONAL
    )
{
    if (!gRuntimeServicesAvailable || gCachedRuntimeServices == NULL) {
        return EFI_NOT_READY;
    }

    return gCachedRuntimeServices->SetWakeupTime(Enable, Time);
}

/* ===========================================================================
 * Variable Services
 * ===========================================================================
 */

/**
 * Get UEFI variable
 *
 * @param VariableName  Name of the variable
 * @param VendorGuid    GUID of the variable namespace
 * @param Attributes    Optional pointer to receive attributes
 * @param DataSize      Pointer to data buffer size (updated on return)
 * @param Data          Buffer to receive variable data
 *
 * @return EFI_SUCCESS on success
 * @return EFI_BUFFER_TOO_SMALL if buffer is too small (DataSize updated)
 * @return EFI_NOT_FOUND if variable doesn't exist
 */
EFI_STATUS
EFIAPI
RtGetVariable(
    IN     CHAR16       *VariableName,
    IN     EFI_GUID     *VendorGuid,
    OUT    UINT32       *Attributes OPTIONAL,
    IN OUT UINTN        *DataSize,
    OUT    VOID         *Data OPTIONAL
    )
{
    if (!gRuntimeServicesAvailable || gCachedRuntimeServices == NULL) {
        return EFI_NOT_READY;
    }

    if (VariableName == NULL || VendorGuid == NULL || DataSize == NULL) {
        return EFI_INVALID_PARAMETER;
    }

    return gCachedRuntimeServices->GetVariable(
        VariableName,
        VendorGuid,
        Attributes,
        DataSize,
        Data
    );
}

/**
 * Set UEFI variable
 *
 * @param VariableName  Name of the variable
 * @param VendorGuid    GUID of the variable namespace
 * @param Attributes    Variable attributes
 * @param DataSize      Size of data to write (0 to delete)
 * @param Data          Data to write
 *
 * @return EFI_SUCCESS on success
 */
EFI_STATUS
EFIAPI
RtSetVariable(
    IN CHAR16       *VariableName,
    IN EFI_GUID     *VendorGuid,
    IN UINT32       Attributes,
    IN UINTN        DataSize,
    IN VOID         *Data
    )
{
    if (!gRuntimeServicesAvailable || gCachedRuntimeServices == NULL) {
        return EFI_NOT_READY;
    }

    if (VariableName == NULL || VendorGuid == NULL) {
        return EFI_INVALID_PARAMETER;
    }

    if (DataSize > 0 && Data == NULL) {
        return EFI_INVALID_PARAMETER;
    }

    return gCachedRuntimeServices->SetVariable(
        VariableName,
        VendorGuid,
        Attributes,
        DataSize,
        Data
    );
}

/**
 * Get next variable name for enumeration
 *
 * @param VariableNameSize  Pointer to name buffer size
 * @param VariableName      Name buffer (initialized for first call)
 * @param VendorGuid        GUID buffer
 *
 * @return EFI_SUCCESS on success
 * @return EFI_NOT_FOUND when enumeration complete
 */
EFI_STATUS
EFIAPI
RtGetNextVariableName(
    IN OUT UINTN        *VariableNameSize,
    IN OUT CHAR16       *VariableName,
    IN OUT EFI_GUID     *VendorGuid
    )
{
    if (!gRuntimeServicesAvailable || gCachedRuntimeServices == NULL) {
        return EFI_NOT_READY;
    }

    if (VariableNameSize == NULL || VariableName == NULL || VendorGuid == NULL) {
        return EFI_INVALID_PARAMETER;
    }

    return gCachedRuntimeServices->GetNextVariableName(
        VariableNameSize,
        VariableName,
        VendorGuid
    );
}

/**
 * Query variable storage information
 *
 * @param Attributes                Variable attributes to query
 * @param MaximumVariableStorageSize    Maximum storage space
 * @param RemainingVariableStorageSize  Remaining storage space
 * @param MaximumVariableSize           Maximum variable size
 *
 * @return EFI_SUCCESS on success
 */
EFI_STATUS
EFIAPI
RtQueryVariableInfo(
    IN  UINT32  Attributes,
    OUT UINT64  *MaximumVariableStorageSize,
    OUT UINT64  *RemainingVariableStorageSize,
    OUT UINT64  *MaximumVariableSize
    )
{
    if (!gRuntimeServicesAvailable || gCachedRuntimeServices == NULL) {
        return EFI_NOT_READY;
    }

    if (MaximumVariableStorageSize == NULL ||
        RemainingVariableStorageSize == NULL ||
        MaximumVariableSize == NULL) {
        return EFI_INVALID_PARAMETER;
    }

    return gCachedRuntimeServices->QueryVariableInfo(
        Attributes,
        MaximumVariableStorageSize,
        RemainingVariableStorageSize,
        MaximumVariableSize
    );
}

/* ===========================================================================
 * Virtual Memory Services
 * ===========================================================================
 */

/**
 * Set virtual address map for runtime services
 *
 * This must be called after ExitBootServices() to convert runtime
 * services to use virtual addresses.
 *
 * @param MemoryMapSize     Size of memory map
 * @param DescriptorSize    Size of each descriptor
 * @param DescriptorVersion Descriptor version
 * @param VirtualMap        Memory map with virtual addresses
 *
 * @return EFI_SUCCESS on success
 */
EFI_STATUS
EFIAPI
RtSetVirtualAddressMap(
    IN UINTN                    MemoryMapSize,
    IN UINTN                    DescriptorSize,
    IN UINT32                   DescriptorVersion,
    IN EFI_MEMORY_DESCRIPTOR    *VirtualMap
    )
{
    EFI_STATUS Status;

    if (!gRuntimeServicesAvailable || gCachedRuntimeServices == NULL) {
        return EFI_NOT_READY;
    }

    if (VirtualMap == NULL) {
        return EFI_INVALID_PARAMETER;
    }

    if (gVirtualAddressMapSet) {
        /* Can only be called once */
        return EFI_UNSUPPORTED;
    }

    Status = gCachedRuntimeServices->SetVirtualAddressMap(
        MemoryMapSize,
        DescriptorSize,
        DescriptorVersion,
        VirtualMap
    );

    if (!EFI_ERROR(Status)) {
        gVirtualAddressMapSet = TRUE;
    }

    return Status;
}

/**
 * Convert pointer from physical to virtual address
 *
 * @param DebugDisposition  Debug flags
 * @param Address           Pointer to address to convert
 *
 * @return EFI_SUCCESS on success
 */
EFI_STATUS
EFIAPI
RtConvertPointer(
    IN     UINTN    DebugDisposition,
    IN OUT VOID     **Address
    )
{
    if (!gRuntimeServicesAvailable || gCachedRuntimeServices == NULL) {
        return EFI_NOT_READY;
    }

    if (Address == NULL) {
        return EFI_INVALID_PARAMETER;
    }

    return gCachedRuntimeServices->ConvertPointer(DebugDisposition, Address);
}

/* ===========================================================================
 * Miscellaneous Services
 * ===========================================================================
 */

/**
 * Reset the system
 *
 * @param ResetType     Type of reset (cold, warm, shutdown)
 * @param ResetStatus   Status code for reset
 * @param DataSize      Size of reset data
 * @param ResetData     Optional reset data string
 */
VOID
EFIAPI
RtResetSystem(
    IN EFI_RESET_TYPE   ResetType,
    IN EFI_STATUS       ResetStatus,
    IN UINTN            DataSize,
    IN VOID             *ResetData OPTIONAL
    )
{
    if (!gRuntimeServicesAvailable || gCachedRuntimeServices == NULL) {
        /* Cannot reset, just hang */
        while (TRUE) {
            CpuPause();
        }
    }

    gCachedRuntimeServices->ResetSystem(
        ResetType,
        ResetStatus,
        DataSize,
        ResetData
    );

    /* Should not return, but if it does, hang */
    while (TRUE) {
        CpuPause();
    }
}

/**
 * Get next high monotonic count
 *
 * @param HighCount Pointer to receive high 32-bits of monotonic count
 *
 * @return EFI_SUCCESS on success
 */
EFI_STATUS
EFIAPI
RtGetNextHighMonotonicCount(
    OUT UINT32  *HighCount
    )
{
    if (!gRuntimeServicesAvailable || gCachedRuntimeServices == NULL) {
        return EFI_NOT_READY;
    }

    if (HighCount == NULL) {
        return EFI_INVALID_PARAMETER;
    }

    return gCachedRuntimeServices->GetNextHighMonotonicCount(HighCount);
}

/**
 * Update capsule (firmware update)
 *
 * @param CapsuleHeaderArray    Array of capsule headers
 * @param CapsuleCount          Number of capsules
 * @param ScatterGatherList     Physical address of scatter-gather list
 *
 * @return EFI_SUCCESS on success
 */
EFI_STATUS
EFIAPI
RtUpdateCapsule(
    IN EFI_CAPSULE_HEADER   **CapsuleHeaderArray,
    IN UINTN                CapsuleCount,
    IN EFI_PHYSICAL_ADDRESS ScatterGatherList OPTIONAL
    )
{
    if (!gRuntimeServicesAvailable || gCachedRuntimeServices == NULL) {
        return EFI_NOT_READY;
    }

    if (CapsuleHeaderArray == NULL || CapsuleCount == 0) {
        return EFI_INVALID_PARAMETER;
    }

    return gCachedRuntimeServices->UpdateCapsule(
        CapsuleHeaderArray,
        CapsuleCount,
        ScatterGatherList
    );
}

/**
 * Query capsule capabilities
 *
 * @param CapsuleHeaderArray    Array of capsule headers
 * @param CapsuleCount          Number of capsules
 * @param MaximumCapsuleSize    Maximum capsule size supported
 * @param ResetType             Reset type required for capsule
 *
 * @return EFI_SUCCESS on success
 */
EFI_STATUS
EFIAPI
RtQueryCapsuleCapabilities(
    IN  EFI_CAPSULE_HEADER  **CapsuleHeaderArray,
    IN  UINTN               CapsuleCount,
    OUT UINT64              *MaximumCapsuleSize,
    OUT EFI_RESET_TYPE      *ResetType
    )
{
    if (!gRuntimeServicesAvailable || gCachedRuntimeServices == NULL) {
        return EFI_NOT_READY;
    }

    if (CapsuleHeaderArray == NULL || CapsuleCount == 0 ||
        MaximumCapsuleSize == NULL || ResetType == NULL) {
        return EFI_INVALID_PARAMETER;
    }

    return gCachedRuntimeServices->QueryCapsuleCapabilities(
        CapsuleHeaderArray,
        CapsuleCount,
        MaximumCapsuleSize,
        ResetType
    );
}

/* ===========================================================================
 * QuantaVirt-Specific Helper Functions
 * ===========================================================================
 */

/**
 * QuantaVirt variable GUID
 */
static EFI_GUID gQuantaVirtVariableGuid = {
    0x12345678, 0x1234, 0x1234,
    { 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0 }
};

/**
 * Read QuantaVirt configuration variable
 *
 * @param Name      Variable name (without prefix)
 * @param Data      Buffer to receive data
 * @param DataSize  Pointer to buffer size (updated on return)
 *
 * @return EFI_SUCCESS on success
 */
EFI_STATUS
EFIAPI
RtGetQuantaVirtVariable(
    IN     CHAR16   *Name,
    OUT    VOID     *Data,
    IN OUT UINTN    *DataSize
    )
{
    CHAR16 FullName[128];
    UINTN NameLen;

    if (Name == NULL || DataSize == NULL) {
        return EFI_INVALID_PARAMETER;
    }

    /* Build full variable name: "QuantaVirt-<Name>" */
    NameLen = StrLen(Name);
    if (NameLen > 100) {
        return EFI_INVALID_PARAMETER;
    }

    StrCpyS(FullName, sizeof(FullName) / sizeof(CHAR16), L"QuantaVirt-");
    StrCatS(FullName, sizeof(FullName) / sizeof(CHAR16), Name);

    return RtGetVariable(
        FullName,
        &gQuantaVirtVariableGuid,
        NULL,
        DataSize,
        Data
    );
}

/**
 * Write QuantaVirt configuration variable
 *
 * @param Name      Variable name (without prefix)
 * @param Data      Data to write
 * @param DataSize  Size of data
 *
 * @return EFI_SUCCESS on success
 */
EFI_STATUS
EFIAPI
RtSetQuantaVirtVariable(
    IN CHAR16   *Name,
    IN VOID     *Data,
    IN UINTN    DataSize
    )
{
    CHAR16 FullName[128];
    UINTN NameLen;
    UINT32 Attributes;

    if (Name == NULL) {
        return EFI_INVALID_PARAMETER;
    }

    if (DataSize > 0 && Data == NULL) {
        return EFI_INVALID_PARAMETER;
    }

    /* Build full variable name */
    NameLen = StrLen(Name);
    if (NameLen > 100) {
        return EFI_INVALID_PARAMETER;
    }

    StrCpyS(FullName, sizeof(FullName) / sizeof(CHAR16), L"QuantaVirt-");
    StrCatS(FullName, sizeof(FullName) / sizeof(CHAR16), Name);

    /* Set standard attributes for persistent variables */
    Attributes = EFI_VARIABLE_NON_VOLATILE |
                 EFI_VARIABLE_BOOTSERVICE_ACCESS |
                 EFI_VARIABLE_RUNTIME_ACCESS;

    return RtSetVariable(
        FullName,
        &gQuantaVirtVariableGuid,
        Attributes,
        DataSize,
        Data
    );
}

/**
 * Delete QuantaVirt configuration variable
 *
 * @param Name  Variable name (without prefix)
 *
 * @return EFI_SUCCESS on success
 */
EFI_STATUS
EFIAPI
RtDeleteQuantaVirtVariable(
    IN CHAR16 *Name
    )
{
    /* Setting DataSize to 0 deletes the variable */
    return RtSetQuantaVirtVariable(Name, NULL, 0);
}

/**
 * Get system boot count (persisted across reboots)
 *
 * @param BootCount Pointer to receive boot count
 *
 * @return EFI_SUCCESS on success
 */
EFI_STATUS
EFIAPI
RtGetBootCount(
    OUT UINT32 *BootCount
    )
{
    EFI_STATUS Status;
    UINTN DataSize;

    if (BootCount == NULL) {
        return EFI_INVALID_PARAMETER;
    }

    DataSize = sizeof(UINT32);
    Status = RtGetQuantaVirtVariable(L"BootCount", BootCount, &DataSize);

    if (Status == EFI_NOT_FOUND) {
        /* First boot, initialize to 0 */
        *BootCount = 0;
        Status = EFI_SUCCESS;
    }

    return Status;
}

/**
 * Increment and save boot count
 *
 * @return EFI_SUCCESS on success
 */
EFI_STATUS
EFIAPI
RtIncrementBootCount(
    VOID
    )
{
    EFI_STATUS Status;
    UINT32 BootCount;

    Status = RtGetBootCount(&BootCount);
    if (EFI_ERROR(Status)) {
        return Status;
    }

    BootCount++;

    return RtSetQuantaVirtVariable(L"BootCount", &BootCount, sizeof(UINT32));
}

/**
 * Convert EFI_TIME to UNIX timestamp (seconds since 1970)
 *
 * @param Time  Pointer to EFI_TIME structure
 *
 * @return UNIX timestamp
 */
UINT64
EFIAPI
RtTimeToUnixTimestamp(
    IN EFI_TIME *Time
    )
{
    UINT64 Timestamp;
    UINT32 Year;
    UINT32 Month;
    UINT32 Day;

    if (Time == NULL) {
        return 0;
    }

    /* Days from year */
    Year = Time->Year;
    Timestamp = 0;
    
    for (UINT32 y = 1970; y < Year; y++) {
        if ((y % 4 == 0 && y % 100 != 0) || (y % 400 == 0)) {
            Timestamp += 366;
        } else {
            Timestamp += 365;
        }
    }

    /* Days from month */
    Month = Time->Month;
    static const UINT32 DaysInMonth[] = {
        0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31
    };

    for (UINT32 m = 1; m < Month; m++) {
        Timestamp += DaysInMonth[m];
        if (m == 2 && ((Year % 4 == 0 && Year % 100 != 0) || (Year % 400 == 0))) {
            Timestamp += 1; /* Leap year */
        }
    }

    /* Days */
    Day = Time->Day;
    Timestamp += Day - 1;

    /* Convert to seconds and add time */
    Timestamp *= 86400;
    Timestamp += Time->Hour * 3600;
    Timestamp += Time->Minute * 60;
    Timestamp += Time->Second;

    return Timestamp;
}

/**
 * Get current UNIX timestamp
 *
 * @return Current UNIX timestamp, or 0 on error
 */
UINT64
EFIAPI
RtGetUnixTimestamp(
    VOID
    )
{
    EFI_STATUS Status;
    EFI_TIME Time;

    Status = RtGetTime(&Time, NULL);
    if (EFI_ERROR(Status)) {
        return 0;
    }

    return RtTimeToUnixTimestamp(&Time);
}

#endif /* QUANTAVIRT_UEFI_BUILD */

/* End of runtime_services.c */
