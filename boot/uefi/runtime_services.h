/* ===========================================================================
 * QuantaVirt Hypervisor - UEFI Runtime Services Header
 * File: boot/uefi/runtime_services.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 */

#ifndef QUANTAVIRT_RUNTIME_SERVICES_H
#define QUANTAVIRT_RUNTIME_SERVICES_H

#include &lt;Uefi.h&gt;

/* ===========================================================================
 * Initialization
 * ===========================================================================
 */

/**
 * Initialize runtime services wrapper
 */
EFI_STATUS
EFIAPI
RuntimeServicesInit(
    VOID
    );

/**
 * Check if runtime services are available
 */
BOOLEAN
EFIAPI
RuntimeServicesAvailable(
    VOID
    );

/* ===========================================================================
 * Time Services
 * ===========================================================================
 */

/**
 * Get current time from RTC
 */
EFI_STATUS
EFIAPI
RtGetTime(
    OUT EFI_TIME                *Time,
    OUT EFI_TIME_CAPABILITIES   *Capabilities OPTIONAL
    );

/**
 * Set current time in RTC
 */
EFI_STATUS
EFIAPI
RtSetTime(
    IN EFI_TIME *Time
    );

/**
 * Get wakeup time alarm settings
 */
EFI_STATUS
EFIAPI
RtGetWakeupTime(
    OUT BOOLEAN     *Enabled,
    OUT BOOLEAN     *Pending,
    OUT EFI_TIME    *Time
    );

/**
 * Set wakeup time alarm
 */
EFI_STATUS
EFIAPI
RtSetWakeupTime(
    IN BOOLEAN      Enable,
    IN EFI_TIME     *Time OPTIONAL
    );

/* ===========================================================================
 * Variable Services
 * ===========================================================================
 */

/**
 * Get UEFI variable
 */
EFI_STATUS
EFIAPI
RtGetVariable(
    IN     CHAR16       *VariableName,
    IN     EFI_GUID     *VendorGuid,
    OUT    UINT32       *Attributes OPTIONAL,
    IN OUT UINTN        *DataSize,
    OUT    VOID         *Data OPTIONAL
    );

/**
 * Set UEFI variable
 */
EFI_STATUS
EFIAPI
RtSetVariable(
    IN CHAR16       *VariableName,
    IN EFI_GUID     *VendorGuid,
    IN UINT32       Attributes,
    IN UINTN        DataSize,
    IN VOID         *Data
    );

/**
 * Get next variable name for enumeration
 */
EFI_STATUS
EFIAPI
RtGetNextVariableName(
    IN OUT UINTN        *VariableNameSize,
    IN OUT CHAR16       *VariableName,
    IN OUT EFI_GUID     *VendorGuid
    );

/**
 * Query variable storage information
 */
EFI_STATUS
EFIAPI
RtQueryVariableInfo(
    IN  UINT32  Attributes,
    OUT UINT64  *MaximumVariableStorageSize,
    OUT UINT64  *RemainingVariableStorageSize,
    OUT UINT64  *MaximumVariableSize
    );

/* ===========================================================================
 * Virtual Memory Services
 * ===========================================================================
 */

/**
 * Set virtual address map for runtime services
 */
EFI_STATUS
EFIAPI
RtSetVirtualAddressMap(
    IN UINTN                    MemoryMapSize,
    IN UINTN                    DescriptorSize,
    IN UINT32                   DescriptorVersion,
    IN EFI_MEMORY_DESCRIPTOR    *VirtualMap
    );

/**
 * Convert pointer from physical to virtual address
 */
EFI_STATUS
EFIAPI
RtConvertPointer(
    IN     UINTN    DebugDisposition,
    IN OUT VOID     **Address
    );

/* ===========================================================================
 * Miscellaneous Services
 * ===========================================================================
 */

/**
 * Reset the system
 */
VOID
EFIAPI
RtResetSystem(
    IN EFI_RESET_TYPE   ResetType,
    IN EFI_STATUS       ResetStatus,
    IN UINTN            DataSize,
    IN VOID             *ResetData OPTIONAL
    );

/**
 * Get next high monotonic count
 */
EFI_STATUS
EFIAPI
RtGetNextHighMonotonicCount(
    OUT UINT32  *HighCount
    );

/**
 * Update capsule (firmware update)
 */
EFI_STATUS
EFIAPI
RtUpdateCapsule(
    IN EFI_CAPSULE_HEADER   **CapsuleHeaderArray,
    IN UINTN                CapsuleCount,
    IN EFI_PHYSICAL_ADDRESS ScatterGatherList OPTIONAL
    );

/**
 * Query capsule capabilities
 */
EFI_STATUS
EFIAPI
RtQueryCapsuleCapabilities(
    IN  EFI_CAPSULE_HEADER  **CapsuleHeaderArray,
    IN  UINTN               CapsuleCount,
    OUT UINT64              *MaximumCapsuleSize,
    OUT EFI_RESET_TYPE      *ResetType
    );

/* ===========================================================================
 * QuantaVirt-Specific Helper Functions
 * ===========================================================================
 */

/**
 * Read QuantaVirt configuration variable
 */
EFI_STATUS
EFIAPI
RtGetQuantaVirtVariable(
    IN     CHAR16   *Name,
    OUT    VOID     *Data,
    IN OUT UINTN    *DataSize
    );

/**
 * Write QuantaVirt configuration variable
 */
EFI_STATUS
EFIAPI
RtSetQuantaVirtVariable(
    IN CHAR16   *Name,
    IN VOID     *Data,
    IN UINTN    DataSize
    );

/**
 * Delete QuantaVirt configuration variable
 */
EFI_STATUS
EFIAPI
RtDeleteQuantaVirtVariable(
    IN CHAR16 *Name
    );

/**
 * Get system boot count
 */
EFI_STATUS
EFIAPI
RtGetBootCount(
    OUT UINT32 *BootCount
    );

/**
 * Increment and save boot count
 */
EFI_STATUS
EFIAPI
RtIncrementBootCount(
    VOID
    );

/**
 * Convert EFI_TIME to UNIX timestamp
 */
UINT64
EFIAPI
RtTimeToUnixTimestamp(
    IN EFI_TIME *Time
    );

/**
 * Get current UNIX timestamp
 */
UINT64
EFIAPI
RtGetUnixTimestamp(
    VOID
    );

#endif /* QUANTAVIRT_RUNTIME_SERVICES_H */
