/* ===========================================================================
 * QuantaVirt Hypervisor - UEFI Secure Boot Support
 * File: boot/uefi/secure_boot.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Secure Boot status checking and integration. Verifies that the system
 * is booting in a secure configuration and provides access to Secure Boot
 * databases for certificate validation.
 * ===========================================================================
 */

#ifdef QUANTAVIRT_UEFI_BUILD

#include <Uefi.h>
#include <Library/UefiLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/DebugLib.h>
#include <Guid/GlobalVariable.h>
#include <Guid/ImageAuthentication.h>

#include "secure_boot.h"

/* ===========================================================================
 * Constants and Definitions
 * ===========================================================================
 */

/* Secure Boot mode values */
#define SECURE_BOOT_MODE_DISABLED       0
#define SECURE_BOOT_MODE_ENABLED        1

/* Setup mode values */
#define SETUP_MODE_USER                 0
#define SETUP_MODE_SETUP                1

/* Deployment mode values */
#define DEPLOYED_MODE_NO                0
#define DEPLOYED_MODE_YES               1

/* Maximum certificate database size (1MB) */
#define MAX_DB_SIZE                     (1024 * 1024)

/* ===========================================================================
 * Global State
 * ===========================================================================
 */

/* Cached Secure Boot status */
static QUANTAVIRT_SECURE_BOOT_STATUS gSecureBootStatus;

/* Status has been queried flag */
static BOOLEAN gStatusQueried = FALSE;

/* ===========================================================================
 * Internal Helper Functions
 * ===========================================================================
 */

/**
 * Read a single-byte UEFI variable
 *
 * @param VariableName  Name of the variable
 * @param VendorGuid    GUID of the variable
 * @param Value         Pointer to receive value
 *
 * @return EFI_SUCCESS on success
 */
static
EFI_STATUS
ReadByteVariable(
    IN  CHAR16      *VariableName,
    IN  EFI_GUID    *VendorGuid,
    OUT UINT8       *Value
    )
{
    EFI_STATUS Status;
    UINTN DataSize;

    DataSize = sizeof(UINT8);
    Status = gRT->GetVariable(
        VariableName,
        VendorGuid,
        NULL,
        &DataSize,
        Value
    );

    return Status;
}

/**
 * Read a variable and allocate buffer for it
 *
 * @param VariableName  Name of the variable
 * @param VendorGuid    GUID of the variable
 * @param Data          Pointer to receive allocated buffer
 * @param DataSize      Pointer to receive data size
 *
 * @return EFI_SUCCESS on success
 */
static
EFI_STATUS
ReadVariableAlloc(
    IN  CHAR16      *VariableName,
    IN  EFI_GUID    *VendorGuid,
    OUT VOID        **Data,
    OUT UINTN       *DataSize
    )
{
    EFI_STATUS Status;
    UINTN Size;
    VOID *Buffer;

    *Data = NULL;
    *DataSize = 0;

    /* First call to get size */
    Size = 0;
    Status = gRT->GetVariable(
        VariableName,
        VendorGuid,
        NULL,
        &Size,
        NULL
    );

    if (Status != EFI_BUFFER_TOO_SMALL) {
        return Status;
    }

    if (Size > MAX_DB_SIZE) {
        return EFI_OUT_OF_RESOURCES;
    }

    /* Allocate buffer */
    Buffer = AllocatePool(Size);
    if (Buffer == NULL) {
        return EFI_OUT_OF_RESOURCES;
    }

    /* Read variable */
    Status = gRT->GetVariable(
        VariableName,
        VendorGuid,
        NULL,
        &Size,
        Buffer
    );

    if (EFI_ERROR(Status)) {
        FreePool(Buffer);
        return Status;
    }

    *Data = Buffer;
    *DataSize = Size;

    return EFI_SUCCESS;
}

/* ===========================================================================
 * Secure Boot Status Functions
 * ===========================================================================
 */

/**
 * Query Secure Boot status from UEFI variables
 *
 * @param Status    Pointer to structure to receive status
 *
 * @return EFI_SUCCESS on success
 */
EFI_STATUS
EFIAPI
SecureBootQueryStatus(
    OUT QUANTAVIRT_SECURE_BOOT_STATUS *Status
    )
{
    EFI_STATUS EfiStatus;
    UINT8 Value;

    if (Status == NULL) {
        return EFI_INVALID_PARAMETER;
    }

    ZeroMem(Status, sizeof(QUANTAVIRT_SECURE_BOOT_STATUS));

    /* Query SecureBoot variable */
    EfiStatus = ReadByteVariable(
        EFI_SECURE_BOOT_MODE_NAME,
        &gEfiGlobalVariableGuid,
        &Value
    );

    if (EfiStatus == EFI_SUCCESS) {
        Status->SecureBootEnabled = (Value == SECURE_BOOT_MODE_ENABLED);
        Status->SecureBootSupported = TRUE;
    } else if (EfiStatus == EFI_NOT_FOUND) {
        Status->SecureBootEnabled = FALSE;
        Status->SecureBootSupported = FALSE;
    } else {
        return EfiStatus;
    }

    /* Query SetupMode variable */
    EfiStatus = ReadByteVariable(
        EFI_SETUP_MODE_NAME,
        &gEfiGlobalVariableGuid,
        &Value
    );

    if (EfiStatus == EFI_SUCCESS) {
        Status->SetupMode = (Value == SETUP_MODE_SETUP);
    } else {
        Status->SetupMode = FALSE;
    }

    /* Query DeployedMode variable (optional, UEFI 2.5+) */
    EfiStatus = ReadByteVariable(
        L"DeployedMode",
        &gEfiGlobalVariableGuid,
        &Value
    );

    if (EfiStatus == EFI_SUCCESS) {
        Status->DeployedMode = (Value == DEPLOYED_MODE_YES);
    } else {
        /* Not supported or not set, assume deployed if Secure Boot enabled */
        Status->DeployedMode = Status->SecureBootEnabled;
    }

    /* Query AuditMode variable (optional) */
    EfiStatus = ReadByteVariable(
        L"AuditMode",
        &gEfiGlobalVariableGuid,
        &Value
    );

    if (EfiStatus == EFI_SUCCESS) {
        Status->AuditMode = (Value != 0);
    } else {
        Status->AuditMode = FALSE;
    }

    /* Check if databases are present */
    UINTN DbSize = 0;
    EfiStatus = gRT->GetVariable(
        EFI_IMAGE_SECURITY_DATABASE,
        &gEfiImageSecurityDatabaseGuid,
        NULL,
        &DbSize,
        NULL
    );
    Status->DbPresent = (EfiStatus == EFI_BUFFER_TOO_SMALL);

    DbSize = 0;
    EfiStatus = gRT->GetVariable(
        EFI_IMAGE_SECURITY_DATABASE1,
        &gEfiImageSecurityDatabaseGuid,
        NULL,
        &DbSize,
        NULL
    );
    Status->DbxPresent = (EfiStatus == EFI_BUFFER_TOO_SMALL);

    DbSize = 0;
    EfiStatus = gRT->GetVariable(
        L"PK",
        &gEfiGlobalVariableGuid,
        NULL,
        &DbSize,
        NULL
    );
    Status->PkPresent = (EfiStatus == EFI_BUFFER_TOO_SMALL);

    DbSize = 0;
    EfiStatus = gRT->GetVariable(
        L"KEK",
        &gEfiGlobalVariableGuid,
        NULL,
        &DbSize,
        NULL
    );
    Status->KekPresent = (EfiStatus == EFI_BUFFER_TOO_SMALL);

    return EFI_SUCCESS;
}

/**
 * Get cached Secure Boot status
 *
 * @return Pointer to cached status structure
 */
QUANTAVIRT_SECURE_BOOT_STATUS *
EFIAPI
SecureBootGetStatus(
    VOID
    )
{
    if (!gStatusQueried) {
        SecureBootQueryStatus(&gSecureBootStatus);
        gStatusQueried = TRUE;
    }

    return &gSecureBootStatus;
}

/**
 * Check if Secure Boot is enabled
 *
 * @return TRUE if Secure Boot is enabled
 */
BOOLEAN
EFIAPI
SecureBootIsEnabled(
    VOID
    )
{
    QUANTAVIRT_SECURE_BOOT_STATUS *Status = SecureBootGetStatus();
    return Status->SecureBootEnabled;
}

/**
 * Check if system is in Setup Mode
 *
 * @return TRUE if in Setup Mode
 */
BOOLEAN
EFIAPI
SecureBootIsSetupMode(
    VOID
    )
{
    QUANTAVIRT_SECURE_BOOT_STATUS *Status = SecureBootGetStatus();
    return Status->SetupMode;
}

/* ===========================================================================
 * Certificate Database Functions
 * ===========================================================================
 */

/**
 * Read Secure Boot certificate database (db)
 *
 * @param Database      Pointer to receive allocated database
 * @param DatabaseSize  Pointer to receive database size
 *
 * @return EFI_SUCCESS on success
 */
EFI_STATUS
EFIAPI
SecureBootGetDb(
    OUT VOID    **Database,
    OUT UINTN   *DatabaseSize
    )
{
    return ReadVariableAlloc(
        EFI_IMAGE_SECURITY_DATABASE,
        &gEfiImageSecurityDatabaseGuid,
        Database,
        DatabaseSize
    );
}

/**
 * Read Secure Boot forbidden database (dbx)
 *
 * @param Database      Pointer to receive allocated database
 * @param DatabaseSize  Pointer to receive database size
 *
 * @return EFI_SUCCESS on success
 */
EFI_STATUS
EFIAPI
SecureBootGetDbx(
    OUT VOID    **Database,
    OUT UINTN   *DatabaseSize
    )
{
    return ReadVariableAlloc(
        EFI_IMAGE_SECURITY_DATABASE1,
        &gEfiImageSecurityDatabaseGuid,
        Database,
        DatabaseSize
    );
}

/**
 * Read Platform Key (PK)
 *
 * @param Key       Pointer to receive allocated key data
 * @param KeySize   Pointer to receive key size
 *
 * @return EFI_SUCCESS on success
 */
EFI_STATUS
EFIAPI
SecureBootGetPk(
    OUT VOID    **Key,
    OUT UINTN   *KeySize
    )
{
    return ReadVariableAlloc(
        L"PK",
        &gEfiGlobalVariableGuid,
        Key,
        KeySize
    );
}

/**
 * Read Key Exchange Keys (KEK)
 *
 * @param Keys      Pointer to receive allocated key data
 * @param KeysSize  Pointer to receive keys size
 *
 * @return EFI_SUCCESS on success
 */
EFI_STATUS
EFIAPI
SecureBootGetKek(
    OUT VOID    **Keys,
    OUT UINTN   *KeysSize
    )
{
    return ReadVariableAlloc(
        L"KEK",
        &gEfiGlobalVariableGuid,
        Keys,
        KeysSize
    );
}

/**
 * Free certificate database memory
 *
 * @param Database  Database pointer to free
 */
VOID
EFIAPI
SecureBootFreeDb(
    IN VOID *Database
    )
{
    if (Database != NULL) {
        FreePool(Database);
    }
}

/* ===========================================================================
 * Certificate Parsing Functions
 * ===========================================================================
 */

/**
 * Parse signature database to count entries
 *
 * @param Database      Pointer to database
 * @param DatabaseSize  Size of database
 * @param Count         Pointer to receive entry count
 *
 * @return EFI_SUCCESS on success
 */
EFI_STATUS
EFIAPI
SecureBootCountDbEntries(
    IN  VOID    *Database,
    IN  UINTN   DatabaseSize,
    OUT UINTN   *Count
    )
{
    EFI_SIGNATURE_LIST *SigList;
    UINTN Offset;
    UINTN EntryCount;

    if (Database == NULL || DatabaseSize == 0 || Count == NULL) {
        return EFI_INVALID_PARAMETER;
    }

    EntryCount = 0;
    Offset = 0;

    while (Offset < DatabaseSize) {
        if (Offset + sizeof(EFI_SIGNATURE_LIST) > DatabaseSize) {
            break;
        }

        SigList = (EFI_SIGNATURE_LIST *)((UINT8 *)Database + Offset);

        if (SigList->SignatureListSize == 0 ||
            SigList->SignatureSize == 0 ||
            SigList->SignatureListSize < sizeof(EFI_SIGNATURE_LIST)) {
            break;
        }

        /* Count signatures in this list */
        UINTN DataSize = SigList->SignatureListSize - 
                         sizeof(EFI_SIGNATURE_LIST) - 
                         SigList->SignatureHeaderSize;
        UINTN NumSigs = DataSize / SigList->SignatureSize;
        EntryCount += NumSigs;

        Offset += SigList->SignatureListSize;
    }

    *Count = EntryCount;
    return EFI_SUCCESS;
}

/**
 * Check if a hash is in the forbidden database (dbx)
 *
 * @param Hash      Hash to check (SHA-256, 32 bytes)
 * @param HashSize  Size of hash
 *
 * @return TRUE if hash is forbidden
 */
BOOLEAN
EFIAPI
SecureBootIsHashForbidden(
    IN UINT8    *Hash,
    IN UINTN    HashSize
    )
{
    EFI_STATUS Status;
    VOID *Dbx;
    UINTN DbxSize;
    EFI_SIGNATURE_LIST *SigList;
    EFI_SIGNATURE_DATA *SigData;
    UINTN Offset;
    BOOLEAN Found;

    if (Hash == NULL || HashSize != 32) {
        return FALSE;
    }

    Status = SecureBootGetDbx(&Dbx, &DbxSize);
    if (EFI_ERROR(Status)) {
        return FALSE;
    }

    Found = FALSE;
    Offset = 0;

    while (Offset < DbxSize && !Found) {
        if (Offset + sizeof(EFI_SIGNATURE_LIST) > DbxSize) {
            break;
        }

        SigList = (EFI_SIGNATURE_LIST *)((UINT8 *)Dbx + Offset);

        if (SigList->SignatureListSize == 0) {
            break;
        }

        /* Check if this is a SHA-256 hash list */
        if (CompareGuid(&SigList->SignatureType, &gEfiCertSha256Guid)) {
            UINTN SigOffset = sizeof(EFI_SIGNATURE_LIST) + 
                              SigList->SignatureHeaderSize;
            UINTN ListEnd = SigList->SignatureListSize;

            while (SigOffset + SigList->SignatureSize <= ListEnd) {
                SigData = (EFI_SIGNATURE_DATA *)((UINT8 *)SigList + SigOffset);

                if (CompareMem(SigData->SignatureData, Hash, 32) == 0) {
                    Found = TRUE;
                    break;
                }

                SigOffset += SigList->SignatureSize;
            }
        }

        Offset += SigList->SignatureListSize;
    }

    SecureBootFreeDb(Dbx);
    return Found;
}

/* ===========================================================================
 * QuantaVirt Secure Boot Policy Functions
 * ===========================================================================
 */

/**
 * Verify that system meets QuantaVirt Secure Boot requirements
 *
 * For maximum security, QuantaVirt requires:
 * - Secure Boot enabled
 * - Not in Setup Mode
 * - Platform Key present
 *
 * @param Strict    If TRUE, fail on any issue
 *
 * @return EFI_SUCCESS if requirements met
 * @return EFI_SECURITY_VIOLATION if requirements not met (strict mode)
 */
EFI_STATUS
EFIAPI
SecureBootVerifyRequirements(
    IN BOOLEAN Strict
    )
{
    QUANTAVIRT_SECURE_BOOT_STATUS *Status;
    EFI_STATUS ReturnStatus;

    Status = SecureBootGetStatus();
    ReturnStatus = EFI_SUCCESS;

    /* Check Secure Boot support */
    if (!Status->SecureBootSupported) {
        DEBUG((DEBUG_WARN, "SecureBoot: Not supported by firmware\n"));
        if (Strict) {
            ReturnStatus = EFI_SECURITY_VIOLATION;
        }
    }

    /* Check Secure Boot enabled */
    if (!Status->SecureBootEnabled) {
        DEBUG((DEBUG_WARN, "SecureBoot: Not enabled\n"));
        if (Strict) {
            ReturnStatus = EFI_SECURITY_VIOLATION;
        }
    }

    /* Check Setup Mode */
    if (Status->SetupMode) {
        DEBUG((DEBUG_WARN, "SecureBoot: System is in Setup Mode\n"));
        if (Strict) {
            ReturnStatus = EFI_SECURITY_VIOLATION;
        }
    }

    /* Check Platform Key */
    if (!Status->PkPresent) {
        DEBUG((DEBUG_WARN, "SecureBoot: Platform Key not enrolled\n"));
        if (Strict) {
            ReturnStatus = EFI_SECURITY_VIOLATION;
        }
    }

    /* Check db database */
    if (!Status->DbPresent) {
        DEBUG((DEBUG_WARN, "SecureBoot: Certificate database (db) not present\n"));
        if (Strict) {
            ReturnStatus = EFI_SECURITY_VIOLATION;
        }
    }

    return ReturnStatus;
}

/**
 * Print Secure Boot status to console
 */
VOID
EFIAPI
SecureBootPrintStatus(
    VOID
    )
{
    QUANTAVIRT_SECURE_BOOT_STATUS *Status;

    Status = SecureBootGetStatus();

    Print(L"Secure Boot Status:\n");
    Print(L"  Supported:     %s\n", Status->SecureBootSupported ? L"Yes" : L"No");
    Print(L"  Enabled:       %s\n", Status->SecureBootEnabled ? L"Yes" : L"No");
    Print(L"  Setup Mode:    %s\n", Status->SetupMode ? L"Yes" : L"No");
    Print(L"  Deployed Mode: %s\n", Status->DeployedMode ? L"Yes" : L"No");
    Print(L"  Audit Mode:    %s\n", Status->AuditMode ? L"Yes" : L"No");
    Print(L"  PK Present:    %s\n", Status->PkPresent ? L"Yes" : L"No");
    Print(L"  KEK Present:   %s\n", Status->KekPresent ? L"Yes" : L"No");
    Print(L"  db Present:    %s\n", Status->DbPresent ? L"Yes" : L"No");
    Print(L"  dbx Present:   %s\n", Status->DbxPresent ? L"Yes" : L"No");
}

/* ===========================================================================
 * Secure Boot Shim Support
 * ===========================================================================
 */

/* Shim lock protocol GUID (if booting via shim) */
static EFI_GUID gShimLockProtocolGuid = {
    0x605dab50, 0xe046, 0x4300,
    { 0xab, 0xb6, 0x3d, 0xd8, 0x10, 0xdd, 0x8b, 0x23 }
};

/**
 * Shim lock protocol structure (simplified)
 */
typedef struct {
    EFI_STATUS (EFIAPI *Verify)(VOID *Buffer, UINT32 Size);
    EFI_STATUS (EFIAPI *Hash)(VOID *Buffer, UINT32 Size, VOID *Context,
                              UINT8 *Hash, UINTN *HashSize);
    EFI_STATUS (EFIAPI *Context)(VOID *Context, UINTN *ContextSize);
} SHIM_LOCK_PROTOCOL;

/**
 * Check if booted via shim
 *
 * @return TRUE if shim lock protocol is present
 */
BOOLEAN
EFIAPI
SecureBootIsShimPresent(
    VOID
    )
{
    EFI_STATUS Status;
    VOID *Protocol;

    Status = gBS->LocateProtocol(
        &gShimLockProtocolGuid,
        NULL,
        &Protocol
    );

    return !EFI_ERROR(Status);
}

/**
 * Verify image via shim (if present)
 *
 * @param ImageBase     Base address of image
 * @param ImageSize     Size of image
 *
 * @return EFI_SUCCESS if verified or shim not present
 */
EFI_STATUS
EFIAPI
SecureBootShimVerify(
    IN VOID     *ImageBase,
    IN UINTN    ImageSize
    )
{
    EFI_STATUS Status;
    SHIM_LOCK_PROTOCOL *ShimLock;

    if (ImageBase == NULL || ImageSize == 0) {
        return EFI_INVALID_PARAMETER;
    }

    Status = gBS->LocateProtocol(
        &gShimLockProtocolGuid,
        NULL,
        (VOID **)&ShimLock
    );

    if (EFI_ERROR(Status)) {
        /* Shim not present, allow boot */
        return EFI_SUCCESS;
    }

    /* Verify via shim */
    return ShimLock->Verify(ImageBase, (UINT32)ImageSize);
}

/* ===========================================================================
 * MOK (Machine Owner Key) Support
 * ===========================================================================
 */

/* MOK variable GUID */
static EFI_GUID gMokVariableGuid = {
    0x605dab50, 0xe046, 0x4300,
    { 0xab, 0xb6, 0x3d, 0xd8, 0x10, 0xdd, 0x8b, 0x23 }
};

/**
 * Check if MOK Secure Boot validation is enabled
 *
 * @return TRUE if MokSBState indicates validation
 */
BOOLEAN
EFIAPI
SecureBootIsMokEnabled(
    VOID
    )
{
    EFI_STATUS Status;
    UINT8 MokSBState;
    UINTN DataSize;

    DataSize = sizeof(UINT8);
    Status = gRT->GetVariable(
        L"MokSBState",
        &gMokVariableGuid,
        NULL,
        &DataSize,
        &MokSBState
    );

    if (EFI_ERROR(Status)) {
        /* Variable not present, assume enabled */
        return TRUE;
    }

    /* 0 = validation enabled, 1 = validation disabled */
    return (MokSBState == 0);
}

#endif /* QUANTAVIRT_UEFI_BUILD */

/* End of secure_boot.c */
