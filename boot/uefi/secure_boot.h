/* ===========================================================================
 * QuantaVirt Hypervisor - UEFI Secure Boot Header
 * File: boot/uefi/secure_boot.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 */

#ifndef QUANTAVIRT_SECURE_BOOT_H
#define QUANTAVIRT_SECURE_BOOT_H

#include &lt;Uefi.h&gt;

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/**
 * Secure Boot status structure
 */
typedef struct {
    BOOLEAN     SecureBootSupported;    /* Firmware supports Secure Boot */
    BOOLEAN     SecureBootEnabled;      /* Secure Boot is enabled */
    BOOLEAN     SetupMode;              /* System is in Setup Mode */
    BOOLEAN     DeployedMode;           /* System is in Deployed Mode */
    BOOLEAN     AuditMode;              /* System is in Audit Mode */
    BOOLEAN     PkPresent;              /* Platform Key is enrolled */
    BOOLEAN     KekPresent;             /* Key Exchange Keys enrolled */
    BOOLEAN     DbPresent;              /* Certificate database present */
    BOOLEAN     DbxPresent;             /* Forbidden database present */
} QUANTAVIRT_SECURE_BOOT_STATUS;

/* ===========================================================================
 * Status Functions
 * ===========================================================================
 */

/**
 * Query Secure Boot status from UEFI variables
 */
EFI_STATUS
EFIAPI
SecureBootQueryStatus(
    OUT QUANTAVIRT_SECURE_BOOT_STATUS *Status
    );

/**
 * Get cached Secure Boot status
 */
QUANTAVIRT_SECURE_BOOT_STATUS *
EFIAPI
SecureBootGetStatus(
    VOID
    );

/**
 * Check if Secure Boot is enabled
 */
BOOLEAN
EFIAPI
SecureBootIsEnabled(
    VOID
    );

/**
 * Check if system is in Setup Mode
 */
BOOLEAN
EFIAPI
SecureBootIsSetupMode(
    VOID
    );

/* ===========================================================================
 * Certificate Database Functions
 * ===========================================================================
 */

/**
 * Read Secure Boot certificate database (db)
 */
EFI_STATUS
EFIAPI
SecureBootGetDb(
    OUT VOID    **Database,
    OUT UINTN   *DatabaseSize
    );

/**
 * Read Secure Boot forbidden database (dbx)
 */
EFI_STATUS
EFIAPI
SecureBootGetDbx(
    OUT VOID    **Database,
    OUT UINTN   *DatabaseSize
    );

/**
 * Read Platform Key (PK)
 */
EFI_STATUS
EFIAPI
SecureBootGetPk(
    OUT VOID    **Key,
    OUT UINTN   *KeySize
    );

/**
 * Read Key Exchange Keys (KEK)
 */
EFI_STATUS
EFIAPI
SecureBootGetKek(
    OUT VOID    **Keys,
    OUT UINTN   *KeysSize
    );

/**
 * Free certificate database memory
 */
VOID
EFIAPI
SecureBootFreeDb(
    IN VOID *Database
    );

/* ===========================================================================
 * Certificate Parsing Functions
 * ===========================================================================
 */

/**
 * Parse signature database to count entries
 */
EFI_STATUS
EFIAPI
SecureBootCountDbEntries(
    IN  VOID    *Database,
    IN  UINTN   DatabaseSize,
    OUT UINTN   *Count
    );

/**
 * Check if a hash is in the forbidden database (dbx)
 */
BOOLEAN
EFIAPI
SecureBootIsHashForbidden(
    IN UINT8    *Hash,
    IN UINTN    HashSize
    );

/* ===========================================================================
 * Policy Functions
 * ===========================================================================
 */

/**
 * Verify that system meets QuantaVirt Secure Boot requirements
 */
EFI_STATUS
EFIAPI
SecureBootVerifyRequirements(
    IN BOOLEAN Strict
    );

/**
 * Print Secure Boot status to console
 */
VOID
EFIAPI
SecureBootPrintStatus(
    VOID
    );

/* ===========================================================================
 * Shim Support Functions
 * ===========================================================================
 */

/**
 * Check if booted via shim
 */
BOOLEAN
EFIAPI
SecureBootIsShimPresent(
    VOID
    );

/**
 * Verify image via shim (if present)
 */
EFI_STATUS
EFIAPI
SecureBootShimVerify(
    IN VOID     *ImageBase,
    IN UINTN    ImageSize
    );

/* ===========================================================================
 * MOK Support Functions
 * ===========================================================================
 */

/**
 * Check if MOK Secure Boot validation is enabled
 */
BOOLEAN
EFIAPI
SecureBootIsMokEnabled(
    VOID
    );

#endif /* QUANTAVIRT_SECURE_BOOT_H */
