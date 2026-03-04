/* ===========================================================================
 * QuantaVirt Hypervisor - PQC Verification Header
 * File: boot/uefi/pqc_verify.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 */

#ifndef QUANTAVIRT_PQC_VERIFY_H
#define QUANTAVIRT_PQC_VERIFY_H

#include &lt;Uefi.h&gt;

/* ===========================================================================
 * Constants - ML-DSA Parameters (FIPS 204)
 * ===========================================================================
 */

/* ML-DSA Security Levels */
typedef enum {
    MLDSA_44    = 2,    /* Security Level 2 */
    MLDSA_65    = 3,    /* Security Level 3 */
    MLDSA_87    = 5,    /* Security Level 5 */
} MLDSA_SECURITY_LEVEL;

/* ML-DSA-44 (Level 2) parameters */
#define MLDSA44_PUBLIC_KEY_SIZE     1312
#define MLDSA44_SECRET_KEY_SIZE     2560
#define MLDSA44_SIGNATURE_SIZE      2420

/* ML-DSA-65 (Level 3) parameters */
#define MLDSA65_PUBLIC_KEY_SIZE     1952
#define MLDSA65_SECRET_KEY_SIZE     4032
#define MLDSA65_SIGNATURE_SIZE      3309

/* ML-DSA-87 (Level 5) parameters */
#define MLDSA87_PUBLIC_KEY_SIZE     2592
#define MLDSA87_SECRET_KEY_SIZE     4896
#define MLDSA87_SIGNATURE_SIZE      4627

/* Maximum sizes */
#define MLDSA_MAX_PUBLIC_KEY_SIZE   MLDSA87_PUBLIC_KEY_SIZE
#define MLDSA_MAX_SIGNATURE_SIZE    MLDSA87_SIGNATURE_SIZE

/* Hash output sizes */
#define SHA3_512_DIGEST_SIZE        64
#define SHAKE256_BLOCK_SIZE         136

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* Magic number for QuantaVirt signed images */
#define QUANTAVIRT_SIGNED_MAGIC     0x48535651  /* "QVSH" */
#define QUANTAVIRT_SIGNED_VERSION   1

/**
 * QuantaVirt signed image header
 */
#pragma pack(push, 1)
typedef struct {
    UINT32  Magic;                              /* QUANTAVIRT_SIGNED_MAGIC */
    UINT32  Version;                            /* Header version */
    UINT32  HeaderSize;                         /* Size of this header */
    UINT32  ImageSize;                          /* Size of image data */
    UINT64  ImageHash[8];                       /* SHA3-512 hash (64 bytes) */
    UINT8   SecurityLevel;                      /* ML-DSA security level */
    UINT8   Reserved[7];                        /* Alignment padding */
    UINT16  SignatureOffset;                    /* Offset to signature */
    UINT16  SignatureSize;                      /* Size of signature */
    UINT16  PublicKeyOffset;                    /* Offset to public key (0=use embedded) */
    UINT16  PublicKeySize;                      /* Size of public key */
    UINT32  Flags;                              /* Image flags */
    UINT64  Timestamp;                          /* Signing timestamp */
    UINT8   SignerInfo[64];                     /* Signer identification */
} QUANTAVIRT_SIGNED_HEADER;
#pragma pack(pop)

/* Signed image flags */
#define QVSIGN_FLAG_DEBUG           (1 << 0)    /* Debug build */
#define QVSIGN_FLAG_DEVELOPMENT     (1 << 1)    /* Development version */
#define QVSIGN_FLAG_PRERELEASE      (1 << 2)    /* Pre-release version */

/**
 * Verification context
 */
typedef struct {
    BOOLEAN                     Initialized;
    UINT8                       EmbeddedPublicKey[MLDSA_MAX_PUBLIC_KEY_SIZE];
    UINT32                      EmbeddedKeySize;
    MLDSA_SECURITY_LEVEL        EmbeddedKeyLevel;
    BOOLEAN                     EmbeddedKeyPresent;
} QUANTAVIRT_PQC_CONTEXT;

/**
 * Verification result
 */
typedef struct {
    BOOLEAN                     Valid;          /* Signature valid */
    BOOLEAN                     HashValid;      /* Hash matches */
    BOOLEAN                     KeyTrusted;     /* Key is trusted */
    MLDSA_SECURITY_LEVEL        SecurityLevel;  /* Actual security level */
    UINT64                      Timestamp;      /* Signing timestamp */
    CHAR8                       SignerInfo[64]; /* Signer identification */
} QUANTAVIRT_VERIFY_RESULT;

/* ===========================================================================
 * Function Prototypes
 * ===========================================================================
 */

/**
 * Initialize PQC verification subsystem
 *
 * @return EFI_SUCCESS on success
 */
EFI_STATUS
EFIAPI
PqcVerifyInit(
    VOID
    );

/**
 * Verify QuantaVirt hypervisor image
 *
 * @param ImageBase     Base address of signed image
 * @param ImageSize     Total size including signature
 * @param Result        Optional pointer to receive detailed result
 *
 * @return EFI_SUCCESS if verification passes
 */
EFI_STATUS
EFIAPI
PqcVerifyHypervisorImage(
    IN  VOID                        *ImageBase,
    IN  UINTN                       ImageSize,
    OUT QUANTAVIRT_VERIFY_RESULT    *Result OPTIONAL
    );

/**
 * Verify a QuantaVirt module (driver, firmware, etc.)
 *
 * @param ImageBase     Base address of signed image
 * @param ImageSize     Total size including signature
 * @param TrustLevel    Minimum required security level
 * @param Result        Optional pointer to receive detailed result
 *
 * @return EFI_SUCCESS if verification passes
 */
EFI_STATUS
EFIAPI
PqcVerifyModule(
    IN  VOID                        *ImageBase,
    IN  UINTN                       ImageSize,
    IN  MLDSA_SECURITY_LEVEL        TrustLevel,
    OUT QUANTAVIRT_VERIFY_RESULT    *Result OPTIONAL
    );

/**
 * Verify arbitrary data with ML-DSA
 *
 * @param Data              Data to verify
 * @param DataSize          Size of data
 * @param Signature         ML-DSA signature
 * @param SignatureSize     Size of signature
 * @param PublicKey         ML-DSA public key
 * @param PublicKeySize     Size of public key
 * @param SecurityLevel     Security level of key
 *
 * @return EFI_SUCCESS if signature valid
 */
EFI_STATUS
EFIAPI
PqcVerifyData(
    IN  VOID                    *Data,
    IN  UINTN                   DataSize,
    IN  UINT8                   *Signature,
    IN  UINTN                   SignatureSize,
    IN  UINT8                   *PublicKey,
    IN  UINTN                   PublicKeySize,
    IN  MLDSA_SECURITY_LEVEL    SecurityLevel
    );

/**
 * Compute SHA3-512 hash
 *
 * @param Data      Data to hash
 * @param DataSize  Size of data
 * @param Hash      Buffer to receive hash (64 bytes)
 *
 * @return EFI_SUCCESS on success
 */
EFI_STATUS
EFIAPI
PqcComputeSha3_512(
    IN  VOID    *Data,
    IN  UINTN   DataSize,
    OUT UINT8   *Hash
    );

/**
 * Get embedded public key (if present)
 *
 * @param PublicKey     Buffer to receive key
 * @param KeySize       Pointer to receive key size
 * @param Level         Pointer to receive security level
 *
 * @return EFI_SUCCESS if key present
 */
EFI_STATUS
EFIAPI
PqcGetEmbeddedKey(
    OUT UINT8                   *PublicKey,
    OUT UINTN                   *KeySize,
    OUT MLDSA_SECURITY_LEVEL    *Level
    );

/**
 * Check if PQC verification is available
 *
 * @return TRUE if verification can be performed
 */
BOOLEAN
EFIAPI
PqcVerifyAvailable(
    VOID
    );

/**
 * Get security level name string
 *
 * @param Level Security level
 *
 * @return Pointer to name string
 */
CHAR16 *
EFIAPI
PqcGetSecurityLevelName(
    IN MLDSA_SECURITY_LEVEL Level
    );

#endif /* QUANTAVIRT_PQC_VERIFY_H */
