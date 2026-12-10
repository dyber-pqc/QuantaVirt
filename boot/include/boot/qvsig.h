/* ===========================================================================
 * QuantaVirt Hypervisor - Boot Signature Manifest Format (QVSH v4)
 * File: boot/include/boot/qvsig.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Shared by the kernel verifier (boot/common/pqc_boot_verify.c) and the host
 * signer (tools/pqc-sign/sign_kernel.c), so the two cannot drift apart.
 *
 * The signature is a GRUB multiboot2 module:
 *
 *     qvsig_header_t | n_modules x qvsig_module_t
 *                    | n_cmdlines x qvsig_cmdline_t | ML-DSA-65 signature
 *
 * The ML-DSA-65 signature covers every byte before it, so every field is
 * authenticated. It lists:
 *   - the SHA3-512 of the hypervisor image as loaded: .multiboot through
 *     .trampoline, then .rodata, then .data. The kernel hashes it from its
 *     entry code, before anything writes .data,
 *   - the hypervisor command lines it may be booted with (SHA3-512 of each;
 *     one per GRUB menu entry, e.g. "" and "debug"),
 *   - every other boot module in load order: its size, the SHA3-512 of its
 *     bytes, and the SHA3-512 of its GRUB command line,
 *   - a security version, which must be >= the kernel's QV_MIN_SVN.
 * A boot module that is not listed, a command line that is not listed, or
 * any mismatch stops the boot.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_BOOT_QVSIG_H
#define QUANTAVIRT_BOOT_QVSIG_H

#include <stdint.h>

#define QVSIG_MAGIC             0x48535651u     /* 'QVSH' */
/* 4: adds the hypervisor command lines and .data to what is signed.
 * 3: FIPS 204 ML-DSA-65 (PQCA mldsa-native).
 * 2: the former in-house round-3 Dilithium, which FIPS 204 rejects.
 * Only the current version is accepted: an older manifest would let the
 * command line or .data be changed without breaking its signature. */
#define QVSIG_VERSION           4u
#define QVSIG_LEVEL_MLDSA65     65u
#define QVSIG_MAX_MODULES       16u
#define QVSIG_MAX_CMDLINES      8u
#define QVSIG_HASH_BYTES        64u             /* SHA3-512 */
#define QVSIG_MLDSA65_PK_BYTES  1952u
#define QVSIG_MLDSA65_SIG_MAX   3309u

typedef struct __attribute__((packed)) qvsig_header {
    uint32_t magic;             /* QVSIG_MAGIC */
    uint32_t version;           /* QVSIG_VERSION */
    uint32_t header_size;       /* sizeof(header) + n_modules * sizeof(module)
                                 * + n_cmdlines * sizeof(cmdline) */
    uint32_t signature_level;   /* QVSIG_LEVEL_MLDSA65 */
    uint32_t security_version;  /* rollback protection: >= QV_MIN_SVN */
    uint32_t n_modules;         /* module entries, <= QVSIG_MAX_MODULES */
    uint32_t signature_size;    /* bytes of signature after the lists */
    uint32_t flags;             /* reserved, 0 */
    uint32_t n_cmdlines;        /* allowed hypervisor command lines, 1..QVSIG_MAX_CMDLINES */
    uint32_t reserved;          /* 0 */
    uint8_t  hypervisor_hash[QVSIG_HASH_BYTES];
} qvsig_header_t;

typedef struct __attribute__((packed)) qvsig_module {
    uint64_t size;
    uint8_t  hash[QVSIG_HASH_BYTES];          /* SHA3-512 of the module bytes */
    uint8_t  cmdline_hash[QVSIG_HASH_BYTES];  /* SHA3-512 of its command line */
} qvsig_module_t;

/* SHA3-512 of a hypervisor command line exactly as GRUB passes it (the text
 * after the path on the multiboot2 line; "" when there is none). */
typedef struct __attribute__((packed)) qvsig_cmdline {
    uint8_t  hash[QVSIG_HASH_BYTES];
} qvsig_cmdline_t;

#endif /* QUANTAVIRT_BOOT_QVSIG_H */
