/* ===========================================================================
 * QuantaVirt Hypervisor - PQC Boot Attestation
 * File: boot/include/boot/boot_attestation.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Generates a signed attestation report after PQC secure boot.
 *
 * Measures boot components into software PCRs (SHA3-256), then signs the
 * full report with an ephemeral ML-DSA-65 keypair. The public key is
 * included in the report — trust is rooted in PQC-verified boot.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_BOOT_BOOT_ATTESTATION_H
#define QUANTAVIRT_BOOT_BOOT_ATTESTATION_H

#include <boot/types.h>

#define ATTEST_NUM_PCRS         8
#define ATTEST_PCR_SIZE         32  /* SHA3-256 digest */

/**
 * Generate and sign a PQC boot attestation report.
 *
 * Measures boot components into software PCRs, signs the report with an
 * ephemeral ML-DSA-65 keypair, and self-verifies the signature.
 *
 * @param kernel_hash   Pointer to 64-byte SHA3-512 kernel hash (from PQC boot verify)
 * @param total_mem     Total memory detected (bytes)
 * @return              0 = success, -1 = error
 */
int boot_attestation_generate(const uint8_t *kernel_hash, uint64_t total_mem);

#endif /* QUANTAVIRT_BOOT_BOOT_ATTESTATION_H */
