/* ===========================================================================
 * QuantaVirt Hypervisor - PQC Boot Verification
 * File: boot/include/boot/pqc_boot_verify.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * ML-DSA-65 signature verification for PQC secure boot.
 *
 * Called from kernel_main() after heap initialization. Verifies the kernel
 * image signature loaded as a multiboot2 module by GRUB.
 *
 * Returns:
 *   0  = Signature verified (boot is authenticated)
 *  -1  = Signature verification FAILED (boot must halt)
 *  -2  = No signature module found (development/unsigned mode)
 * ===========================================================================
 */

#ifndef QUANTAVIRT_BOOT_PQC_BOOT_VERIFY_H
#define QUANTAVIRT_BOOT_PQC_BOOT_VERIFY_H

#include <boot/types.h>
#include <boot/multiboot2.h>

/**
 * Hash the hypervisor image as loaded (.multiboot .. .trampoline, .rodata,
 * .data). Called once from entry.asm, before any other C code writes .data;
 * pqc_verify_boot() checks this hash against the manifest.
 */
void pqc_boot_measure_image(void);

/**
 * Verify PQC secure boot signature
 *
 * @param info  Multiboot2 info structure (to find signature module)
 * @return      0 = verified, -1 = failed, -2 = no signature (dev mode)
 */
int pqc_verify_boot(multiboot2_info_t *info);

/**
 * Get the kernel hash computed during boot verification.
 *
 * @return  Pointer to 64-byte SHA3-512 hash, or NULL if not available
 */
const uint8_t *pqc_boot_get_kernel_hash(void);

/** True only after pqc_verify_boot() returned 0 on this boot. */
bool pqc_boot_signature_verified(void);

/** True if a boot module is the QVSH signature manifest (skip it when
 *  looking for guest kernels, initrds or disks). */
bool pqc_boot_is_signature_module(const multiboot2_tag_module_t *mod);

#endif /* QUANTAVIRT_BOOT_PQC_BOOT_VERIFY_H */
