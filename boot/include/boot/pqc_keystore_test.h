/* ===========================================================================
 * QuantaVirt Hypervisor - PQC Keystore End-to-End Tests
 * File: boot/include/boot/pqc_keystore_test.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Tests for PQC key derivation hierarchy, determinism,
 * key separation, and secure memory operations.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_BOOT_PQC_KEYSTORE_TEST_H
#define QUANTAVIRT_BOOT_PQC_KEYSTORE_TEST_H

/**
 * Run all PQC keystore end-to-end tests.
 *
 * Tests:
 *   1. HKDF-SHA3-256 determinism
 *   2. SHAKE256 key derivation
 *   3. VM master key derivation
 *   4. VM key separation (different VMs → different keys)
 *   5. Full VM key set derivation (memory, disk, network, attestation)
 *   6. Key isolation (all sub-keys are unique)
 *   7. Session key derivation from shared secret
 *   8. Per-page and per-sector key derivation
 *   9. Secure zero verification
 *
 * @return Number of failed tests (0 = all passed)
 */
int pqc_keystore_test(void);

#endif /* QUANTAVIRT_BOOT_PQC_KEYSTORE_TEST_H */
