/* ===========================================================================
 * QuantaVirt Hypervisor - PQC Encrypted VM Migration
 * File: boot/include/boot/pqc_migration.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Demonstrates PQC-encrypted VM state migration using ML-KEM-768 key
 * exchange and AES-256-GCM authenticated encryption.
 *
 * Test flow:
 *   1. Create mock vCPU with known state
 *   2. Serialize vCPU state to flat buffer
 *   3. ML-KEM-768 encaps → shared secret → HKDF → AES-256 key + IV
 *   4. AES-256-GCM encrypt serialized state
 *   5. ML-KEM-768 decaps → recover shared secret → HKDF → AES-256 key + IV
 *   6. AES-256-GCM decrypt + verify tag
 *   7. Deserialize and compare with original state
 * ===========================================================================
 */

#ifndef QUANTAVIRT_BOOT_PQC_MIGRATION_H
#define QUANTAVIRT_BOOT_PQC_MIGRATION_H

/**
 * Run PQC encrypted VM migration round-trip test.
 *
 * Creates a mock vCPU with known register state, serializes it,
 * encrypts with ML-KEM-768 + AES-256-GCM, decrypts, deserializes,
 * and verifies all fields match.
 *
 * @return  0 = PASSED, -1 = FAILED
 */
int pqc_migration_test(void);

#endif /* QUANTAVIRT_BOOT_PQC_MIGRATION_H */
