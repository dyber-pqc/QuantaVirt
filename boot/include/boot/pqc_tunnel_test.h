/* ===========================================================================
 * QuantaVirt Hypervisor - PQC Tunnel Boot Tests
 * File: boot/include/boot/pqc_tunnel_test.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Boot-time validation of the PQC-encrypted migration tunnel:
 * ML-KEM handshake, AES-256-GCM encryption, frame construction,
 * key rotation, and statistics.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_BOOT_PQC_TUNNEL_TEST_H
#define QUANTAVIRT_BOOT_PQC_TUNNEL_TEST_H

/**
 * Run all PQC tunnel tests.
 *
 * Tests:
 *   1. Tunnel creation (ML-KEM handshake + key derivation)
 *   2. Tunnel state (is_ready, get_epoch)
 *   3. Send encryption (frame construction + AES-256-GCM)
 *   4. Frame header validation
 *   5. Key rotation (rekey)
 *   6. Send after rekey
 *   7. Statistics tracking
 *   8. Tunnel destruction (secure zeroing)
 *
 * @return Number of failed tests (0 = all passed)
 */
int pqc_tunnel_test(void);

#endif /* QUANTAVIRT_BOOT_PQC_TUNNEL_TEST_H */
