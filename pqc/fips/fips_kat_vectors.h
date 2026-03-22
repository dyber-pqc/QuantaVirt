/* ===========================================================================
 * QuantaVirt Hypervisor - FIPS Known Answer Test (KAT) Vectors
 * File: pqc/fips/fips_kat_vectors.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 *
 * Compiled-in test vectors for FIPS 140-3 Power-On Self-Tests.
 * These vectors are from NIST publications and are used to verify
 * that the cryptographic implementations produce correct results.
 */

#ifndef QUANTAVIRT_PQC_FIPS_KAT_VECTORS_H
#define QUANTAVIRT_PQC_FIPS_KAT_VECTORS_H

#include <stdint.h>
#include <stddef.h>

/* ===========================================================================
 * SHA3-256 Test Vector (NIST FIPS 202, Example)
 * Input: "abc" (3 bytes)
 * Expected: 3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532
 * ===========================================================================
 */

static const uint8_t kat_sha3_input[] = { 0x61, 0x62, 0x63 };  /* "abc" */

static const uint8_t kat_sha3_expected[32] = {
    0x3a, 0x98, 0x5d, 0xa7, 0x4f, 0xe2, 0x25, 0xb2,
    0x04, 0x5c, 0x17, 0x2d, 0x6b, 0xd3, 0x90, 0xbd,
    0x85, 0x5f, 0x08, 0x6e, 0x3e, 0x9d, 0x52, 0x5b,
    0x46, 0xbf, 0xe2, 0x45, 0x11, 0x43, 0x15, 0x32
};

/* ===========================================================================
 * ML-DSA-65 Test Message
 * Used for sign/verify round-trip KAT.
 * ===========================================================================
 */

static const uint8_t kat_mldsa_message[] = {
    0x51, 0x75, 0x61, 0x6e, 0x74, 0x61, 0x56, 0x69,  /* "QuantaVi" */
    0x72, 0x74, 0x20, 0x46, 0x49, 0x50, 0x53, 0x20,  /* "rt FIPS " */
    0x31, 0x34, 0x30, 0x2d, 0x33, 0x20, 0x4b, 0x41,  /* "140-3 KA" */
    0x54, 0x20, 0x54, 0x65, 0x73, 0x74                 /* "T Test" */
};

/* ===========================================================================
 * AES-256-GCM Test Vector (NIST SP 800-38D, Test Case 16)
 * Key:       feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308
 * Nonce:     cafebabefacedbaddecaf888
 * Plaintext: d9313225f88406e5a55909c5aff5269a (16 bytes)
 * ===========================================================================
 */

static const uint8_t kat_aes_key[32] = {
    0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c,
    0x6d, 0x6a, 0x8f, 0x94, 0x67, 0x30, 0x83, 0x08,
    0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c,
    0x6d, 0x6a, 0x8f, 0x94, 0x67, 0x30, 0x83, 0x08
};

static const uint8_t kat_aes_nonce[12] = {
    0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad,
    0xde, 0xca, 0xf8, 0x88
};

static const uint8_t kat_aes_plaintext[16] = {
    0xd9, 0x31, 0x32, 0x25, 0xf8, 0x84, 0x06, 0xe5,
    0xa5, 0x59, 0x09, 0xc5, 0xaf, 0xf5, 0x26, 0x9a
};

#endif /* QUANTAVIRT_PQC_FIPS_KAT_VECTORS_H */
