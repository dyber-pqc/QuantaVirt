/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * X25519 (RFC 7748) and Ed25519 (RFC 8032), for the classical half of the
 * hybrid KEM and hybrid signatures. Constant-time field arithmetic in
 * radix 2^16 (the TweetNaCl structure); SHA-512 from the vendored slhdsa-c.
 * Checked against the RFC 7748 and RFC 8032 test vectors in
 * tests/compliance/acvp/test_acvp_kat.c.
 */
#ifndef QUANTAVIRT_PQC_CURVE25519_H
#define QUANTAVIRT_PQC_CURVE25519_H

#include <stddef.h>
#include <stdint.h>

#define QV_X25519_BYTES        32
#define QV_ED25519_SEED_BYTES  32
#define QV_ED25519_PK_BYTES    32
#define QV_ED25519_SIG_BYTES   64

/* out = X25519(scalar, point). Returns -1 (and zeroes out) if the result is
 * all zero, i.e. the peer sent a small-order point (RFC 7748 section 6.1). */
int qv_x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]);

/* pk = X25519(sk, 9). */
void qv_x25519_base(uint8_t pk[32], const uint8_t sk[32]);

/* Ed25519 public key from a 32-byte seed (RFC 8032 section 5.1.5). */
void qv_ed25519_pubkey(uint8_t pk[32], const uint8_t seed[32]);

/* Ed25519 signature (RFC 8032 section 5.1.6), pure (no prehash, no context). */
void qv_ed25519_sign(uint8_t sig[64], const uint8_t *msg, size_t msg_len,
                     const uint8_t seed[32], const uint8_t pk[32]);

/* Returns 0 if sig is a valid Ed25519 signature of msg under pk, else -1.
 * Rejects S >= L (signature malleability) and undecodable points. */
int qv_ed25519_verify(const uint8_t sig[64], const uint8_t *msg, size_t msg_len,
                      const uint8_t pk[32]);

#endif /* QUANTAVIRT_PQC_CURVE25519_H */
