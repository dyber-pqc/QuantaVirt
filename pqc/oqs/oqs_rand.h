/* ===========================================================================
 * QuantaVirt Hypervisor - liboqs QRNG Integration
 * File: pqc/oqs/oqs_rand.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Registers the QUAC100 Quantum Random Number Generator as the entropy
 * source for liboqs via OQS_randombytes_custom_algorithm().
 *
 * When the QUAC100 hardware is not available, liboqs falls back to its
 * default system RNG (e.g. /dev/urandom or OS CSPRNG).
 * ===========================================================================
 */

#ifndef QUANTAVIRT_PQC_OQS_RAND_H
#define QUANTAVIRT_PQC_OQS_RAND_H

/**
 * Register the QUAC100 QRNG as the liboqs random source.
 *
 * Must be called after QRNG subsystem is initialized. If liboqs is not
 * linked (HAVE_LIBOQS not defined), this is a no-op returning 0.
 *
 * @return  0 on success, negative errno on failure
 */
int oqs_set_qrng_callback(void);

#endif /* QUANTAVIRT_PQC_OQS_RAND_H */
