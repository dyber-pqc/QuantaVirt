/* ===========================================================================
 * QuantaVirt Hypervisor - Post-Quantum Cryptography Interface
 * File: hypervisor/include/quantavirt/pqc.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Initialization interface for the PQC subsystem including the QUAC100
 * accelerator, quantum-resistant key store, and QRNG entropy source.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_PQC_H
#define QUANTAVIRT_PQC_H

#include <quantavirt/types.h>

/* ===========================================================================
 * Function Declarations
 * ===========================================================================
 */

/**
 * pqc_init - Initialize the post-quantum cryptography subsystem
 *
 * Sets up all PQC components: QUAC100 accelerator, QRNG, and key store.
 * Returns 0 on success, negative errno on failure.
 */
int pqc_init(void);

/**
 * quac100_probe - Probe for QUAC100 PQC accelerator on the PCI bus
 *
 * Returns 0 if the device is found, negative errno otherwise.
 */
int quac100_probe(void);

/**
 * quac100_init - Initialize the QUAC100 PQC accelerator
 *
 * Performs device reset, firmware handshake, and ring buffer setup.
 * Returns 0 on success, negative errno on failure.
 */
int quac100_init(void);

/**
 * qrng_init - Initialize the quantum random number generator
 * @hw_available: true if QUAC100 hardware QRNG is present, false for software fallback
 *
 * Returns 0 on success, negative errno on failure.
 */
int qrng_init(bool hw_available);

/**
 * keystore_init - Initialize the PQC key store
 *
 * Sets up secure key storage for ML-KEM and ML-DSA keys.
 * Returns 0 on success, negative errno on failure.
 */
int keystore_init(void);

#endif /* QUANTAVIRT_PQC_H */
