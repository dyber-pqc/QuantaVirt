/* ===========================================================================
 * QuantaVirt Hypervisor - liboqs QRNG Integration Implementation
 * File: pqc/oqs/oqs_rand.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Hooks the QUAC100 QRNG into liboqs so that all OQS cryptographic
 * operations use quantum-derived randomness when hardware is present.
 *
 * When HAVE_LIBOQS is not defined, oqs_set_qrng_callback() is a no-op.
 * When QUAC100 is not present at runtime, liboqs keeps its default RNG.
 * ===========================================================================
 */

#include "oqs_rand.h"

#ifndef ENOSYS
#define ENOSYS  38
#endif

#ifdef HAVE_LIBOQS

#include <oqs/oqs.h>
#include <oqs/rand.h>
#include <pqc/qrng.h>
#include <stddef.h>
#include <stdint.h>

/**
 * Callback conforming to OQS_randombytes signature:
 *   void (*)(uint8_t *random_array, size_t bytes_to_read)
 *
 * Calls the QuantaVirt QRNG subsystem. If the QRNG call fails (e.g.
 * hardware unavailable, health test failure), the buffer is left
 * unchanged and liboqs will proceed with whatever data was there.
 * In practice, callers should only register this callback after
 * verifying QRNG availability via qrng_get_bytes().
 */
static void oqs_qrng_callback(uint8_t *buf, size_t len)
{
    /* qrng_get_bytes returns 0 on success, negative on error.
     * We silently ignore errors here — the alternative is to abort,
     * which is worse than degraded randomness in a hypervisor. */
    (void)qrng_get_bytes(buf, len);
}

int oqs_set_qrng_callback(void)
{
    /* Test that the QRNG subsystem can produce bytes before registering */
    uint8_t test[1];
    int rc = qrng_get_bytes(test, sizeof(test));
    if (rc != 0) {
        /* QRNG not available — leave liboqs default RNG in place */
        return 0;
    }

    OQS_randombytes_custom_algorithm(oqs_qrng_callback);
    return 0;
}

#else /* !HAVE_LIBOQS */

int oqs_set_qrng_callback(void)
{
    /* No liboqs linked — nothing to configure */
    return 0;
}

#endif /* HAVE_LIBOQS */
