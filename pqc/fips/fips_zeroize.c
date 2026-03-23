/* ===========================================================================
 * QuantaVirt Hypervisor - FIPS 140-3 Secure Zeroization
 * File: pqc/fips/fips_zeroize.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 *
 * Secure zeroization of all key material within the FIPS module boundary.
 *
 * FIPS 140-3 Section 7.6 requires that:
 *   - All plaintext secret and private keys be zeroized when no longer needed.
 *   - Zeroization must use a method that prevents recovery.
 *   - The module must verify that zeroization was successful.
 *
 * Implementation:
 *   - Uses volatile pointer casts to prevent the compiler from optimizing
 *     away the memset.
 *   - Verifies zeroization by re-reading every byte.
 *   - Walks a registry of known key buffer locations.
 */

#include "fips_module.h"

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>

/* ===========================================================================
 * Volatile secure memset -- cannot be optimized away
 * ===========================================================================
 */

static void fips_secure_memset(void *ptr, uint8_t val, size_t len)
{
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    size_t i;

    for (i = 0; i < len; i++)
        p[i] = val;
}

/* ===========================================================================
 * Verify that a buffer contains only the expected value
 * ===========================================================================
 */

static int fips_verify_zeroed(const void *ptr, size_t len)
{
    const volatile uint8_t *p = (const volatile uint8_t *)ptr;
    uint8_t acc = 0;
    size_t i;

    for (i = 0; i < len; i++)
        acc |= p[i];

    return (acc == 0) ? 0 : -1;
}

/* ===========================================================================
 * Key buffer registry
 *
 * Each entry describes a buffer that may hold sensitive key material.
 * The pointers are set by the crypto subsystems during initialization
 * via fips_zeroize_register().  When fips_zeroize() is called (e.g. at
 * module shutdown), every registered buffer is scrubbed and verified.
 * ===========================================================================
 */

#define FIPS_ZEROIZE_MAX_ENTRIES  32

typedef struct {
    void   *ptr;
    size_t  len;
    const char *label;      /* Human-readable name for logging */
} fips_zeroize_entry_t;

static fips_zeroize_entry_t g_zeroize_registry[FIPS_ZEROIZE_MAX_ENTRIES];
static int g_zeroize_count = 0;

/**
 * Register a key buffer for zeroization at shutdown.
 *
 * @param ptr    Pointer to key material
 * @param len    Size of key material in bytes
 * @param label  Descriptive label (e.g. "ML-KEM-768 secret key")
 * @return       0 on success, -1 if registry full
 */
int fips_zeroize_register(void *ptr, size_t len, const char *label)
{
    if (!ptr || len == 0)
        return -1;

    if (g_zeroize_count >= FIPS_ZEROIZE_MAX_ENTRIES) {
        printf("[FIPS-ZERO] Registry full, cannot register '%s'\n",
               label ? label : "(null)");
        return -1;
    }

    g_zeroize_registry[g_zeroize_count].ptr   = ptr;
    g_zeroize_registry[g_zeroize_count].len   = len;
    g_zeroize_registry[g_zeroize_count].label = label;
    g_zeroize_count++;

    return 0;
}

/* ===========================================================================
 * fips_zeroize()
 *
 * Walk all registered key buffers, overwrite with zeros using volatile
 * writes, then verify each one is actually zero.
 * ===========================================================================
 */

int fips_zeroize(void)
{
    int i;
    int failures = 0;

    printf("[FIPS-ZERO] Zeroizing %d registered key buffer(s)\n",
           g_zeroize_count);

    for (i = 0; i < g_zeroize_count; i++) {
        fips_zeroize_entry_t *e = &g_zeroize_registry[i];

        if (!e->ptr || e->len == 0)
            continue;

        /* Step 1: Overwrite with 0xFF (defense-in-depth, covers stuck bits) */
        fips_secure_memset(e->ptr, 0xFF, e->len);

        /* Step 2: Overwrite with 0x00 */
        fips_secure_memset(e->ptr, 0x00, e->len);

        /* Step 3: Verify all bytes are zero */
        if (fips_verify_zeroed(e->ptr, e->len) != 0) {
            printf("[FIPS-ZERO] FAILED to zeroize '%s' (%zu bytes)\n",
                   e->label ? e->label : "(unknown)", e->len);
            failures++;
        }
    }

    /* Clear the registry itself */
    fips_secure_memset(g_zeroize_registry, 0x00, sizeof(g_zeroize_registry));
    g_zeroize_count = 0;

    if (failures > 0) {
        printf("[FIPS-ZERO] Zeroization FAILED: %d buffer(s) not verified\n",
               failures);
        return -1;
    }

    printf("[FIPS-ZERO] All key material zeroized and verified\n");
    return 0;
}
