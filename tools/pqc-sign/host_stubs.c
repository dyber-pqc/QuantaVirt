/* ===========================================================================
 * QuantaVirt Hypervisor - Host Tool Stubs
 * File: tools/pqc-sign/host_stubs.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Provides stubs for bare-metal functions when compiling PQC code
 * for host tools (keygen, sign-kernel).
 * ===========================================================================
 */

#include <stdio.h>
#include <stdint.h>
#include <stddef.h>

/* qrng_get_bytes — used by mldsa_65_keypair_random() */
int qrng_get_bytes(uint8_t *buf, size_t len)
{
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f) return -1;
    size_t n = fread(buf, 1, len, f);
    fclose(f);
    return (n == len) ? 0 : -1;
}
