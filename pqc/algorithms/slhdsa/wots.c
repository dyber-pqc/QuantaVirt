/* ===========================================================================
 * QuantaVirt Hypervisor - SLH-DSA WOTS+ Implementation
 * File: pqc/algorithms/slhdsa/wots.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * WOTS+ (Winternitz One-Time Signature Plus) implementation for SLH-DSA.
 *
 * WOTS+ is a one-time signature scheme that forms the basis of the hypertree.
 * Key features:
 * - Uses hash chains (Winternitz chains) for signature compression
 * - Parameter w=16 means 4-bit chunks, 16 steps per chain
 * - Signatures are position-dependent values in hash chains
 * - Verification completes chains from signature to public key
 *
 * Chain structure (w=16):
 *   sk[i] --F--> ... --F--> sig[i] --F--> ... --F--> pk[i]
 *      ^                        ^                        ^
 *      |                        |                        |
 *   position 0            position msg[i]           position 15
 *
 * Reference: FIPS 205 - Stateless Hash-Based Digital Signature Standard
 * ===========================================================================
 */

#include "slhdsa.h"
#include <boot/types.h>

/* ===========================================================================
 * WOTS+ Parameters
 * ===========================================================================
 * w = 16 (Winternitz parameter)
 * log2(w) = 4 (bits per chain element in message)
 * len1 = ceil(8n / log2(w)) = 2n (message chains)
 * len2 = floor(log2(len1 * (w-1)) / log2(w)) + 1 = 3 (checksum chains)
 * len = len1 + len2 (total chains)
 *
 * For n=16: len1=32, len2=3, len=35
 * For n=24: len1=48, len2=3, len=51
 * For n=32: len1=64, len2=3, len=67
 */

#define WOTS_W          16      /* Winternitz parameter */
#define WOTS_LOGW       4       /* log2(w) */
#define WOTS_CHAIN_LEN  (WOTS_W - 1)  /* Maximum chain steps (0..15) */

/* ===========================================================================
 * Internal Helper Functions
 * ===========================================================================
 */

/**
 * Convert n-byte message to base-w representation
 * 
 * Splits the message into 4-bit chunks (for w=16).
 * Each chunk becomes one element of the base-w representation.
 *
 * @param output    Output array (len1 elements)
 * @param input     Input message (n bytes)
 * @param n         Number of bytes in message
 */
static void base_w(uint32_t *output, const uint8_t *input, uint32_t n)
{
    uint32_t in_idx = 0;
    uint32_t out_idx = 0;
    uint32_t bits = 0;
    uint32_t total = 0;
    
    /* Process input bytes, extracting 4-bit chunks */
    for (in_idx = 0; in_idx < n; in_idx++) {
        /* Each byte provides 2 base-w values (high nibble, low nibble) */
        output[out_idx++] = (input[in_idx] >> 4) & 0x0F;
        output[out_idx++] = input[in_idx] & 0x0F;
    }
}

/**
 * Compute WOTS+ checksum
 *
 * The checksum ensures that any forgery attempt would require computing
 * additional hash chain iterations (which is computationally infeasible).
 *
 * checksum = sum(w - 1 - msg[i]) for all message elements
 *
 * This is then converted to base-w and appended to the message.
 *
 * @param csum_base_w   Output checksum in base-w (len2 elements)
 * @param msg_base_w    Message in base-w (len1 elements)
 * @param params        Algorithm parameters
 */
static void compute_checksum(uint32_t *csum_base_w, const uint32_t *msg_base_w,
                             const slhdsa_params_t *params)
{
    uint32_t len1 = 2 * params->n;  /* len1 = 8n / log2(w) = 8n/4 = 2n */
    uint32_t csum = 0;
    
    /* Compute checksum as sum of (w-1 - msg[i]) */
    for (uint32_t i = 0; i < len1; i++) {
        csum += (WOTS_W - 1) - msg_base_w[i];
    }
    
    /* Shift checksum to fill len2 base-w digits
     * len2 = 3 for all parameter sets, so 12 bits total
     * Shift left by (8 - ((len2 * logw) % 8)) = 8 - ((3*4) % 8) = 8 - 4 = 4
     */
    csum <<= 4;  /* Left-align to 16 bits (3 nibbles + padding) */
    
    /* Convert checksum to base-w (3 elements) */
    csum_base_w[0] = (csum >> 8) & 0x0F;
    csum_base_w[1] = (csum >> 4) & 0x0F;
    csum_base_w[2] = csum & 0x0F;
}

/**
 * Compute WOTS+ chain
 *
 * Iterates the F hash function 'steps' times starting from 'start' position.
 * 
 * chain(X, start, steps) = F(...F(F(X))) (steps iterations)
 *
 * @param out       Output (n bytes)
 * @param in        Input (n bytes)
 * @param start     Starting position in chain
 * @param steps     Number of iterations
 * @param pk_seed   Public seed
 * @param addr      Address (chain and hash fields will be modified)
 * @param params    Algorithm parameters
 */
static void wots_chain(uint8_t *out, const uint8_t *in,
                       uint32_t start, uint32_t steps,
                       const uint8_t *pk_seed, slhdsa_addr_t *addr,
                       const slhdsa_params_t *params)
{
    uint32_t n = params->n;
    
    /* Copy input to output */
    for (uint32_t i = 0; i < n; i++) {
        out[i] = in[i];
    }
    
    /* Apply F function 'steps' times */
    for (uint32_t i = start; i < start + steps; i++) {
        slhdsa_set_hash_addr(addr, i);
        slhdsa_thash_f(out, out, pk_seed, addr, params);
    }
}

/* ===========================================================================
 * WOTS+ Public Key Generation
 * ===========================================================================
 */

/**
 * Generate WOTS+ public key
 *
 * For each chain i:
 *   1. Generate secret key element sk[i] using PRF
 *   2. Compute pk[i] by chaining sk[i] through w-1 iterations
 * Then compress all pk[i] into single value using Tl
 *
 * @param pk        Output public key (n bytes, compressed)
 * @param sk_seed   Secret seed
 * @param pk_seed   Public seed
 * @param addr      Address (must have layer, tree, keypair set)
 * @param params    Algorithm parameters
 */
void slhdsa_wots_pkgen(uint8_t *pk, const uint8_t *sk_seed,
                       const uint8_t *pk_seed, const slhdsa_addr_t *addr,
                       const slhdsa_params_t *params)
{
    uint32_t n = params->n;
    uint32_t len = params->wots_len;
    
    /* Temporary storage for all pk elements before compression */
    uint8_t pk_elements[SLHDSA_WOTS_LEN_MAX * SLHDSA_N_MAX];
    
    /* Working address */
    slhdsa_addr_t wots_addr;
    slhdsa_addr_t prf_addr;
    
    slhdsa_addr_copy(&wots_addr, addr);
    slhdsa_addr_copy(&prf_addr, addr);
    
    /* Generate each chain's public key element */
    for (uint32_t i = 0; i < len; i++) {
        /* Set up PRF address for sk element generation */
        slhdsa_set_type(&prf_addr, SLHDSA_ADDR_TYPE_WOTSPRF);
        slhdsa_set_chain_addr(&prf_addr, i);
        
        /* Generate secret key element */
        uint8_t sk_element[SLHDSA_N_MAX];
        slhdsa_prf(sk_element, pk_seed, sk_seed, &prf_addr, params);
        
        /* Set up chain address */
        slhdsa_set_type(&wots_addr, SLHDSA_ADDR_TYPE_WOTS);
        slhdsa_set_chain_addr(&wots_addr, i);
        
        /* Compute public key element by chaining from 0 to w-1 */
        wots_chain(&pk_elements[i * n], sk_element,
                   0, WOTS_W - 1, pk_seed, &wots_addr, params);
    }
    
    /* Compress all public key elements into single value */
    slhdsa_addr_copy(&wots_addr, addr);
    slhdsa_set_type(&wots_addr, SLHDSA_ADDR_TYPE_WOTSPK);
    slhdsa_thash_tl(pk, pk_elements, len * n, pk_seed, &wots_addr, params);
}

/* ===========================================================================
 * WOTS+ Signing
 * ===========================================================================
 */

/**
 * Generate WOTS+ signature
 *
 * The message is converted to base-w, checksum is computed and appended.
 * For each chain i, the signature element is computed by:
 *   sig[i] = chain(sk[i], 0, msg_base_w[i])
 *
 * @param sig       Output signature (len * n bytes)
 * @param msg       Message to sign (n bytes, typically a hash)
 * @param sk_seed   Secret seed
 * @param pk_seed   Public seed
 * @param addr      Address (must have layer, tree, keypair set)
 * @param params    Algorithm parameters
 */
void slhdsa_wots_sign(uint8_t *sig, const uint8_t *msg,
                      const uint8_t *sk_seed, const uint8_t *pk_seed,
                      const slhdsa_addr_t *addr, const slhdsa_params_t *params)
{
    uint32_t n = params->n;
    uint32_t len = params->wots_len;
    uint32_t len1 = 2 * n;  /* Message chains */
    
    /* Convert message to base-w and compute checksum */
    uint32_t msg_base_w[SLHDSA_WOTS_LEN_MAX];
    uint32_t csum_base_w[4];  /* len2 = 3, but allocate 4 for safety */
    
    base_w(msg_base_w, msg, n);
    compute_checksum(csum_base_w, msg_base_w, params);
    
    /* Append checksum to message */
    for (uint32_t i = 0; i < 3; i++) {  /* len2 = 3 */
        msg_base_w[len1 + i] = csum_base_w[i];
    }
    
    /* Working addresses */
    slhdsa_addr_t wots_addr;
    slhdsa_addr_t prf_addr;
    
    slhdsa_addr_copy(&wots_addr, addr);
    slhdsa_addr_copy(&prf_addr, addr);
    
    /* Generate each signature element */
    for (uint32_t i = 0; i < len; i++) {
        /* Generate secret key element */
        slhdsa_set_type(&prf_addr, SLHDSA_ADDR_TYPE_WOTSPRF);
        slhdsa_set_chain_addr(&prf_addr, i);
        
        uint8_t sk_element[SLHDSA_N_MAX];
        slhdsa_prf(sk_element, pk_seed, sk_seed, &prf_addr, params);
        
        /* Chain from 0 to msg_base_w[i] */
        slhdsa_set_type(&wots_addr, SLHDSA_ADDR_TYPE_WOTS);
        slhdsa_set_chain_addr(&wots_addr, i);
        
        wots_chain(&sig[i * n], sk_element,
                   0, msg_base_w[i], pk_seed, &wots_addr, params);
    }
}

/* ===========================================================================
 * WOTS+ Public Key Recovery (Verification)
 * ===========================================================================
 */

/**
 * Compute WOTS+ public key from signature and message
 *
 * For verification, we complete each chain from the signature position
 * to the end (position w-1), then compress to get the public key.
 *
 * For each chain i:
 *   pk[i] = chain(sig[i], msg_base_w[i], w-1 - msg_base_w[i])
 *
 * If the recovered public key matches the expected one, signature is valid.
 *
 * @param pk        Output recovered public key (n bytes)
 * @param sig       Signature (len * n bytes)
 * @param msg       Message (n bytes)
 * @param pk_seed   Public seed
 * @param addr      Address (must have layer, tree, keypair set)
 * @param params    Algorithm parameters
 */
void slhdsa_wots_pk_from_sig(uint8_t *pk, const uint8_t *sig,
                             const uint8_t *msg, const uint8_t *pk_seed,
                             const slhdsa_addr_t *addr,
                             const slhdsa_params_t *params)
{
    uint32_t n = params->n;
    uint32_t len = params->wots_len;
    uint32_t len1 = 2 * n;
    
    /* Convert message to base-w and compute checksum */
    uint32_t msg_base_w[SLHDSA_WOTS_LEN_MAX];
    uint32_t csum_base_w[4];
    
    base_w(msg_base_w, msg, n);
    compute_checksum(csum_base_w, msg_base_w, params);
    
    /* Append checksum */
    for (uint32_t i = 0; i < 3; i++) {
        msg_base_w[len1 + i] = csum_base_w[i];
    }
    
    /* Temporary storage for all pk elements */
    uint8_t pk_elements[SLHDSA_WOTS_LEN_MAX * SLHDSA_N_MAX];
    
    /* Working address */
    slhdsa_addr_t wots_addr;
    slhdsa_addr_copy(&wots_addr, addr);
    slhdsa_set_type(&wots_addr, SLHDSA_ADDR_TYPE_WOTS);
    
    /* Complete each chain from signature to public key */
    for (uint32_t i = 0; i < len; i++) {
        slhdsa_set_chain_addr(&wots_addr, i);
        
        /* Chain from msg_base_w[i] to w-1 */
        uint32_t start = msg_base_w[i];
        uint32_t steps = (WOTS_W - 1) - start;
        
        wots_chain(&pk_elements[i * n], &sig[i * n],
                   start, steps, pk_seed, &wots_addr, params);
    }
    
    /* Compress to get public key */
    slhdsa_addr_copy(&wots_addr, addr);
    slhdsa_set_type(&wots_addr, SLHDSA_ADDR_TYPE_WOTSPK);
    slhdsa_thash_tl(pk, pk_elements, len * n, pk_seed, &wots_addr, params);
}

/* ===========================================================================
 * WOTS+ Signature Size Calculation
 * ===========================================================================
 */

/**
 * Get WOTS+ signature size in bytes
 */
uint32_t slhdsa_wots_sig_bytes(const slhdsa_params_t *params)
{
    return params->wots_len * params->n;
}

/* ===========================================================================
 * Debug Support
 * ===========================================================================
 */

#ifdef DEBUG_SLHDSA

#include <hypervisor/core/lib/printf.h>

/**
 * Print WOTS+ signature for debugging
 */
void slhdsa_wots_sig_print(const uint8_t *sig, const slhdsa_params_t *params,
                           const char *label)
{
    uint32_t n = params->n;
    uint32_t len = params->wots_len;
    
    printf("[SLH-DSA] WOTS+ Signature %s:\n", label);
    printf("  Length: %u chains x %u bytes = %u bytes total\n",
           len, n, len * n);
    
    for (uint32_t i = 0; i < len && i < 5; i++) {  /* Show first 5 chains */
        printf("  Chain %u: ", i);
        for (uint32_t j = 0; j < n && j < 8; j++) {
            printf("%02x", sig[i * n + j]);
        }
        if (n > 8) printf("...");
        printf("\n");
    }
    if (len > 5) {
        printf("  ... (%u more chains)\n", len - 5);
    }
}

/**
 * Print base-w representation for debugging
 */
void slhdsa_base_w_print(const uint32_t *base_w, uint32_t len,
                         const char *label)
{
    printf("[SLH-DSA] Base-w %s: ", label);
    for (uint32_t i = 0; i < len && i < 16; i++) {
        printf("%x", base_w[i]);
    }
    if (len > 16) printf("...");
    printf(" (%u elements)\n", len);
}

#endif /* DEBUG_SLHDSA */
