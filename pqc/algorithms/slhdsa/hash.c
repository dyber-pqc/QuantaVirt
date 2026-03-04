/* ===========================================================================
 * QuantaVirt Hypervisor - SLH-DSA Hash Functions
 * File: pqc/algorithms/slhdsa/hash.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Hash function implementations for SLH-DSA (SPHINCS+).
 *
 * Implements both SHAKE-based (default) and SHA2-based variants:
 * - PRF: Pseudorandom function for key generation
 * - PRFmsg: PRF for randomizing message hash
 * - Hmsg: Hash message to digest
 * - F: Single-block tweakable hash (WOTS+ chains)
 * - H: Two-block tweakable hash (tree nodes)
 * - Tl: Multi-block tweakable hash (WOTS+ pk compression)
 * - Tk: Multi-block tweakable hash (FORS root compression)
 *
 * Reference: FIPS 205 - Stateless Hash-Based Digital Signature Standard
 * ===========================================================================
 */

#include "slhdsa.h"
#include "../../crypto/sha3.h"
#include <boot/types.h>

/* ===========================================================================
 * Forward Declarations for SHA2 Variant Functions
 * ===========================================================================
 * These are defined later in this file but called from dispatch functions
 * above their definitions. Forward declarations suppress implicit-declaration
 * warnings.
 */
void slhdsa_prf_sha2(uint8_t *out, const uint8_t *pk_seed,
                     const uint8_t *sk_seed, const slhdsa_addr_t *addr,
                     const slhdsa_params_t *params);
void slhdsa_prf_msg_sha2(uint8_t *out, const uint8_t *sk_prf,
                         const uint8_t *opt_rand, const uint8_t *m, size_t mlen,
                         const slhdsa_params_t *params);
void slhdsa_hash_msg_sha2(uint8_t *out, const uint8_t *r,
                          const uint8_t *pk_seed, const uint8_t *pk_root,
                          const uint8_t *m, size_t mlen,
                          const slhdsa_params_t *params);
void slhdsa_thash_f_sha2(uint8_t *out, const uint8_t *in,
                         const uint8_t *pk_seed, const slhdsa_addr_t *addr,
                         const slhdsa_params_t *params);
void slhdsa_thash_h_sha2(uint8_t *out, const uint8_t *in,
                         const uint8_t *pk_seed, const slhdsa_addr_t *addr,
                         const slhdsa_params_t *params);
void slhdsa_thash_tl_sha2(uint8_t *out, const uint8_t *in, size_t inlen,
                          const uint8_t *pk_seed, const slhdsa_addr_t *addr,
                          const slhdsa_params_t *params);
void slhdsa_thash_tk_sha2(uint8_t *out, const uint8_t *in,
                          const uint8_t *pk_seed, const slhdsa_addr_t *addr,
                          const slhdsa_params_t *params);
void slhdsa_thash_generic_sha2(uint8_t *out, const uint8_t *in, size_t inblocks,
                               const uint8_t *pk_seed, const slhdsa_addr_t *addr,
                               const slhdsa_params_t *params);

/* ===========================================================================
 * SHAKE-Based Hash Functions (Primary Implementation)
 * ===========================================================================
 * SLH-DSA-SHAKE variants use SHAKE256 for all hash operations.
 * The address serves as a tweak for domain separation.
 */

/**
 * PRF: Pseudorandom function for generating secret elements
 * 
 * PRF(pk_seed, sk_seed, addr) = SHAKE256(pk_seed || addr || sk_seed, 8n)
 *
 * Used to generate:
 * - WOTS+ secret key elements
 * - FORS secret values
 *
 * @param out       Output buffer (n bytes)
 * @param pk_seed   Public seed (n bytes)
 * @param sk_seed   Secret seed (n bytes)
 * @param addr      Address for domain separation
 * @param params    Algorithm parameters
 */
void slhdsa_prf(uint8_t *out, const uint8_t *pk_seed,
                const uint8_t *sk_seed, const slhdsa_addr_t *addr,
                const slhdsa_params_t *params)
{
    shake_ctx_t ctx;
    uint32_t n = params->n;
    
    if (params->use_sha2) {
        /* SHA2-based PRF: HMAC-SHA256 or SHA512 based on n */
        slhdsa_prf_sha2(out, pk_seed, sk_seed, addr, params);
        return;
    }
    
    /* SHAKE-based PRF */
    shake256_init(&ctx);
    shake_absorb(&ctx, pk_seed, n);
    shake_absorb(&ctx, addr->bytes, SLHDSA_ADDR_BYTES);
    shake_absorb(&ctx, sk_seed, n);
    shake_finalize(&ctx);
    shake_squeeze(&ctx, out, n);
}

/**
 * PRFmsg: PRF for message randomization
 *
 * PRFmsg(sk_prf, opt_rand, M) = SHAKE256(sk_prf || opt_rand || M, 8n)
 *
 * Generates the randomizer R for the signature, which is used to
 * randomize the message hash for better security.
 *
 * @param out       Output buffer (n bytes)
 * @param sk_prf    PRF key from secret key (n bytes)
 * @param opt_rand  Optional randomness (n bytes, may be pk_seed for deterministic)
 * @param m         Message to sign
 * @param mlen      Message length
 * @param params    Algorithm parameters
 */
void slhdsa_prf_msg(uint8_t *out, const uint8_t *sk_prf,
                    const uint8_t *opt_rand, const uint8_t *m, size_t mlen,
                    const slhdsa_params_t *params)
{
    shake_ctx_t ctx;
    uint32_t n = params->n;
    
    if (params->use_sha2) {
        slhdsa_prf_msg_sha2(out, sk_prf, opt_rand, m, mlen, params);
        return;
    }
    
    /* SHAKE-based PRFmsg */
    shake256_init(&ctx);
    shake_absorb(&ctx, sk_prf, n);
    shake_absorb(&ctx, opt_rand, n);
    shake_absorb(&ctx, m, mlen);
    shake_finalize(&ctx);
    shake_squeeze(&ctx, out, n);
}

/**
 * Hmsg: Hash message to fixed-size digest
 *
 * Hmsg(R, pk_seed, pk_root, M) = SHAKE256(R || pk_seed || pk_root || M, 8m)
 *
 * The digest is used to derive:
 * - FORS message (k*a bits for k trees of height a)
 * - Tree index (h-h/d bits)
 * - Leaf index (h/d bits)
 *
 * @param out       Output buffer (digest_bytes)
 * @param r         Randomizer (n bytes)
 * @param pk_seed   Public seed (n bytes)
 * @param pk_root   Public root (n bytes)
 * @param m         Message
 * @param mlen      Message length
 * @param params    Algorithm parameters
 */
void slhdsa_hash_msg(uint8_t *out, const uint8_t *r,
                     const uint8_t *pk_seed, const uint8_t *pk_root,
                     const uint8_t *m, size_t mlen,
                     const slhdsa_params_t *params)
{
    shake_ctx_t ctx;
    uint32_t n = params->n;
    
    /* Calculate required output length:
     * - FORS message: k * ceil(a / 8) bytes (rounded up for k*a bits)
     * - tree index: ceil((h - h/d) / 8) bytes
     * - leaf index: ceil((h/d) / 8) bytes
     * 
     * For simplicity, output enough bytes to cover all needs:
     * At minimum k*a bits + h bits, safely rounded up
     */
    uint32_t fors_msg_bytes = (params->k * params->a + 7) / 8;
    uint32_t tree_bits = params->h - params->hp;
    uint32_t leaf_bits = params->hp;
    uint32_t idx_bytes = (tree_bits + leaf_bits + 7) / 8;
    uint32_t digest_bytes = fors_msg_bytes + idx_bytes;
    
    /* Ensure we have at least n bytes for safety */
    if (digest_bytes < n) {
        digest_bytes = n;
    }
    
    if (params->use_sha2) {
        slhdsa_hash_msg_sha2(out, r, pk_seed, pk_root, m, mlen, params);
        return;
    }
    
    /* SHAKE-based Hmsg */
    shake256_init(&ctx);
    shake_absorb(&ctx, r, n);
    shake_absorb(&ctx, pk_seed, n);
    shake_absorb(&ctx, pk_root, n);
    shake_absorb(&ctx, m, mlen);
    shake_finalize(&ctx);
    shake_squeeze(&ctx, out, digest_bytes);
}

/**
 * F: Tweakable hash function for single n-byte block
 *
 * F(pk_seed, addr, M) = SHAKE256(pk_seed || addr || M, 8n)
 *
 * Used in WOTS+ chain computation: each step applies F to the previous value.
 *
 * @param out       Output buffer (n bytes)
 * @param in        Input block (n bytes)
 * @param pk_seed   Public seed (n bytes)
 * @param addr      Address for domain separation
 * @param params    Algorithm parameters
 */
void slhdsa_thash_f(uint8_t *out, const uint8_t *in,
                    const uint8_t *pk_seed, const slhdsa_addr_t *addr,
                    const slhdsa_params_t *params)
{
    shake_ctx_t ctx;
    uint32_t n = params->n;
    
    if (params->use_sha2) {
        slhdsa_thash_f_sha2(out, in, pk_seed, addr, params);
        return;
    }
    
    /* SHAKE-based F */
    shake256_init(&ctx);
    shake_absorb(&ctx, pk_seed, n);
    shake_absorb(&ctx, addr->bytes, SLHDSA_ADDR_BYTES);
    shake_absorb(&ctx, in, n);
    shake_finalize(&ctx);
    shake_squeeze(&ctx, out, n);
}

/**
 * H: Tweakable hash function for two n-byte blocks
 *
 * H(pk_seed, addr, M1 || M2) = SHAKE256(pk_seed || addr || M1 || M2, 8n)
 *
 * Used for computing internal tree nodes from two child nodes.
 *
 * @param out       Output buffer (n bytes)
 * @param in        Input (2*n bytes: left || right child)
 * @param pk_seed   Public seed (n bytes)
 * @param addr      Address for domain separation
 * @param params    Algorithm parameters
 */
void slhdsa_thash_h(uint8_t *out, const uint8_t *in,
                    const uint8_t *pk_seed, const slhdsa_addr_t *addr,
                    const slhdsa_params_t *params)
{
    shake_ctx_t ctx;
    uint32_t n = params->n;
    
    if (params->use_sha2) {
        slhdsa_thash_h_sha2(out, in, pk_seed, addr, params);
        return;
    }
    
    /* SHAKE-based H */
    shake256_init(&ctx);
    shake_absorb(&ctx, pk_seed, n);
    shake_absorb(&ctx, addr->bytes, SLHDSA_ADDR_BYTES);
    shake_absorb(&ctx, in, 2 * n);
    shake_finalize(&ctx);
    shake_squeeze(&ctx, out, n);
}

/**
 * Tl: Tweakable hash for WOTS+ public key compression (len blocks)
 *
 * Tl(pk_seed, addr, M) = SHAKE256(pk_seed || addr || M, 8n)
 *
 * Compresses len n-byte public key elements into single n-byte value.
 *
 * @param out       Output buffer (n bytes)
 * @param in        Input (len * n bytes: all WOTS+ pk elements)
 * @param inlen     Input length in bytes
 * @param pk_seed   Public seed (n bytes)
 * @param addr      Address for domain separation
 * @param params    Algorithm parameters
 */
void slhdsa_thash_tl(uint8_t *out, const uint8_t *in, size_t inlen,
                     const uint8_t *pk_seed, const slhdsa_addr_t *addr,
                     const slhdsa_params_t *params)
{
    shake_ctx_t ctx;
    uint32_t n = params->n;
    
    if (params->use_sha2) {
        slhdsa_thash_tl_sha2(out, in, inlen, pk_seed, addr, params);
        return;
    }
    
    /* SHAKE-based Tl */
    shake256_init(&ctx);
    shake_absorb(&ctx, pk_seed, n);
    shake_absorb(&ctx, addr->bytes, SLHDSA_ADDR_BYTES);
    shake_absorb(&ctx, in, inlen);
    shake_finalize(&ctx);
    shake_squeeze(&ctx, out, n);
}

/**
 * Tk: Tweakable hash for FORS root compression (k blocks)
 *
 * Tk(pk_seed, addr, M) = SHAKE256(pk_seed || addr || M, 8n)
 *
 * Compresses k FORS tree roots into single n-byte value.
 *
 * @param out       Output buffer (n bytes)
 * @param in        Input (k * n bytes: all FORS roots)
 * @param pk_seed   Public seed (n bytes)
 * @param addr      Address for domain separation
 * @param params    Algorithm parameters
 */
void slhdsa_thash_tk(uint8_t *out, const uint8_t *in,
                     const uint8_t *pk_seed, const slhdsa_addr_t *addr,
                     const slhdsa_params_t *params)
{
    shake_ctx_t ctx;
    uint32_t n = params->n;
    uint32_t k = params->k;
    
    if (params->use_sha2) {
        slhdsa_thash_tk_sha2(out, in, pk_seed, addr, params);
        return;
    }
    
    /* SHAKE-based Tk */
    shake256_init(&ctx);
    shake_absorb(&ctx, pk_seed, n);
    shake_absorb(&ctx, addr->bytes, SLHDSA_ADDR_BYTES);
    shake_absorb(&ctx, in, k * n);
    shake_finalize(&ctx);
    shake_squeeze(&ctx, out, n);
}

/**
 * Generic tweakable hash dispatcher
 * Routes to F, H, or T based on input length
 */
void slhdsa_thash(uint8_t *out, const uint8_t *in, size_t inblocks,
                  const uint8_t *pk_seed, const slhdsa_addr_t *addr,
                  const slhdsa_params_t *params)
{
    uint32_t n = params->n;
    
    if (inblocks == 1) {
        slhdsa_thash_f(out, in, pk_seed, addr, params);
    } else if (inblocks == 2) {
        slhdsa_thash_h(out, in, pk_seed, addr, params);
    } else {
        /* Generic multi-block hash */
        shake_ctx_t ctx;
        
        if (params->use_sha2) {
            slhdsa_thash_generic_sha2(out, in, inblocks, pk_seed, addr, params);
            return;
        }
        
        shake256_init(&ctx);
        shake_absorb(&ctx, pk_seed, n);
        shake_absorb(&ctx, addr->bytes, SLHDSA_ADDR_BYTES);
        shake_absorb(&ctx, in, inblocks * n);
        shake_finalize(&ctx);
        shake_squeeze(&ctx, out, n);
    }
}

/* ===========================================================================
 * SHA2-Based Hash Functions (Alternate Implementation)
 * ===========================================================================
 * For SLH-DSA-SHA2 variants. Currently use SHAKE as fallback.
 * TODO: Implement proper SHA2-based variants with MGF1-SHA256/SHA512
 */

/* Forward declarations for SHA2 variants - to be implemented */
void slhdsa_prf_sha2(uint8_t *out, const uint8_t *pk_seed,
                     const uint8_t *sk_seed, const slhdsa_addr_t *addr,
                     const slhdsa_params_t *params)
{
    /* TODO: Implement with HMAC-SHA256 or SHA512 based on n */
    /* For now, fall back to SHAKE */
    slhdsa_params_t shake_params = *params;
    shake_params.use_sha2 = 0;
    slhdsa_prf(out, pk_seed, sk_seed, addr, &shake_params);
}

void slhdsa_prf_msg_sha2(uint8_t *out, const uint8_t *sk_prf,
                         const uint8_t *opt_rand, const uint8_t *m, size_t mlen,
                         const slhdsa_params_t *params)
{
    /* TODO: Implement with HMAC-SHA256 or SHA512 */
    slhdsa_params_t shake_params = *params;
    shake_params.use_sha2 = 0;
    slhdsa_prf_msg(out, sk_prf, opt_rand, m, mlen, &shake_params);
}

void slhdsa_hash_msg_sha2(uint8_t *out, const uint8_t *r,
                          const uint8_t *pk_seed, const uint8_t *pk_root,
                          const uint8_t *m, size_t mlen,
                          const slhdsa_params_t *params)
{
    /* TODO: Implement with MGF1-SHA256 or SHA512 */
    slhdsa_params_t shake_params = *params;
    shake_params.use_sha2 = 0;
    slhdsa_hash_msg(out, r, pk_seed, pk_root, m, mlen, &shake_params);
}

void slhdsa_thash_f_sha2(uint8_t *out, const uint8_t *in,
                         const uint8_t *pk_seed, const slhdsa_addr_t *addr,
                         const slhdsa_params_t *params)
{
    /* TODO: Implement with SHA256 */
    slhdsa_params_t shake_params = *params;
    shake_params.use_sha2 = 0;
    slhdsa_thash_f(out, in, pk_seed, addr, &shake_params);
}

void slhdsa_thash_h_sha2(uint8_t *out, const uint8_t *in,
                         const uint8_t *pk_seed, const slhdsa_addr_t *addr,
                         const slhdsa_params_t *params)
{
    /* TODO: Implement with SHA256 */
    slhdsa_params_t shake_params = *params;
    shake_params.use_sha2 = 0;
    slhdsa_thash_h(out, in, pk_seed, addr, &shake_params);
}

void slhdsa_thash_tl_sha2(uint8_t *out, const uint8_t *in, size_t inlen,
                          const uint8_t *pk_seed, const slhdsa_addr_t *addr,
                          const slhdsa_params_t *params)
{
    /* TODO: Implement with SHA256 */
    slhdsa_params_t shake_params = *params;
    shake_params.use_sha2 = 0;
    slhdsa_thash_tl(out, in, inlen, pk_seed, addr, &shake_params);
}

void slhdsa_thash_tk_sha2(uint8_t *out, const uint8_t *in,
                          const uint8_t *pk_seed, const slhdsa_addr_t *addr,
                          const slhdsa_params_t *params)
{
    /* TODO: Implement with SHA256 */
    slhdsa_params_t shake_params = *params;
    shake_params.use_sha2 = 0;
    slhdsa_thash_tk(out, in, pk_seed, addr, &shake_params);
}

void slhdsa_thash_generic_sha2(uint8_t *out, const uint8_t *in, size_t inblocks,
                               const uint8_t *pk_seed, const slhdsa_addr_t *addr,
                               const slhdsa_params_t *params)
{
    /* TODO: Implement with SHA256 */
    slhdsa_params_t shake_params = *params;
    shake_params.use_sha2 = 0;
    slhdsa_thash(out, in, inblocks, pk_seed, addr, &shake_params);
}

/* ===========================================================================
 * Message Digest Parsing
 * ===========================================================================
 * Extract FORS message indices and tree/leaf indices from Hmsg output
 */

/**
 * Parse message digest to extract FORS message
 *
 * The FORS message consists of k values, each of a bits.
 * These values index into k different FORS trees.
 *
 * @param indices   Output array of k indices (each 0 to 2^a - 1)
 * @param digest    Message digest from Hmsg
 * @param params    Algorithm parameters
 */
void slhdsa_parse_fors_message(uint32_t *indices, const uint8_t *digest,
                                const slhdsa_params_t *params)
{
    uint32_t k = params->k;
    uint32_t a = params->a;
    uint32_t bits_left = a;
    uint32_t byte_idx = 0;
    uint32_t bit_idx = 0;
    
    for (uint32_t i = 0; i < k; i++) {
        uint32_t value = 0;
        uint32_t bits_needed = a;
        
        while (bits_needed > 0) {
            uint32_t bits_in_byte = 8 - bit_idx;
            uint32_t bits_to_take = (bits_needed < bits_in_byte) ? bits_needed : bits_in_byte;
            
            /* Extract bits from current byte */
            uint32_t mask = (1u << bits_to_take) - 1;
            uint32_t extracted = (digest[byte_idx] >> (8 - bit_idx - bits_to_take)) & mask;
            
            value = (value << bits_to_take) | extracted;
            
            bit_idx += bits_to_take;
            if (bit_idx >= 8) {
                bit_idx = 0;
                byte_idx++;
            }
            
            bits_needed -= bits_to_take;
        }
        
        indices[i] = value;
    }
}

/**
 * Parse message digest to extract tree and leaf indices
 *
 * After the FORS message, the digest contains:
 * - tree_idx: (h - h/d) bits identifying which tree in the forest
 * - leaf_idx: h/d bits identifying which leaf in the tree
 *
 * @param tree_idx  Output tree index
 * @param leaf_idx  Output leaf index
 * @param digest    Message digest from Hmsg
 * @param params    Algorithm parameters
 */
void slhdsa_parse_tree_indices(uint64_t *tree_idx, uint32_t *leaf_idx,
                                const uint8_t *digest,
                                const slhdsa_params_t *params)
{
    uint32_t k = params->k;
    uint32_t a = params->a;
    uint32_t h = params->h;
    uint32_t hp = params->hp;
    
    /* Skip FORS message bits */
    uint32_t fors_bits = k * a;
    uint32_t tree_bits = h - hp;
    uint32_t leaf_bits = hp;
    
    uint32_t byte_idx = fors_bits / 8;
    uint32_t bit_idx = fors_bits % 8;
    
    /* Extract tree index */
    uint64_t tree = 0;
    uint32_t bits_needed = tree_bits;
    
    while (bits_needed > 0) {
        uint32_t bits_in_byte = 8 - bit_idx;
        uint32_t bits_to_take = (bits_needed < bits_in_byte) ? bits_needed : bits_in_byte;
        
        uint32_t mask = (1u << bits_to_take) - 1;
        uint32_t extracted = (digest[byte_idx] >> (8 - bit_idx - bits_to_take)) & mask;
        
        tree = (tree << bits_to_take) | extracted;
        
        bit_idx += bits_to_take;
        if (bit_idx >= 8) {
            bit_idx = 0;
            byte_idx++;
        }
        
        bits_needed -= bits_to_take;
    }
    
    *tree_idx = tree;
    
    /* Extract leaf index */
    uint32_t leaf = 0;
    bits_needed = leaf_bits;
    
    while (bits_needed > 0) {
        uint32_t bits_in_byte = 8 - bit_idx;
        uint32_t bits_to_take = (bits_needed < bits_in_byte) ? bits_needed : bits_in_byte;
        
        uint32_t mask = (1u << bits_to_take) - 1;
        uint32_t extracted = (digest[byte_idx] >> (8 - bit_idx - bits_to_take)) & mask;
        
        leaf = (leaf << bits_to_take) | extracted;
        
        bit_idx += bits_to_take;
        if (bit_idx >= 8) {
            bit_idx = 0;
            byte_idx++;
        }
        
        bits_needed -= bits_to_take;
    }
    
    *leaf_idx = leaf;
}

/* ===========================================================================
 * Utility Functions
 * ===========================================================================
 */

/**
 * Compute the required digest size for message hashing
 */
uint32_t slhdsa_digest_size(const slhdsa_params_t *params)
{
    uint32_t fors_bits = params->k * params->a;
    uint32_t tree_bits = params->h - params->hp;
    uint32_t leaf_bits = params->hp;
    
    return (fors_bits + tree_bits + leaf_bits + 7) / 8;
}
