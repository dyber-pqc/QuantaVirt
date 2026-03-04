/* ===========================================================================
 * QuantaVirt Hypervisor - SLH-DSA Internal Implementation Header
 * File: pqc/algorithms/slhdsa/slhdsa.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Internal header for SLH-DSA (SPHINCS+) implementation. Contains type
 * definitions, constants, and internal function declarations.
 *
 * This is NOT the public API - see pqc/include/pqc/slhdsa.h for that.
 *
 * SLH-DSA is a stateless hash-based signature scheme based on:
 * - WOTS+ (Winternitz One-Time Signature)
 * - FORS (Forest of Random Subsets)
 * - Hypertree structure
 *
 * Reference: FIPS 205 (Stateless Hash-Based Digital Signature Standard)
 * ===========================================================================
 */

#ifndef QUANTAVIRT_PQC_SLHDSA_INTERNAL_H
#define QUANTAVIRT_PQC_SLHDSA_INTERNAL_H

#include <boot/types.h>

/* ===========================================================================
 * Constants Common to All Variants
 * ===========================================================================
 */

/* WOTS+ parameters */
#define SLHDSA_WOTS_W           16      /* Winternitz parameter */
#define SLHDSA_WOTS_LOGW        4       /* log2(w) */
#define SLHDSA_WOTS_LEN1        64      /* ceil(8n/log2(w)) for n=32 */
#define SLHDSA_WOTS_LEN2        3       /* floor(log2(len1*(w-1))/log2(w)) + 1 */
#define SLHDSA_WOTS_LEN         67      /* len1 + len2 */

/* Address types for domain separation */
#define SLHDSA_ADDR_TYPE_WOTS   0
#define SLHDSA_ADDR_TYPE_WOTSPK 1
#define SLHDSA_ADDR_TYPE_HASHTREE 2
#define SLHDSA_ADDR_TYPE_FORSTREE 3
#define SLHDSA_ADDR_TYPE_FORSPK 4
#define SLHDSA_ADDR_TYPE_WOTSPRF 5
#define SLHDSA_ADDR_TYPE_FORSPRF 6

/* ===========================================================================
 * Variant-Specific Parameters
 * ===========================================================================
 * 
 * Naming convention: SLH-DSA-{hash}-{security}f/s
 * - hash: SHAKE (SHA3-based) or SHA2
 * - security: 128, 192, 256 bits
 * - f: fast (larger signatures, faster signing)
 * - s: small (smaller signatures, slower signing)
 */

/* SLH-DSA-SHAKE-128f */
#define SLHDSA_128F_N           16      /* Security parameter (bytes) */
#define SLHDSA_128F_H           66      /* Total tree height */
#define SLHDSA_128F_D           22      /* Number of subtree layers */
#define SLHDSA_128F_HP          (SLHDSA_128F_H / SLHDSA_128F_D)  /* 3 */
#define SLHDSA_128F_A           6       /* FORS tree height */
#define SLHDSA_128F_K           33      /* FORS trees */
#define SLHDSA_128F_WOTS_LEN    35      /* 2n/logw + 3 */

/* SLH-DSA-SHAKE-128s */
#define SLHDSA_128S_N           16
#define SLHDSA_128S_H           63
#define SLHDSA_128S_D           7
#define SLHDSA_128S_HP          9
#define SLHDSA_128S_A           12
#define SLHDSA_128S_K           14
#define SLHDSA_128S_WOTS_LEN    35

/* SLH-DSA-SHAKE-192f */
#define SLHDSA_192F_N           24
#define SLHDSA_192F_H           66
#define SLHDSA_192F_D           22
#define SLHDSA_192F_HP          3
#define SLHDSA_192F_A           8
#define SLHDSA_192F_K           33
#define SLHDSA_192F_WOTS_LEN    51

/* SLH-DSA-SHAKE-192s */
#define SLHDSA_192S_N           24
#define SLHDSA_192S_H           63
#define SLHDSA_192S_D           7
#define SLHDSA_192S_HP          9
#define SLHDSA_192S_A           14
#define SLHDSA_192S_K           17
#define SLHDSA_192S_WOTS_LEN    51

/* SLH-DSA-SHAKE-256f */
#define SLHDSA_256F_N           32
#define SLHDSA_256F_H           68
#define SLHDSA_256F_D           17
#define SLHDSA_256F_HP          4
#define SLHDSA_256F_A           9
#define SLHDSA_256F_K           35
#define SLHDSA_256F_WOTS_LEN    67

/* SLH-DSA-SHAKE-256s */
#define SLHDSA_256S_N           32
#define SLHDSA_256S_H           64
#define SLHDSA_256S_D           8
#define SLHDSA_256S_HP          8
#define SLHDSA_256S_A           14
#define SLHDSA_256S_K           22
#define SLHDSA_256S_WOTS_LEN    67

/* Maximum values for static allocation */
#define SLHDSA_N_MAX            32
#define SLHDSA_WOTS_LEN_MAX     67
#define SLHDSA_FORS_TREES_MAX   35
#define SLHDSA_FORS_HEIGHT_MAX  14

/* ===========================================================================
 * Derived Sizes
 * ===========================================================================
 */

/* Address size (always 32 bytes) */
#define SLHDSA_ADDR_BYTES       32

/* WOTS signature size = n * len */
#define SLHDSA_WOTS_BYTES(n, len)   ((n) * (len))

/* FORS signature size = k * (a + 1) * n */
#define SLHDSA_FORS_BYTES(n, k, a)  ((k) * ((a) + 1) * (n))

/* ===========================================================================
 * Address Structure
 * ===========================================================================
 * The address is a 32-byte structure used for domain separation.
 * Different fields are set depending on the type of hash being computed.
 */

typedef struct {
    uint8_t bytes[SLHDSA_ADDR_BYTES];
} slhdsa_addr_t;

/* Address field offsets */
#define SLHDSA_OFFSET_LAYER     0
#define SLHDSA_OFFSET_TREE      1
#define SLHDSA_OFFSET_TYPE      9
#define SLHDSA_OFFSET_KEYPAIR   12
#define SLHDSA_OFFSET_CHAIN     17
#define SLHDSA_OFFSET_HASH      21
#define SLHDSA_OFFSET_TREEHASH  17
#define SLHDSA_OFFSET_TREEINDEX 22

/* ===========================================================================
 * Parameter Structure
 * ===========================================================================
 */

typedef struct {
    uint32_t n;             /* Security parameter (hash output size in bytes) */
    uint32_t h;             /* Total tree height */
    uint32_t d;             /* Number of subtree layers */
    uint32_t hp;            /* Height of each subtree (h/d) */
    uint32_t a;             /* FORS tree height */
    uint32_t k;             /* Number of FORS trees */
    uint32_t wots_len;      /* WOTS+ signature length */
    
    /* Derived sizes */
    uint32_t pk_bytes;      /* Public key size */
    uint32_t sk_bytes;      /* Secret key size */
    uint32_t sig_bytes;     /* Signature size */
    
    /* Hash function selection */
    int use_sha2;           /* 0 = SHAKE, 1 = SHA2 */
} slhdsa_params_t;

/* ===========================================================================
 * Function Declarations - Address Handling
 * ===========================================================================
 */

/**
 * Initialize address to zero
 */
void slhdsa_addr_init(slhdsa_addr_t *addr);

/**
 * Copy address
 */
void slhdsa_addr_copy(slhdsa_addr_t *dst, const slhdsa_addr_t *src);

/**
 * Set layer address
 */
void slhdsa_set_layer_addr(slhdsa_addr_t *addr, uint32_t layer);

/**
 * Set tree address (64-bit tree index)
 */
void slhdsa_set_tree_addr(slhdsa_addr_t *addr, uint64_t tree);

/**
 * Set type in address
 */
void slhdsa_set_type(slhdsa_addr_t *addr, uint32_t type);

/**
 * Set keypair address
 */
void slhdsa_set_keypair_addr(slhdsa_addr_t *addr, uint32_t keypair);

/**
 * Set chain address (for WOTS)
 */
void slhdsa_set_chain_addr(slhdsa_addr_t *addr, uint32_t chain);

/**
 * Set hash address (position within chain)
 */
void slhdsa_set_hash_addr(slhdsa_addr_t *addr, uint32_t hash);

/**
 * Set tree height (for tree hashing)
 */
void slhdsa_set_tree_height(slhdsa_addr_t *addr, uint32_t height);

/**
 * Set tree index
 */
void slhdsa_set_tree_index(slhdsa_addr_t *addr, uint32_t index);

/**
 * Get tree index
 */
uint32_t slhdsa_get_tree_index(const slhdsa_addr_t *addr);

/* ===========================================================================
 * Function Declarations - Hash Functions
 * ===========================================================================
 */

/**
 * PRF: Pseudorandom function
 * out = PRF(pk_seed, sk_seed, addr)
 */
void slhdsa_prf(uint8_t *out, const uint8_t *pk_seed,
                const uint8_t *sk_seed, const slhdsa_addr_t *addr,
                const slhdsa_params_t *params);

/**
 * PRFmsg: PRF for randomizing message hash
 */
void slhdsa_prf_msg(uint8_t *out, const uint8_t *sk_prf,
                    const uint8_t *opt_rand, const uint8_t *m, size_t mlen,
                    const slhdsa_params_t *params);

/**
 * Hmsg: Hash message to digest
 */
void slhdsa_hash_msg(uint8_t *out, const uint8_t *r,
                     const uint8_t *pk_seed, const uint8_t *pk_root,
                     const uint8_t *m, size_t mlen,
                     const slhdsa_params_t *params);

/**
 * F: Tweakable hash function (single block)
 */
void slhdsa_thash_f(uint8_t *out, const uint8_t *in,
                    const uint8_t *pk_seed, const slhdsa_addr_t *addr,
                    const slhdsa_params_t *params);

/**
 * H: Tweakable hash function (two blocks)
 */
void slhdsa_thash_h(uint8_t *out, const uint8_t *in,
                    const uint8_t *pk_seed, const slhdsa_addr_t *addr,
                    const slhdsa_params_t *params);

/**
 * Tl: Tweakable hash function (l blocks, for WOTS public key compression)
 */
void slhdsa_thash_tl(uint8_t *out, const uint8_t *in, size_t inlen,
                     const uint8_t *pk_seed, const slhdsa_addr_t *addr,
                     const slhdsa_params_t *params);

/**
 * Tk: Tweakable hash function (k blocks, for FORS)
 */
void slhdsa_thash_tk(uint8_t *out, const uint8_t *in,
                     const uint8_t *pk_seed, const slhdsa_addr_t *addr,
                     const slhdsa_params_t *params);

/* ===========================================================================
 * Function Declarations - WOTS+
 * ===========================================================================
 */

/**
 * Generate WOTS+ public key
 */
void slhdsa_wots_pkgen(uint8_t *pk, const uint8_t *sk_seed,
                       const uint8_t *pk_seed, const slhdsa_addr_t *addr,
                       const slhdsa_params_t *params);

/**
 * Generate WOTS+ signature
 */
void slhdsa_wots_sign(uint8_t *sig, const uint8_t *msg,
                      const uint8_t *sk_seed, const uint8_t *pk_seed,
                      const slhdsa_addr_t *addr, const slhdsa_params_t *params);

/**
 * Compute WOTS+ public key from signature and message
 */
void slhdsa_wots_pk_from_sig(uint8_t *pk, const uint8_t *sig,
                             const uint8_t *msg, const uint8_t *pk_seed,
                             const slhdsa_addr_t *addr,
                             const slhdsa_params_t *params);

/* ===========================================================================
 * Function Declarations - FORS
 * ===========================================================================
 */

/**
 * Generate FORS public key
 */
void slhdsa_fors_pkgen(uint8_t *pk, const uint8_t *sk_seed,
                       const uint8_t *pk_seed, const slhdsa_addr_t *addr,
                       const slhdsa_params_t *params);

/**
 * Generate FORS signature
 */
void slhdsa_fors_sign(uint8_t *sig, const uint8_t *msg,
                      const uint8_t *sk_seed, const uint8_t *pk_seed,
                      const slhdsa_addr_t *addr, const slhdsa_params_t *params);

/**
 * Compute FORS public key from signature and message
 */
void slhdsa_fors_pk_from_sig(uint8_t *pk, const uint8_t *sig,
                             const uint8_t *msg, const uint8_t *pk_seed,
                             const slhdsa_addr_t *addr,
                             const slhdsa_params_t *params);

/* ===========================================================================
 * Function Declarations - Hypertree
 * ===========================================================================
 */

/**
 * Generate hypertree signature (WOTS signatures for all layers)
 */
void slhdsa_ht_sign(uint8_t *sig, const uint8_t *msg, uint64_t tree_idx,
                    uint32_t leaf_idx, const uint8_t *sk_seed,
                    const uint8_t *pk_seed, const slhdsa_params_t *params);

/**
 * Verify hypertree signature
 */
int slhdsa_ht_verify(const uint8_t *sig, const uint8_t *msg,
                     const uint8_t *pk_root, uint64_t tree_idx,
                     uint32_t leaf_idx, const uint8_t *pk_seed,
                     const slhdsa_params_t *params);

/* ===========================================================================
 * Function Declarations - Tree Operations
 * ===========================================================================
 */

/**
 * Compute root of a Merkle tree
 */
void slhdsa_treehash(uint8_t *root, const uint8_t *sk_seed,
                     const uint8_t *pk_seed, uint32_t leaf_idx,
                     uint32_t tree_height, const slhdsa_addr_t *addr,
                     const slhdsa_params_t *params);

/**
 * Compute authentication path
 */
void slhdsa_compute_authpath(uint8_t *authpath, uint8_t *root,
                             const uint8_t *sk_seed, const uint8_t *pk_seed,
                             uint32_t leaf_idx, uint32_t tree_height,
                             const slhdsa_addr_t *addr,
                             const slhdsa_params_t *params);

/* ===========================================================================
 * Function Declarations - Key Generation and Signing
 * ===========================================================================
 */

/**
 * Generate SLH-DSA key pair
 */
int slhdsa_keypair_internal(uint8_t *pk, uint8_t *sk,
                            const uint8_t *seed,
                            const slhdsa_params_t *params);

/**
 * Sign a message
 */
int slhdsa_sign_internal(uint8_t *sig, size_t *siglen,
                         const uint8_t *m, size_t mlen,
                         const uint8_t *sk,
                         const slhdsa_params_t *params);

/**
 * Verify a signature
 */
int slhdsa_verify_internal(const uint8_t *sig, size_t siglen,
                           const uint8_t *m, size_t mlen,
                           const uint8_t *pk,
                           const slhdsa_params_t *params);

/* ===========================================================================
 * Parameter Initialization
 * ===========================================================================
 */

/**
 * Initialize parameters for a specific variant
 */
void slhdsa_params_128f(slhdsa_params_t *params);
void slhdsa_params_128s(slhdsa_params_t *params);
void slhdsa_params_192f(slhdsa_params_t *params);
void slhdsa_params_192s(slhdsa_params_t *params);
void slhdsa_params_256f(slhdsa_params_t *params);
void slhdsa_params_256s(slhdsa_params_t *params);

/* ===========================================================================
 * Function Declarations - Hash Utilities
 * ===========================================================================
 */

/**
 * Parse FORS message into tree indices
 */
void slhdsa_parse_fors_message(uint32_t *indices, const uint8_t *digest,
                                const slhdsa_params_t *params);

/**
 * Parse tree and leaf indices from digest
 */
void slhdsa_parse_tree_indices(uint64_t *tree_idx, uint32_t *leaf_idx,
                                const uint8_t *digest,
                                const slhdsa_params_t *params);

/**
 * Get digest size for a given parameter set
 */
uint32_t slhdsa_digest_size(const slhdsa_params_t *params);

/**
 * Get FORS signature size for a given parameter set
 */
uint32_t slhdsa_fors_sig_bytes(const slhdsa_params_t *params);

#endif /* QUANTAVIRT_PQC_SLHDSA_INTERNAL_H */
