/* ===========================================================================
 * QuantaVirt Hypervisor - SLH-DSA Main Implementation
 * File: pqc/algorithms/slhdsa/slhdsa.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Main SLH-DSA (SPHINCS+) implementation for QuantaVirt.
 *
 * SLH-DSA is a stateless hash-based signature scheme standardized in FIPS 205.
 * It provides long-term security based solely on hash function security.
 *
 * Key features:
 * - Stateless: no state management needed (unlike XMSS/LMS)
 * - Conservative security: relies only on hash function properties
 * - Larger signatures than ML-DSA but smaller than other hash-based schemes
 * - Suitable for long-term keys and firmware signing
 *
 * Structure:
 * - FORS: Signs message digest (few-time signature)
 * - Hypertree: Chain of WOTS+ signatures authenticating FORS
 * - WOTS+: One-time signatures within each tree layer
 *
 * Reference: FIPS 205 - Stateless Hash-Based Digital Signature Standard
 * ===========================================================================
 */

#include "slhdsa.h"
#include "../../crypto/sha3.h"
#include <boot/types.h>

/* ===========================================================================
 * Parameter Set Initialization
 * ===========================================================================
 * Six parameter sets are defined in FIPS 205:
 * - SLH-DSA-SHAKE-128f/s (NIST security level 1)
 * - SLH-DSA-SHAKE-192f/s (NIST security level 3)
 * - SLH-DSA-SHAKE-256f/s (NIST security level 5)
 * 
 * f = fast (larger signatures, faster signing)
 * s = small (smaller signatures, slower signing)
 */

/**
 * Initialize SLH-DSA-SHAKE-128f parameters
 * Security level 1, optimized for speed
 */
void slhdsa_params_128f(slhdsa_params_t *params)
{
    params->n = SLHDSA_128F_N;              /* 16 bytes */
    params->h = SLHDSA_128F_H;              /* 66 total height */
    params->d = SLHDSA_128F_D;              /* 22 layers */
    params->hp = SLHDSA_128F_HP;            /* 3 per subtree */
    params->a = SLHDSA_128F_A;              /* 6 FORS height */
    params->k = SLHDSA_128F_K;              /* 33 FORS trees */
    params->wots_len = SLHDSA_128F_WOTS_LEN; /* 35 */
    params->use_sha2 = 0;
    
    /* Derived sizes */
    /* pk = n bytes pk_seed + n bytes pk_root = 2n */
    params->pk_bytes = 2 * params->n;       /* 32 bytes */
    
    /* sk = n bytes sk_seed + n bytes sk_prf + pk = 4n */
    params->sk_bytes = 4 * params->n;       /* 64 bytes */
    
    /* sig = n bytes R + FORS sig + HT sig
     * FORS sig = k * (a + 1) * n = 33 * 7 * 16 = 3696
     * HT sig = d * (hp + wots_len) * n = 22 * (3 + 35) * 16 = 13376
     * Total = 16 + 3696 + 13376 = 17088
     */
    params->sig_bytes = params->n + 
                        params->k * (params->a + 1) * params->n +
                        params->d * (params->hp + params->wots_len) * params->n;
}

/**
 * Initialize SLH-DSA-SHAKE-128s parameters
 * Security level 1, optimized for signature size
 */
void slhdsa_params_128s(slhdsa_params_t *params)
{
    params->n = SLHDSA_128S_N;              /* 16 bytes */
    params->h = SLHDSA_128S_H;              /* 63 total height */
    params->d = SLHDSA_128S_D;              /* 7 layers */
    params->hp = SLHDSA_128S_HP;            /* 9 per subtree */
    params->a = SLHDSA_128S_A;              /* 12 FORS height */
    params->k = SLHDSA_128S_K;              /* 14 FORS trees */
    params->wots_len = SLHDSA_128S_WOTS_LEN; /* 35 */
    params->use_sha2 = 0;
    
    params->pk_bytes = 2 * params->n;       /* 32 bytes */
    params->sk_bytes = 4 * params->n;       /* 64 bytes */
    
    /* sig = 16 + 14*13*16 + 7*(9+35)*16 = 16 + 2912 + 4928 = 7856 */
    params->sig_bytes = params->n +
                        params->k * (params->a + 1) * params->n +
                        params->d * (params->hp + params->wots_len) * params->n;
}

/**
 * Initialize SLH-DSA-SHAKE-192f parameters
 * Security level 3, optimized for speed
 */
void slhdsa_params_192f(slhdsa_params_t *params)
{
    params->n = SLHDSA_192F_N;              /* 24 bytes */
    params->h = SLHDSA_192F_H;              /* 66 total height */
    params->d = SLHDSA_192F_D;              /* 22 layers */
    params->hp = SLHDSA_192F_HP;            /* 3 per subtree */
    params->a = SLHDSA_192F_A;              /* 8 FORS height */
    params->k = SLHDSA_192F_K;              /* 33 FORS trees */
    params->wots_len = SLHDSA_192F_WOTS_LEN; /* 51 */
    params->use_sha2 = 0;
    
    params->pk_bytes = 2 * params->n;       /* 48 bytes */
    params->sk_bytes = 4 * params->n;       /* 96 bytes */
    
    params->sig_bytes = params->n +
                        params->k * (params->a + 1) * params->n +
                        params->d * (params->hp + params->wots_len) * params->n;
}

/**
 * Initialize SLH-DSA-SHAKE-192s parameters
 * Security level 3, optimized for signature size
 */
void slhdsa_params_192s(slhdsa_params_t *params)
{
    params->n = SLHDSA_192S_N;              /* 24 bytes */
    params->h = SLHDSA_192S_H;              /* 63 total height */
    params->d = SLHDSA_192S_D;              /* 7 layers */
    params->hp = SLHDSA_192S_HP;            /* 9 per subtree */
    params->a = SLHDSA_192S_A;              /* 14 FORS height */
    params->k = SLHDSA_192S_K;              /* 17 FORS trees */
    params->wots_len = SLHDSA_192S_WOTS_LEN; /* 51 */
    params->use_sha2 = 0;
    
    params->pk_bytes = 2 * params->n;       /* 48 bytes */
    params->sk_bytes = 4 * params->n;       /* 96 bytes */
    
    params->sig_bytes = params->n +
                        params->k * (params->a + 1) * params->n +
                        params->d * (params->hp + params->wots_len) * params->n;
}

/**
 * Initialize SLH-DSA-SHAKE-256f parameters
 * Security level 5, optimized for speed
 */
void slhdsa_params_256f(slhdsa_params_t *params)
{
    params->n = SLHDSA_256F_N;              /* 32 bytes */
    params->h = SLHDSA_256F_H;              /* 68 total height */
    params->d = SLHDSA_256F_D;              /* 17 layers */
    params->hp = SLHDSA_256F_HP;            /* 4 per subtree */
    params->a = SLHDSA_256F_A;              /* 9 FORS height */
    params->k = SLHDSA_256F_K;              /* 35 FORS trees */
    params->wots_len = SLHDSA_256F_WOTS_LEN; /* 67 */
    params->use_sha2 = 0;
    
    params->pk_bytes = 2 * params->n;       /* 64 bytes */
    params->sk_bytes = 4 * params->n;       /* 128 bytes */
    
    params->sig_bytes = params->n +
                        params->k * (params->a + 1) * params->n +
                        params->d * (params->hp + params->wots_len) * params->n;
}

/**
 * Initialize SLH-DSA-SHAKE-256s parameters
 * Security level 5, optimized for signature size
 */
void slhdsa_params_256s(slhdsa_params_t *params)
{
    params->n = SLHDSA_256S_N;              /* 32 bytes */
    params->h = SLHDSA_256S_H;              /* 64 total height */
    params->d = SLHDSA_256S_D;              /* 8 layers */
    params->hp = SLHDSA_256S_HP;            /* 8 per subtree */
    params->a = SLHDSA_256S_A;              /* 14 FORS height */
    params->k = SLHDSA_256S_K;              /* 22 FORS trees */
    params->wots_len = SLHDSA_256S_WOTS_LEN; /* 67 */
    params->use_sha2 = 0;
    
    params->pk_bytes = 2 * params->n;       /* 64 bytes */
    params->sk_bytes = 4 * params->n;       /* 128 bytes */
    
    params->sig_bytes = params->n +
                        params->k * (params->a + 1) * params->n +
                        params->d * (params->hp + params->wots_len) * params->n;
}

/* ===========================================================================
 * Hypertree Operations
 * ===========================================================================
 */

/**
 * Compute a subtree root and authentication path
 *
 * Each subtree is an XMSS-like structure with WOTS+ leaves.
 *
 * @param root      Output root (n bytes)
 * @param authpath  Output authentication path (hp * n bytes)
 * @param sk_seed   Secret seed
 * @param pk_seed   Public seed
 * @param leaf_idx  Target leaf index in this subtree
 * @param tree_idx  Index of this subtree in the layer
 * @param layer     Layer index (0 = bottom)
 * @param params    Algorithm parameters
 */
static void compute_subtree(uint8_t *root, uint8_t *authpath,
                            const uint8_t *sk_seed, const uint8_t *pk_seed,
                            uint32_t leaf_idx, uint64_t tree_idx,
                            uint32_t layer, const slhdsa_params_t *params)
{
    uint32_t n = params->n;
    uint32_t hp = params->hp;
    uint32_t num_leaves = 1u << hp;
    
    /* Compute all WOTS+ public keys (leaves) */
    uint8_t leaves[SLHDSA_N_MAX * (1 << 9)];  /* Max hp = 9 -> 512 leaves */
    
    slhdsa_addr_t addr;
    slhdsa_addr_init(&addr);
    slhdsa_set_layer_addr(&addr, layer);
    slhdsa_set_tree_addr(&addr, tree_idx);
    
    for (uint32_t i = 0; i < num_leaves; i++) {
        slhdsa_set_keypair_addr(&addr, i);
        slhdsa_wots_pkgen(&leaves[i * n], sk_seed, pk_seed, &addr, params);
    }
    
    /* Build tree level by level, collecting auth path */
    uint8_t *current = leaves;
    uint8_t next_level[SLHDSA_N_MAX * (1 << 8)];
    
    uint32_t level_size = num_leaves;
    uint32_t path_idx = leaf_idx;
    
    for (uint32_t height = 0; height < hp; height++) {
        /* Save auth path node (sibling) */
        uint32_t sibling = path_idx ^ 1;
        for (uint32_t j = 0; j < n; j++) {
            authpath[height * n + j] = current[sibling * n + j];
        }
        
        /* Compute next level */
        uint32_t next_size = level_size / 2;
        slhdsa_addr_t tree_addr;
        slhdsa_addr_init(&tree_addr);
        slhdsa_set_layer_addr(&tree_addr, layer);
        slhdsa_set_tree_addr(&tree_addr, tree_idx);
        slhdsa_set_type(&tree_addr, SLHDSA_ADDR_TYPE_HASHTREE);
        
        for (uint32_t i = 0; i < next_size; i++) {
            slhdsa_set_tree_height(&tree_addr, height + 1);
            slhdsa_set_tree_index(&tree_addr, i);
            
            uint8_t concat[2 * SLHDSA_N_MAX];
            for (uint32_t j = 0; j < n; j++) {
                concat[j] = current[2 * i * n + j];
                concat[n + j] = current[(2 * i + 1) * n + j];
            }
            slhdsa_thash_h(&next_level[i * n], concat, pk_seed, &tree_addr, params);
        }
        
        /* Swap levels */
        for (uint32_t i = 0; i < next_size * n; i++) {
            leaves[i] = next_level[i];
        }
        current = leaves;
        level_size = next_size;
        path_idx = path_idx / 2;
    }
    
    /* Root is the single remaining node */
    for (uint32_t i = 0; i < n; i++) {
        root[i] = current[i];
    }
}

/**
 * Generate hypertree signature
 *
 * Signs a message (FORS public key) through all d layers of the hypertree.
 *
 * @param sig       Output signature (d * (wots_len + hp) * n bytes)
 * @param msg       Message to sign (n bytes, typically FORS pk)
 * @param tree_idx  Starting tree index (from Hmsg)
 * @param leaf_idx  Starting leaf index (from Hmsg)
 * @param sk_seed   Secret seed
 * @param pk_seed   Public seed
 * @param params    Algorithm parameters
 */
void slhdsa_ht_sign(uint8_t *sig, const uint8_t *msg, uint64_t tree_idx,
                    uint32_t leaf_idx, const uint8_t *sk_seed,
                    const uint8_t *pk_seed, const slhdsa_params_t *params)
{
    uint32_t n = params->n;
    uint32_t d = params->d;
    uint32_t hp = params->hp;
    uint32_t wots_len = params->wots_len;
    
    uint8_t current_msg[SLHDSA_N_MAX];
    for (uint32_t i = 0; i < n; i++) {
        current_msg[i] = msg[i];
    }
    
    uint64_t current_tree = tree_idx;
    uint32_t current_leaf = leaf_idx;
    
    uint8_t *sig_ptr = sig;
    
    /* Sign through each layer */
    for (uint32_t layer = 0; layer < d; layer++) {
        /* Set up address */
        slhdsa_addr_t addr;
        slhdsa_addr_init(&addr);
        slhdsa_set_layer_addr(&addr, layer);
        slhdsa_set_tree_addr(&addr, current_tree);
        slhdsa_set_keypair_addr(&addr, current_leaf);
        
        /* Generate WOTS+ signature of current message */
        slhdsa_wots_sign(sig_ptr, current_msg, sk_seed, pk_seed, &addr, params);
        sig_ptr += wots_len * n;
        
        /* Compute subtree root and auth path */
        uint8_t root[SLHDSA_N_MAX];
        compute_subtree(root, sig_ptr, sk_seed, pk_seed,
                        current_leaf, current_tree, layer, params);
        sig_ptr += hp * n;
        
        /* Root becomes message for next layer */
        for (uint32_t i = 0; i < n; i++) {
            current_msg[i] = root[i];
        }
        
        /* Update tree/leaf indices for next layer */
        current_leaf = current_tree & ((1u << hp) - 1);
        current_tree = current_tree >> hp;
    }
}

/**
 * Verify hypertree signature
 *
 * Reconstructs each layer's root and checks against expected value.
 *
 * @param sig       Signature
 * @param msg       Original message (n bytes)
 * @param pk_root   Expected root (from public key)
 * @param tree_idx  Tree index
 * @param leaf_idx  Leaf index
 * @param pk_seed   Public seed
 * @param params    Algorithm parameters
 * @return          0 if valid, non-zero otherwise
 */
int slhdsa_ht_verify(const uint8_t *sig, const uint8_t *msg,
                     const uint8_t *pk_root, uint64_t tree_idx,
                     uint32_t leaf_idx, const uint8_t *pk_seed,
                     const slhdsa_params_t *params)
{
    uint32_t n = params->n;
    uint32_t d = params->d;
    uint32_t hp = params->hp;
    uint32_t wots_len = params->wots_len;
    
    uint8_t current_msg[SLHDSA_N_MAX];
    for (uint32_t i = 0; i < n; i++) {
        current_msg[i] = msg[i];
    }
    
    uint64_t current_tree = tree_idx;
    uint32_t current_leaf = leaf_idx;
    
    const uint8_t *sig_ptr = sig;
    
    /* Verify each layer */
    for (uint32_t layer = 0; layer < d; layer++) {
        /* Set up address */
        slhdsa_addr_t addr;
        slhdsa_addr_init(&addr);
        slhdsa_set_layer_addr(&addr, layer);
        slhdsa_set_tree_addr(&addr, current_tree);
        slhdsa_set_keypair_addr(&addr, current_leaf);
        
        /* Recover WOTS+ public key from signature */
        uint8_t wots_pk[SLHDSA_N_MAX];
        slhdsa_wots_pk_from_sig(wots_pk, sig_ptr, current_msg, pk_seed, &addr, params);
        sig_ptr += wots_len * n;
        
        /* Get authentication path */
        const uint8_t *authpath = sig_ptr;
        sig_ptr += hp * n;
        
        /* Compute root from leaf and auth path */
        uint8_t node[SLHDSA_N_MAX];
        for (uint32_t i = 0; i < n; i++) {
            node[i] = wots_pk[i];
        }
        
        slhdsa_addr_t tree_addr;
        slhdsa_addr_init(&tree_addr);
        slhdsa_set_layer_addr(&tree_addr, layer);
        slhdsa_set_tree_addr(&tree_addr, current_tree);
        slhdsa_set_type(&tree_addr, SLHDSA_ADDR_TYPE_HASHTREE);
        
        uint32_t idx = current_leaf;
        for (uint32_t height = 0; height < hp; height++) {
            slhdsa_set_tree_height(&tree_addr, height + 1);
            slhdsa_set_tree_index(&tree_addr, idx / 2);
            
            uint8_t concat[2 * SLHDSA_N_MAX];
            if (idx & 1) {
                /* node is right child */
                for (uint32_t i = 0; i < n; i++) {
                    concat[i] = authpath[height * n + i];
                    concat[n + i] = node[i];
                }
            } else {
                /* node is left child */
                for (uint32_t i = 0; i < n; i++) {
                    concat[i] = node[i];
                    concat[n + i] = authpath[height * n + i];
                }
            }
            
            slhdsa_thash_h(node, concat, pk_seed, &tree_addr, params);
            idx = idx / 2;
        }
        
        /* Node is now the computed root, use as message for next layer */
        for (uint32_t i = 0; i < n; i++) {
            current_msg[i] = node[i];
        }
        
        /* Update indices for next layer */
        current_leaf = current_tree & ((1u << hp) - 1);
        current_tree = current_tree >> hp;
    }
    
    /* After all layers, current_msg should equal pk_root */
    return secure_compare(current_msg, pk_root, n);
}

/* ===========================================================================
 * Key Generation
 * ===========================================================================
 */

/**
 * Generate SLH-DSA key pair
 *
 * @param pk        Output public key (pk_bytes)
 * @param sk        Output secret key (sk_bytes)
 * @param seed      Random seed (3n bytes: sk_seed || sk_prf || pk_seed)
 * @param params    Algorithm parameters
 * @return          0 on success, negative on error
 */
int slhdsa_keypair_internal(uint8_t *pk, uint8_t *sk,
                            const uint8_t *seed,
                            const slhdsa_params_t *params)
{
    uint32_t n = params->n;
    
    /* Parse seed into components */
    const uint8_t *sk_seed = seed;
    const uint8_t *sk_prf = seed + n;
    const uint8_t *pk_seed = seed + 2 * n;
    
    /* Compute root of the top-level tree */
    slhdsa_addr_t addr;
    slhdsa_addr_init(&addr);
    slhdsa_set_layer_addr(&addr, params->d - 1);
    slhdsa_set_tree_addr(&addr, 0);
    slhdsa_set_keypair_addr(&addr, 0);
    
    /* Compute the root WOTS+ public key (this is a simplification -
     * full implementation would compute entire top tree) */
    uint8_t pk_root[SLHDSA_N_MAX];
    
    /* For the root, we need to compute the complete top subtree */
    uint8_t authpath_dummy[SLHDSA_N_MAX * 9];  /* Max hp */
    compute_subtree(pk_root, authpath_dummy, sk_seed, pk_seed,
                    0, 0, params->d - 1, params);
    
    /* Construct public key: pk_seed || pk_root */
    for (uint32_t i = 0; i < n; i++) {
        pk[i] = pk_seed[i];
        pk[n + i] = pk_root[i];
    }
    
    /* Construct secret key: sk_seed || sk_prf || pk_seed || pk_root */
    for (uint32_t i = 0; i < n; i++) {
        sk[i] = sk_seed[i];
        sk[n + i] = sk_prf[i];
        sk[2 * n + i] = pk_seed[i];
        sk[3 * n + i] = pk_root[i];
    }
    
    return 0;
}

/* ===========================================================================
 * Signing
 * ===========================================================================
 */

/**
 * Sign a message with SLH-DSA
 *
 * @param sig       Output signature
 * @param siglen    Output signature length
 * @param m         Message to sign
 * @param mlen      Message length
 * @param sk        Secret key
 * @param params    Algorithm parameters
 * @return          0 on success, negative on error
 */
int slhdsa_sign_internal(uint8_t *sig, size_t *siglen,
                         const uint8_t *m, size_t mlen,
                         const uint8_t *sk,
                         const slhdsa_params_t *params)
{
    uint32_t n = params->n;
    
    /* Parse secret key */
    const uint8_t *sk_seed = sk;
    const uint8_t *sk_prf = sk + n;
    const uint8_t *pk_seed = sk + 2 * n;
    const uint8_t *pk_root = sk + 3 * n;
    
    uint8_t *sig_ptr = sig;
    
    /* Generate randomizer R = PRFmsg(sk_prf, pk_seed, M) 
     * Using pk_seed as opt_rand for deterministic signing */
    uint8_t R[SLHDSA_N_MAX];
    slhdsa_prf_msg(R, sk_prf, pk_seed, m, mlen, params);
    
    /* Output R as first part of signature */
    for (uint32_t i = 0; i < n; i++) {
        sig_ptr[i] = R[i];
    }
    sig_ptr += n;
    
    /* Compute message digest */
    uint32_t digest_size = slhdsa_digest_size(params);
    uint8_t digest[128];  /* Large enough for any parameter set */
    slhdsa_hash_msg(digest, R, pk_seed, pk_root, m, mlen, params);
    
    /* Parse digest to get FORS indices and tree/leaf indices */
    uint64_t tree_idx;
    uint32_t leaf_idx;
    slhdsa_parse_tree_indices(&tree_idx, &leaf_idx, digest, params);
    
    /* Set up address for FORS */
    slhdsa_addr_t addr;
    slhdsa_addr_init(&addr);
    slhdsa_set_layer_addr(&addr, 0);
    slhdsa_set_tree_addr(&addr, tree_idx);
    slhdsa_set_keypair_addr(&addr, leaf_idx);
    
    /* Generate FORS signature */
    slhdsa_fors_sign(sig_ptr, digest, sk_seed, pk_seed, &addr, params);
    sig_ptr += slhdsa_fors_sig_bytes(params);
    
    /* Compute FORS public key (to be signed by hypertree) */
    uint8_t fors_pk[SLHDSA_N_MAX];
    slhdsa_fors_pk_from_sig(fors_pk, sig_ptr - slhdsa_fors_sig_bytes(params),
                            digest, pk_seed, &addr, params);
    
    /* Generate hypertree signature of FORS public key */
    slhdsa_ht_sign(sig_ptr, fors_pk, tree_idx, leaf_idx, sk_seed, pk_seed, params);
    sig_ptr += params->d * (params->wots_len + params->hp) * n;
    
    *siglen = params->sig_bytes;
    
    return 0;
}

/* ===========================================================================
 * Verification
 * ===========================================================================
 */

/**
 * Verify an SLH-DSA signature
 *
 * @param sig       Signature
 * @param siglen    Signature length
 * @param m         Message
 * @param mlen      Message length
 * @param pk        Public key
 * @param params    Algorithm parameters
 * @return          0 if valid, non-zero otherwise
 */
int slhdsa_verify_internal(const uint8_t *sig, size_t siglen,
                           const uint8_t *m, size_t mlen,
                           const uint8_t *pk,
                           const slhdsa_params_t *params)
{
    uint32_t n = params->n;
    
    /* Check signature length */
    if (siglen != params->sig_bytes) {
        return -1;
    }
    
    /* Parse public key */
    const uint8_t *pk_seed = pk;
    const uint8_t *pk_root = pk + n;
    
    const uint8_t *sig_ptr = sig;
    
    /* Extract R from signature */
    const uint8_t *R = sig_ptr;
    sig_ptr += n;
    
    /* Compute message digest */
    uint8_t digest[128];
    slhdsa_hash_msg(digest, R, pk_seed, pk_root, m, mlen, params);
    
    /* Parse digest for tree/leaf indices */
    uint64_t tree_idx;
    uint32_t leaf_idx;
    slhdsa_parse_tree_indices(&tree_idx, &leaf_idx, digest, params);
    
    /* Set up address */
    slhdsa_addr_t addr;
    slhdsa_addr_init(&addr);
    slhdsa_set_layer_addr(&addr, 0);
    slhdsa_set_tree_addr(&addr, tree_idx);
    slhdsa_set_keypair_addr(&addr, leaf_idx);
    
    /* Recover FORS public key from signature */
    uint8_t fors_pk[SLHDSA_N_MAX];
    slhdsa_fors_pk_from_sig(fors_pk, sig_ptr, digest, pk_seed, &addr, params);
    sig_ptr += slhdsa_fors_sig_bytes(params);
    
    /* Verify hypertree signature */
    return slhdsa_ht_verify(sig_ptr, fors_pk, pk_root, tree_idx, leaf_idx,
                            pk_seed, params);
}

/* ===========================================================================
 * Utility Functions
 * ===========================================================================
 */

/**
 * Get public key size for parameter set
 */
uint32_t slhdsa_pk_bytes(const slhdsa_params_t *params)
{
    return params->pk_bytes;
}

/**
 * Get secret key size for parameter set
 */
uint32_t slhdsa_sk_bytes(const slhdsa_params_t *params)
{
    return params->sk_bytes;
}

/**
 * Get signature size for parameter set
 */
uint32_t slhdsa_sig_bytes(const slhdsa_params_t *params)
{
    return params->sig_bytes;
}

/* ===========================================================================
 * Debug Support
 * ===========================================================================
 */

#ifdef DEBUG_SLHDSA

#include <hypervisor/core/lib/printf.h>

void slhdsa_params_print(const slhdsa_params_t *params, const char *label)
{
    printf("[SLH-DSA] Parameters %s:\n", label);
    printf("  n (security param): %u bytes\n", params->n);
    printf("  h (tree height): %u\n", params->h);
    printf("  d (layers): %u\n", params->d);
    printf("  h' (subtree height): %u\n", params->hp);
    printf("  a (FORS height): %u\n", params->a);
    printf("  k (FORS trees): %u\n", params->k);
    printf("  wots_len: %u\n", params->wots_len);
    printf("  pk size: %u bytes\n", params->pk_bytes);
    printf("  sk size: %u bytes\n", params->sk_bytes);
    printf("  sig size: %u bytes\n", params->sig_bytes);
    printf("  Hash: %s\n", params->use_sha2 ? "SHA2" : "SHAKE");
}

#endif /* DEBUG_SLHDSA */
