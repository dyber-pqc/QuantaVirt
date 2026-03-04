/* ===========================================================================
 * QuantaVirt Hypervisor - SLH-DSA FORS Implementation
 * File: pqc/algorithms/slhdsa/fors.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * FORS (Forest of Random Subsets) implementation for SLH-DSA.
 *
 * FORS is a few-time signature scheme used to sign the message digest.
 * It provides a compact way to sign k*a bits of message data.
 *
 * Structure:
 * - k independent binary trees, each of height a
 * - Each tree has 2^a leaves
 * - Message digest selects one leaf from each tree
 * - Signature reveals leaf value and authentication path
 *
 * The FORS public key is the compression of all k tree roots.
 *
 * Reference: FIPS 205 - Stateless Hash-Based Digital Signature Standard
 * ===========================================================================
 */

#include "slhdsa.h"
#include <boot/types.h>

/* ===========================================================================
 * FORS Constants
 * ===========================================================================
 * k = number of trees (varies by parameter set: 14-35)
 * a = tree height (varies: 6-14)
 * 2^a = leaves per tree
 *
 * FORS signature size = k * (a + 1) * n bytes
 *   = k leaves (each n bytes) + k authentication paths (a nodes each, n bytes per node)
 */

/* ===========================================================================
 * Internal Helper Functions
 * ===========================================================================
 */

/**
 * Generate FORS secret value (leaf)
 *
 * sk = PRF(pk_seed, sk_seed, addr)
 *
 * @param sk        Output secret value (n bytes)
 * @param sk_seed   Secret seed
 * @param pk_seed   Public seed
 * @param addr      Address with FORSPRF type and leaf index
 * @param params    Algorithm parameters
 */
static void fors_gen_sk(uint8_t *sk, const uint8_t *sk_seed,
                        const uint8_t *pk_seed, const slhdsa_addr_t *addr,
                        const slhdsa_params_t *params)
{
    slhdsa_prf(sk, pk_seed, sk_seed, addr, params);
}

/**
 * Compute FORS leaf node (hash of secret value)
 *
 * leaf = F(pk_seed, addr, sk)
 *
 * @param leaf      Output leaf value (n bytes)
 * @param sk        Secret value (n bytes)
 * @param pk_seed   Public seed
 * @param addr      Address with FORSTREE type at height 0
 * @param params    Algorithm parameters
 */
static void fors_gen_leaf(uint8_t *leaf, const uint8_t *sk,
                          const uint8_t *pk_seed, const slhdsa_addr_t *addr,
                          const slhdsa_params_t *params)
{
    slhdsa_thash_f(leaf, sk, pk_seed, addr, params);
}

/**
 * Compute internal tree node from two children
 *
 * parent = H(pk_seed, addr, left || right)
 *
 * @param parent    Output parent node (n bytes)
 * @param left      Left child (n bytes)
 * @param right     Right child (n bytes)
 * @param pk_seed   Public seed
 * @param addr      Address at parent's height and index
 * @param params    Algorithm parameters
 */
static void fors_hash_node(uint8_t *parent, const uint8_t *left,
                           const uint8_t *right, const uint8_t *pk_seed,
                           const slhdsa_addr_t *addr,
                           const slhdsa_params_t *params)
{
    uint32_t n = params->n;
    uint8_t concat[2 * SLHDSA_N_MAX];
    
    /* Concatenate left and right children */
    for (uint32_t i = 0; i < n; i++) {
        concat[i] = left[i];
        concat[n + i] = right[i];
    }
    
    slhdsa_thash_h(parent, concat, pk_seed, addr, params);
}

/**
 * Compute tree root and authentication path for a single FORS tree
 *
 * Uses a stack-based tree traversal algorithm (similar to treehash).
 *
 * @param root      Output tree root (n bytes)
 * @param authpath  Output authentication path (a * n bytes)
 * @param sk_seed   Secret seed
 * @param pk_seed   Public seed
 * @param leaf_idx  Index of the revealed leaf
 * @param addr      Base address (tree index will be set for each tree)
 * @param params    Algorithm parameters
 */
static void fors_treehash(uint8_t *root, uint8_t *authpath,
                          const uint8_t *sk_seed, const uint8_t *pk_seed,
                          uint32_t leaf_idx, slhdsa_addr_t *addr,
                          const slhdsa_params_t *params)
{
    uint32_t n = params->n;
    uint32_t a = params->a;
    uint32_t num_leaves = 1u << a;
    
    /* Stack for tree computation
     * At most a+1 nodes at any time (one per level plus working node)
     */
    uint8_t stack[(SLHDSA_FORS_HEIGHT_MAX + 1) * SLHDSA_N_MAX];
    uint32_t stack_heights[SLHDSA_FORS_HEIGHT_MAX + 1];
    uint32_t stack_top = 0;
    
    /* Working addresses */
    slhdsa_addr_t leaf_addr;
    slhdsa_addr_t prf_addr;
    
    slhdsa_addr_copy(&leaf_addr, addr);
    slhdsa_addr_copy(&prf_addr, addr);
    slhdsa_set_type(&prf_addr, SLHDSA_ADDR_TYPE_FORSPRF);
    slhdsa_set_type(&leaf_addr, SLHDSA_ADDR_TYPE_FORSTREE);
    
    /* Process all leaves */
    for (uint32_t i = 0; i < num_leaves; i++) {
        /* Generate leaf */
        slhdsa_set_tree_index(&prf_addr, i);
        uint8_t sk[SLHDSA_N_MAX];
        fors_gen_sk(sk, sk_seed, pk_seed, &prf_addr, params);
        
        slhdsa_set_tree_height(&leaf_addr, 0);
        slhdsa_set_tree_index(&leaf_addr, i);
        uint8_t node[SLHDSA_N_MAX];
        fors_gen_leaf(node, sk, pk_seed, &leaf_addr, params);
        
        uint32_t node_height = 0;
        uint32_t node_idx = i;
        
        /* Save authentication path nodes as we encounter them */
        /* The auth path node at height h is the sibling of our path at height h */
        if (stack_top > 0 && stack_heights[stack_top - 1] == 0) {
            /* Check if we need to save this node for auth path */
            uint32_t target_idx = leaf_idx;
            if ((i ^ 1) == target_idx) {
                /* This is the sibling of our target leaf */
                for (uint32_t j = 0; j < n; j++) {
                    authpath[j] = node[j];
                }
            }
        }
        
        /* Merge with stack */
        while (stack_top > 0 && stack_heights[stack_top - 1] == node_height) {
            uint32_t parent_idx = node_idx >> 1;
            
            /* Determine if this is the sibling we need for auth path */
            uint32_t sibling_at_height = (leaf_idx >> node_height) ^ 1;
            if (node_idx == sibling_at_height || (stack_top > 0 && 
                ((node_idx ^ 1) >> node_height == (leaf_idx >> node_height)))) {
                /* Check which one is the sibling */
                uint32_t auth_idx = (leaf_idx >> node_height) ^ 1;
                if (node_idx == auth_idx) {
                    for (uint32_t j = 0; j < n; j++) {
                        authpath[node_height * n + j] = node[j];
                    }
                } else if (stack_top > 0) {
                    uint32_t stack_idx = (node_idx ^ 1);
                    if (stack_idx == auth_idx) {
                        for (uint32_t j = 0; j < n; j++) {
                            authpath[node_height * n + j] = 
                                stack[(stack_top - 1) * n + j];
                        }
                    }
                }
            }
            
            /* Compute parent */
            slhdsa_set_tree_height(&leaf_addr, node_height + 1);
            slhdsa_set_tree_index(&leaf_addr, parent_idx);
            
            uint8_t parent[SLHDSA_N_MAX];
            if (node_idx & 1) {
                /* node is right child */
                fors_hash_node(parent, &stack[(stack_top - 1) * n], node,
                               pk_seed, &leaf_addr, params);
            } else {
                /* node is left child */
                fors_hash_node(parent, node, &stack[(stack_top - 1) * n],
                               pk_seed, &leaf_addr, params);
            }
            
            stack_top--;
            
            for (uint32_t j = 0; j < n; j++) {
                node[j] = parent[j];
            }
            node_height++;
            node_idx = parent_idx;
        }
        
        /* Push to stack */
        for (uint32_t j = 0; j < n; j++) {
            stack[stack_top * n + j] = node[j];
        }
        stack_heights[stack_top] = node_height;
        stack_top++;
    }
    
    /* Root should be on top of stack */
    for (uint32_t i = 0; i < n; i++) {
        root[i] = stack[i];
    }
}

/**
 * Simplified treehash that computes all nodes
 * Computes root and stores auth path nodes for target leaf
 */
static void fors_compute_tree(uint8_t *root, uint8_t *authpath,
                              const uint8_t *sk_seed, const uint8_t *pk_seed,
                              uint32_t leaf_idx, uint32_t tree_idx,
                              slhdsa_addr_t *addr, const slhdsa_params_t *params)
{
    uint32_t n = params->n;
    uint32_t a = params->a;
    uint32_t num_leaves = 1u << a;
    
    /* Compute all leaves first */
    uint8_t leaves[SLHDSA_N_MAX * (1 << SLHDSA_FORS_HEIGHT_MAX)];
    
    slhdsa_addr_t work_addr;
    slhdsa_addr_copy(&work_addr, addr);
    
    /* Generate all leaves for this tree */
    for (uint32_t i = 0; i < num_leaves; i++) {
        uint32_t global_idx = tree_idx * num_leaves + i;
        
        /* Generate secret value */
        slhdsa_set_type(&work_addr, SLHDSA_ADDR_TYPE_FORSPRF);
        slhdsa_set_tree_index(&work_addr, global_idx);
        
        uint8_t sk[SLHDSA_N_MAX];
        fors_gen_sk(sk, sk_seed, pk_seed, &work_addr, params);
        
        /* Hash to get leaf */
        slhdsa_set_type(&work_addr, SLHDSA_ADDR_TYPE_FORSTREE);
        slhdsa_set_tree_height(&work_addr, 0);
        slhdsa_set_tree_index(&work_addr, global_idx);
        
        fors_gen_leaf(&leaves[i * n], sk, pk_seed, &work_addr, params);
    }
    
    /* Build tree level by level and collect auth path */
    uint8_t *current_level = leaves;
    uint8_t next_level[SLHDSA_N_MAX * (1 << (SLHDSA_FORS_HEIGHT_MAX - 1))];
    
    uint32_t level_nodes = num_leaves;
    uint32_t path_idx = leaf_idx;
    
    for (uint32_t height = 0; height < a; height++) {
        uint32_t next_level_nodes = level_nodes / 2;
        
        /* Save auth path node (sibling of our path) */
        uint32_t sibling_idx = path_idx ^ 1;
        for (uint32_t j = 0; j < n; j++) {
            authpath[height * n + j] = current_level[sibling_idx * n + j];
        }
        
        /* Compute next level */
        for (uint32_t i = 0; i < next_level_nodes; i++) {
            uint32_t global_idx = tree_idx * next_level_nodes + i;
            
            slhdsa_set_type(&work_addr, SLHDSA_ADDR_TYPE_FORSTREE);
            slhdsa_set_tree_height(&work_addr, height + 1);
            slhdsa_set_tree_index(&work_addr, global_idx);
            
            fors_hash_node(&next_level[i * n],
                           &current_level[2 * i * n],
                           &current_level[(2 * i + 1) * n],
                           pk_seed, &work_addr, params);
        }
        
        /* Move to next level */
        for (uint32_t i = 0; i < next_level_nodes * n; i++) {
            leaves[i] = next_level[i];
        }
        current_level = leaves;
        level_nodes = next_level_nodes;
        path_idx = path_idx / 2;
    }
    
    /* Root is the single remaining node */
    for (uint32_t i = 0; i < n; i++) {
        root[i] = current_level[i];
    }
}

/* ===========================================================================
 * FORS Public Key Generation
 * ===========================================================================
 */

/**
 * Generate FORS public key
 *
 * Computes root of each of the k trees, then compresses using Tk.
 *
 * @param pk        Output public key (n bytes)
 * @param sk_seed   Secret seed
 * @param pk_seed   Public seed
 * @param addr      Address (must have layer, tree, keypair set)
 * @param params    Algorithm parameters
 */
void slhdsa_fors_pkgen(uint8_t *pk, const uint8_t *sk_seed,
                       const uint8_t *pk_seed, const slhdsa_addr_t *addr,
                       const slhdsa_params_t *params)
{
    uint32_t n = params->n;
    uint32_t k = params->k;
    uint32_t a = params->a;
    
    /* Compute all k tree roots */
    uint8_t roots[SLHDSA_FORS_TREES_MAX * SLHDSA_N_MAX];
    uint8_t authpath_dummy[SLHDSA_FORS_HEIGHT_MAX * SLHDSA_N_MAX];
    
    slhdsa_addr_t work_addr;
    slhdsa_addr_copy(&work_addr, addr);
    
    for (uint32_t i = 0; i < k; i++) {
        /* Compute tree root (don't need auth path for pk generation) */
        fors_compute_tree(&roots[i * n], authpath_dummy,
                          sk_seed, pk_seed, 0, i, &work_addr, params);
    }
    
    /* Compress all roots into public key */
    slhdsa_addr_copy(&work_addr, addr);
    slhdsa_set_type(&work_addr, SLHDSA_ADDR_TYPE_FORSPK);
    slhdsa_thash_tk(pk, roots, pk_seed, &work_addr, params);
}

/* ===========================================================================
 * FORS Signing
 * ===========================================================================
 */

/**
 * Generate FORS signature
 *
 * Message digest contains k indices, each selecting a leaf from one tree.
 * Signature consists of k (leaf value, authentication path) pairs.
 *
 * @param sig       Output signature (k * (a + 1) * n bytes)
 * @param msg       Message digest (contains k a-bit indices)
 * @param sk_seed   Secret seed
 * @param pk_seed   Public seed
 * @param addr      Address (must have layer, tree, keypair set)
 * @param params    Algorithm parameters
 */
void slhdsa_fors_sign(uint8_t *sig, const uint8_t *msg,
                      const uint8_t *sk_seed, const uint8_t *pk_seed,
                      const slhdsa_addr_t *addr, const slhdsa_params_t *params)
{
    uint32_t n = params->n;
    uint32_t k = params->k;
    uint32_t a = params->a;
    
    /* Parse message to get k indices */
    uint32_t indices[SLHDSA_FORS_TREES_MAX];
    slhdsa_parse_fors_message(indices, msg, params);
    
    slhdsa_addr_t work_addr;
    slhdsa_addr_copy(&work_addr, addr);
    
    /* Signature pointer */
    uint8_t *sig_ptr = sig;
    
    for (uint32_t i = 0; i < k; i++) {
        uint32_t leaf_idx = indices[i];
        uint32_t global_idx = i * (1u << a) + leaf_idx;
        
        /* Generate and output secret leaf value */
        slhdsa_set_type(&work_addr, SLHDSA_ADDR_TYPE_FORSPRF);
        slhdsa_set_tree_index(&work_addr, global_idx);
        fors_gen_sk(sig_ptr, sk_seed, pk_seed, &work_addr, params);
        sig_ptr += n;
        
        /* Compute and output authentication path */
        uint8_t root_dummy[SLHDSA_N_MAX];
        fors_compute_tree(root_dummy, sig_ptr, sk_seed, pk_seed,
                          leaf_idx, i, &work_addr, params);
        sig_ptr += a * n;
    }
}

/* ===========================================================================
 * FORS Public Key Recovery (Verification)
 * ===========================================================================
 */

/**
 * Compute FORS public key from signature and message
 *
 * For each tree:
 * 1. Hash the revealed leaf to get the leaf node
 * 2. Use authentication path to compute tree root
 * 3. Compress all roots to get public key
 *
 * @param pk        Output recovered public key (n bytes)
 * @param sig       Signature (k * (a + 1) * n bytes)
 * @param msg       Message digest
 * @param pk_seed   Public seed
 * @param addr      Address (must have layer, tree, keypair set)
 * @param params    Algorithm parameters
 */
void slhdsa_fors_pk_from_sig(uint8_t *pk, const uint8_t *sig,
                             const uint8_t *msg, const uint8_t *pk_seed,
                             const slhdsa_addr_t *addr,
                             const slhdsa_params_t *params)
{
    uint32_t n = params->n;
    uint32_t k = params->k;
    uint32_t a = params->a;
    
    /* Parse message to get k indices */
    uint32_t indices[SLHDSA_FORS_TREES_MAX];
    slhdsa_parse_fors_message(indices, msg, params);
    
    /* Compute all k tree roots from signature */
    uint8_t roots[SLHDSA_FORS_TREES_MAX * SLHDSA_N_MAX];
    
    slhdsa_addr_t work_addr;
    slhdsa_addr_copy(&work_addr, addr);
    
    const uint8_t *sig_ptr = sig;
    
    for (uint32_t i = 0; i < k; i++) {
        uint32_t leaf_idx = indices[i];
        uint32_t global_idx = i * (1u << a) + leaf_idx;
        
        /* Get secret value from signature */
        const uint8_t *sk_value = sig_ptr;
        sig_ptr += n;
        
        /* Get authentication path from signature */
        const uint8_t *authpath = sig_ptr;
        sig_ptr += a * n;
        
        /* Compute leaf from secret value */
        slhdsa_set_type(&work_addr, SLHDSA_ADDR_TYPE_FORSTREE);
        slhdsa_set_tree_height(&work_addr, 0);
        slhdsa_set_tree_index(&work_addr, global_idx);
        
        uint8_t node[SLHDSA_N_MAX];
        fors_gen_leaf(node, sk_value, pk_seed, &work_addr, params);
        
        /* Compute root using authentication path */
        uint32_t idx = leaf_idx;
        for (uint32_t height = 0; height < a; height++) {
            uint32_t parent_global_idx = i * (1u << (a - height - 1)) + (idx / 2);
            
            slhdsa_set_tree_height(&work_addr, height + 1);
            slhdsa_set_tree_index(&work_addr, parent_global_idx);
            
            uint8_t parent[SLHDSA_N_MAX];
            if (idx & 1) {
                /* node is right child, auth path node is left */
                fors_hash_node(parent, &authpath[height * n], node,
                               pk_seed, &work_addr, params);
            } else {
                /* node is left child, auth path node is right */
                fors_hash_node(parent, node, &authpath[height * n],
                               pk_seed, &work_addr, params);
            }
            
            for (uint32_t j = 0; j < n; j++) {
                node[j] = parent[j];
            }
            idx = idx / 2;
        }
        
        /* Store computed root */
        for (uint32_t j = 0; j < n; j++) {
            roots[i * n + j] = node[j];
        }
    }
    
    /* Compress all roots to get public key */
    slhdsa_addr_copy(&work_addr, addr);
    slhdsa_set_type(&work_addr, SLHDSA_ADDR_TYPE_FORSPK);
    slhdsa_thash_tk(pk, roots, pk_seed, &work_addr, params);
}

/* ===========================================================================
 * FORS Signature Size Calculation
 * ===========================================================================
 */

/**
 * Get FORS signature size in bytes
 * 
 * Size = k * (1 + a) * n
 *   - k trees
 *   - Each tree: 1 leaf value + a authentication path nodes
 *   - Each node: n bytes
 */
uint32_t slhdsa_fors_sig_bytes(const slhdsa_params_t *params)
{
    return params->k * (1 + params->a) * params->n;
}

/* ===========================================================================
 * Debug Support
 * ===========================================================================
 */

#ifdef DEBUG_SLHDSA

#include <hypervisor/core/lib/printf.h>

/**
 * Print FORS signature for debugging
 */
void slhdsa_fors_sig_print(const uint8_t *sig, const slhdsa_params_t *params,
                           const char *label)
{
    uint32_t n = params->n;
    uint32_t k = params->k;
    uint32_t a = params->a;
    
    printf("[SLH-DSA] FORS Signature %s:\n", label);
    printf("  Trees: %u, Height: %u, n: %u\n", k, a, n);
    printf("  Total size: %u bytes\n", slhdsa_fors_sig_bytes(params));
    
    const uint8_t *ptr = sig;
    for (uint32_t i = 0; i < k && i < 3; i++) {
        printf("  Tree %u:\n", i);
        printf("    Leaf: ");
        for (uint32_t j = 0; j < n && j < 8; j++) {
            printf("%02x", ptr[j]);
        }
        if (n > 8) printf("...");
        printf("\n");
        ptr += n;
        
        printf("    Auth path (%u nodes)\n", a);
        ptr += a * n;
    }
    if (k > 3) {
        printf("  ... (%u more trees)\n", k - 3);
    }
}

#endif /* DEBUG_SLHDSA */
