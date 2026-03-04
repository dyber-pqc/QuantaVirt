/* ===========================================================================
 * QuantaVirt Hypervisor - SLH-DSA Address Handling
 * File: pqc/algorithms/slhdsa/address.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Address structure manipulation for SLH-DSA (SPHINCS+).
 * 
 * The address is a 32-byte structure used for domain separation in hash
 * computations. Different fields are set depending on the type of hash:
 * - WOTS+ chain hashing
 * - WOTS+ public key compression
 * - Tree node hashing
 * - FORS tree hashing
 * - PRF operations
 *
 * Reference: FIPS 205 - Stateless Hash-Based Digital Signature Standard
 * ===========================================================================
 */

#include "slhdsa.h"
#include <boot/types.h>

/* ===========================================================================
 * Big-Endian Encoding Helpers
 * ===========================================================================
 * All multi-byte values in addresses are stored big-endian as per FIPS 205
 */

/**
 * Store a 32-bit value in big-endian format
 */
static void store_be32(uint8_t *out, uint32_t val)
{
    out[0] = (uint8_t)(val >> 24);
    out[1] = (uint8_t)(val >> 16);
    out[2] = (uint8_t)(val >> 8);
    out[3] = (uint8_t)(val);
}

/**
 * Store a 64-bit value in big-endian format
 */
static void store_be64(uint8_t *out, uint64_t val)
{
    out[0] = (uint8_t)(val >> 56);
    out[1] = (uint8_t)(val >> 48);
    out[2] = (uint8_t)(val >> 40);
    out[3] = (uint8_t)(val >> 32);
    out[4] = (uint8_t)(val >> 24);
    out[5] = (uint8_t)(val >> 16);
    out[6] = (uint8_t)(val >> 8);
    out[7] = (uint8_t)(val);
}

/**
 * Load a 32-bit value from big-endian format
 */
static uint32_t load_be32(const uint8_t *in)
{
    return ((uint32_t)in[0] << 24) |
           ((uint32_t)in[1] << 16) |
           ((uint32_t)in[2] << 8) |
           ((uint32_t)in[3]);
}

/**
 * Load a 64-bit value from big-endian format
 */
static uint64_t load_be64(const uint8_t *in)
{
    return ((uint64_t)in[0] << 56) |
           ((uint64_t)in[1] << 48) |
           ((uint64_t)in[2] << 40) |
           ((uint64_t)in[3] << 32) |
           ((uint64_t)in[4] << 24) |
           ((uint64_t)in[5] << 16) |
           ((uint64_t)in[6] << 8) |
           ((uint64_t)in[7]);
}

/* ===========================================================================
 * Address Layout (32 bytes total):
 * ===========================================================================
 * 
 * Byte 0:       Layer address (8 bits)
 * Bytes 1-8:    Tree address (64 bits, big-endian)
 * Byte 9:       Type (8 bits) - address type for domain separation
 * Bytes 10-11:  Padding (zeros)
 * Bytes 12-15:  Keypair address (32 bits, big-endian) - which key pair
 * Byte 16:      Padding (zero)
 * Bytes 17-20:  Chain address (32 bits, big-endian) - WOTS chain index
 *               OR Tree height (32 bits) for tree hashing
 * Byte 21:      Padding (zero)
 * Bytes 22-25:  Hash address (32 bits, big-endian) - position in chain
 *               OR Tree index (32 bits) for tree hashing
 * Bytes 26-31:  Padding (zeros)
 *
 * Address types:
 *   0 - WOTS hash address (chain hashing)
 *   1 - WOTS public key compression
 *   2 - Hash tree node
 *   3 - FORS tree node
 *   4 - FORS public key compression
 *   5 - WOTS PRF
 *   6 - FORS PRF
 */

/* Field positions in address structure */
#define ADDR_LAYER_OFFSET       0
#define ADDR_TREE_OFFSET        1
#define ADDR_TYPE_OFFSET        9
#define ADDR_KEYPAIR_OFFSET     12
#define ADDR_CHAIN_OFFSET       17
#define ADDR_HEIGHT_OFFSET      17   /* Same position as chain for tree hashing */
#define ADDR_HASH_OFFSET        22
#define ADDR_INDEX_OFFSET       22   /* Same position as hash for tree hashing */

/* ===========================================================================
 * Basic Address Operations
 * ===========================================================================
 */

/**
 * Initialize address to all zeros
 */
void slhdsa_addr_init(slhdsa_addr_t *addr)
{
    for (int i = 0; i < SLHDSA_ADDR_BYTES; i++) {
        addr->bytes[i] = 0;
    }
}

/**
 * Copy an address
 */
void slhdsa_addr_copy(slhdsa_addr_t *dst, const slhdsa_addr_t *src)
{
    for (int i = 0; i < SLHDSA_ADDR_BYTES; i++) {
        dst->bytes[i] = src->bytes[i];
    }
}

/* ===========================================================================
 * Field Setters
 * ===========================================================================
 */

/**
 * Set the layer address (which layer in the hypertree)
 * Layer 0 is the bottom (closest to message), d-1 is the top
 */
void slhdsa_set_layer_addr(slhdsa_addr_t *addr, uint32_t layer)
{
    addr->bytes[ADDR_LAYER_OFFSET] = (uint8_t)layer;
}

/**
 * Set the tree address within a layer
 * This is a 64-bit value identifying which tree in the forest
 */
void slhdsa_set_tree_addr(slhdsa_addr_t *addr, uint64_t tree)
{
    store_be64(&addr->bytes[ADDR_TREE_OFFSET], tree);
}

/**
 * Set the address type for domain separation
 * Different types ensure hashes for different purposes don't collide
 */
void slhdsa_set_type(slhdsa_addr_t *addr, uint32_t type)
{
    addr->bytes[ADDR_TYPE_OFFSET] = (uint8_t)type;
    
    /* Clear padding bytes after type and before keypair */
    addr->bytes[10] = 0;
    addr->bytes[11] = 0;
}

/**
 * Set the keypair address (which leaf/key pair)
 */
void slhdsa_set_keypair_addr(slhdsa_addr_t *addr, uint32_t keypair)
{
    store_be32(&addr->bytes[ADDR_KEYPAIR_OFFSET], keypair);
    
    /* Clear padding byte before chain/height */
    addr->bytes[16] = 0;
}

/**
 * Set the chain address (for WOTS+ operations)
 * Identifies which chain within the WOTS+ signature
 */
void slhdsa_set_chain_addr(slhdsa_addr_t *addr, uint32_t chain)
{
    store_be32(&addr->bytes[ADDR_CHAIN_OFFSET], chain);
    
    /* Clear padding byte before hash address */
    addr->bytes[21] = 0;
}

/**
 * Set the hash address (position within a WOTS+ chain)
 */
void slhdsa_set_hash_addr(slhdsa_addr_t *addr, uint32_t hash)
{
    store_be32(&addr->bytes[ADDR_HASH_OFFSET], hash);
    
    /* Clear trailing padding bytes */
    addr->bytes[26] = 0;
    addr->bytes[27] = 0;
    addr->bytes[28] = 0;
    addr->bytes[29] = 0;
    addr->bytes[30] = 0;
    addr->bytes[31] = 0;
}

/**
 * Set tree height (for tree hashing operations)
 * Uses same position as chain address
 */
void slhdsa_set_tree_height(slhdsa_addr_t *addr, uint32_t height)
{
    store_be32(&addr->bytes[ADDR_HEIGHT_OFFSET], height);
    
    /* Clear padding byte before tree index */
    addr->bytes[21] = 0;
}

/**
 * Set tree index (which node at a given height)
 * Uses same position as hash address
 */
void slhdsa_set_tree_index(slhdsa_addr_t *addr, uint32_t index)
{
    store_be32(&addr->bytes[ADDR_INDEX_OFFSET], index);
    
    /* Clear trailing padding bytes */
    addr->bytes[26] = 0;
    addr->bytes[27] = 0;
    addr->bytes[28] = 0;
    addr->bytes[29] = 0;
    addr->bytes[30] = 0;
    addr->bytes[31] = 0;
}

/* ===========================================================================
 * Field Getters
 * ===========================================================================
 */

/**
 * Get the layer address
 */
uint32_t slhdsa_get_layer_addr(const slhdsa_addr_t *addr)
{
    return (uint32_t)addr->bytes[ADDR_LAYER_OFFSET];
}

/**
 * Get the tree address
 */
uint64_t slhdsa_get_tree_addr(const slhdsa_addr_t *addr)
{
    return load_be64(&addr->bytes[ADDR_TREE_OFFSET]);
}

/**
 * Get the address type
 */
uint32_t slhdsa_get_type(const slhdsa_addr_t *addr)
{
    return (uint32_t)addr->bytes[ADDR_TYPE_OFFSET];
}

/**
 * Get the keypair address
 */
uint32_t slhdsa_get_keypair_addr(const slhdsa_addr_t *addr)
{
    return load_be32(&addr->bytes[ADDR_KEYPAIR_OFFSET]);
}

/**
 * Get the chain address
 */
uint32_t slhdsa_get_chain_addr(const slhdsa_addr_t *addr)
{
    return load_be32(&addr->bytes[ADDR_CHAIN_OFFSET]);
}

/**
 * Get the hash address
 */
uint32_t slhdsa_get_hash_addr(const slhdsa_addr_t *addr)
{
    return load_be32(&addr->bytes[ADDR_HASH_OFFSET]);
}

/**
 * Get tree height
 */
uint32_t slhdsa_get_tree_height(const slhdsa_addr_t *addr)
{
    return load_be32(&addr->bytes[ADDR_HEIGHT_OFFSET]);
}

/**
 * Get tree index
 */
uint32_t slhdsa_get_tree_index(const slhdsa_addr_t *addr)
{
    return load_be32(&addr->bytes[ADDR_INDEX_OFFSET]);
}

/* ===========================================================================
 * Address Setup Helpers
 * ===========================================================================
 * Convenience functions to set up addresses for specific operations
 */

/**
 * Set up address for WOTS+ chain hashing
 */
void slhdsa_set_wots_hash_addr(slhdsa_addr_t *addr, uint32_t layer,
                                uint64_t tree, uint32_t keypair,
                                uint32_t chain, uint32_t hash)
{
    slhdsa_set_layer_addr(addr, layer);
    slhdsa_set_tree_addr(addr, tree);
    slhdsa_set_type(addr, SLHDSA_ADDR_TYPE_WOTS);
    slhdsa_set_keypair_addr(addr, keypair);
    slhdsa_set_chain_addr(addr, chain);
    slhdsa_set_hash_addr(addr, hash);
}

/**
 * Set up address for WOTS+ public key compression
 */
void slhdsa_set_wots_pk_addr(slhdsa_addr_t *addr, uint32_t layer,
                              uint64_t tree, uint32_t keypair)
{
    slhdsa_set_layer_addr(addr, layer);
    slhdsa_set_tree_addr(addr, tree);
    slhdsa_set_type(addr, SLHDSA_ADDR_TYPE_WOTSPK);
    slhdsa_set_keypair_addr(addr, keypair);
    /* Chain and hash fields not used, but clear them */
    slhdsa_set_chain_addr(addr, 0);
    slhdsa_set_hash_addr(addr, 0);
}

/**
 * Set up address for WOTS+ PRF (secret key element generation)
 */
void slhdsa_set_wots_prf_addr(slhdsa_addr_t *addr, uint32_t layer,
                               uint64_t tree, uint32_t keypair,
                               uint32_t chain)
{
    slhdsa_set_layer_addr(addr, layer);
    slhdsa_set_tree_addr(addr, tree);
    slhdsa_set_type(addr, SLHDSA_ADDR_TYPE_WOTSPRF);
    slhdsa_set_keypair_addr(addr, keypair);
    slhdsa_set_chain_addr(addr, chain);
    slhdsa_set_hash_addr(addr, 0);
}

/**
 * Set up address for tree node hashing
 */
void slhdsa_set_tree_addr_full(slhdsa_addr_t *addr, uint32_t layer,
                                uint64_t tree, uint32_t height,
                                uint32_t index)
{
    slhdsa_set_layer_addr(addr, layer);
    slhdsa_set_tree_addr(addr, tree);
    slhdsa_set_type(addr, SLHDSA_ADDR_TYPE_HASHTREE);
    slhdsa_set_keypair_addr(addr, 0);  /* Not used for tree hashing */
    slhdsa_set_tree_height(addr, height);
    slhdsa_set_tree_index(addr, index);
}

/**
 * Set up address for FORS tree node hashing
 */
void slhdsa_set_fors_tree_addr(slhdsa_addr_t *addr, uint32_t layer,
                                uint64_t tree, uint32_t keypair,
                                uint32_t height, uint32_t index)
{
    slhdsa_set_layer_addr(addr, layer);
    slhdsa_set_tree_addr(addr, tree);
    slhdsa_set_type(addr, SLHDSA_ADDR_TYPE_FORSTREE);
    slhdsa_set_keypair_addr(addr, keypair);
    slhdsa_set_tree_height(addr, height);
    slhdsa_set_tree_index(addr, index);
}

/**
 * Set up address for FORS public key compression
 */
void slhdsa_set_fors_pk_addr(slhdsa_addr_t *addr, uint32_t layer,
                              uint64_t tree, uint32_t keypair)
{
    slhdsa_set_layer_addr(addr, layer);
    slhdsa_set_tree_addr(addr, tree);
    slhdsa_set_type(addr, SLHDSA_ADDR_TYPE_FORSPK);
    slhdsa_set_keypair_addr(addr, keypair);
    slhdsa_set_tree_height(addr, 0);
    slhdsa_set_tree_index(addr, 0);
}

/**
 * Set up address for FORS PRF (leaf generation)
 */
void slhdsa_set_fors_prf_addr(slhdsa_addr_t *addr, uint32_t layer,
                               uint64_t tree, uint32_t keypair,
                               uint32_t index)
{
    slhdsa_set_layer_addr(addr, layer);
    slhdsa_set_tree_addr(addr, tree);
    slhdsa_set_type(addr, SLHDSA_ADDR_TYPE_FORSPRF);
    slhdsa_set_keypair_addr(addr, keypair);
    slhdsa_set_tree_height(addr, 0);
    slhdsa_set_tree_index(addr, index);
}

/* ===========================================================================
 * Address Manipulation for Tree Traversal
 * ===========================================================================
 */

/**
 * Copy address and change type
 * Used when transitioning between different hash operations
 */
void slhdsa_copy_subtree_addr(slhdsa_addr_t *dst, const slhdsa_addr_t *src)
{
    /* Copy layer and tree address (bytes 0-8) */
    for (int i = 0; i <= 8; i++) {
        dst->bytes[i] = src->bytes[i];
    }
}

/**
 * Copy keypair address from one address to another
 */
void slhdsa_copy_keypair_addr(slhdsa_addr_t *dst, const slhdsa_addr_t *src)
{
    /* Copy just the keypair field (bytes 12-15) */
    for (int i = 12; i <= 15; i++) {
        dst->bytes[i] = src->bytes[i];
    }
}

/**
 * Get parent node index from child index
 * In a binary tree, parent_idx = child_idx / 2
 */
uint32_t slhdsa_parent_index(uint32_t child_idx)
{
    return child_idx >> 1;
}

/**
 * Check if index is a left child (even index)
 */
int slhdsa_is_left_child(uint32_t idx)
{
    return (idx & 1) == 0;
}

/**
 * Get sibling index
 * Sibling of even index n is n+1, sibling of odd index n is n-1
 */
uint32_t slhdsa_sibling_index(uint32_t idx)
{
    return idx ^ 1;
}

/* ===========================================================================
 * Debug Support
 * ===========================================================================
 */

#ifdef DEBUG_SLHDSA

#include <hypervisor/core/lib/printf.h>

/**
 * Print address contents for debugging
 */
void slhdsa_addr_print(const slhdsa_addr_t *addr, const char *label)
{
    printf("[SLH-DSA] Address %s:\n", label);
    printf("  Layer: %u\n", slhdsa_get_layer_addr(addr));
    printf("  Tree: %llu\n", (unsigned long long)slhdsa_get_tree_addr(addr));
    printf("  Type: %u\n", slhdsa_get_type(addr));
    printf("  Keypair: %u\n", slhdsa_get_keypair_addr(addr));
    printf("  Chain/Height: %u\n", slhdsa_get_chain_addr(addr));
    printf("  Hash/Index: %u\n", slhdsa_get_hash_addr(addr));
    
    printf("  Raw: ");
    for (int i = 0; i < SLHDSA_ADDR_BYTES; i++) {
        printf("%02x", addr->bytes[i]);
        if (i % 8 == 7) printf(" ");
    }
    printf("\n");
}

/**
 * Get type name string for debugging
 */
const char *slhdsa_addr_type_name(uint32_t type)
{
    switch (type) {
        case SLHDSA_ADDR_TYPE_WOTS:     return "WOTS";
        case SLHDSA_ADDR_TYPE_WOTSPK:   return "WOTS_PK";
        case SLHDSA_ADDR_TYPE_HASHTREE: return "HASHTREE";
        case SLHDSA_ADDR_TYPE_FORSTREE: return "FORSTREE";
        case SLHDSA_ADDR_TYPE_FORSPK:   return "FORS_PK";
        case SLHDSA_ADDR_TYPE_WOTSPRF:  return "WOTS_PRF";
        case SLHDSA_ADDR_TYPE_FORSPRF:  return "FORS_PRF";
        default:                        return "UNKNOWN";
    }
}

#endif /* DEBUG_SLHDSA */
