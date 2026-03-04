/* ===========================================================================
 * QuantaVirt Hypervisor - SLH-DSA (Stateless Hash-Based Digital Signature)
 * File: pqc/include/pqc/slhdsa.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * SLH-DSA (formerly SPHINCS+) implementation per FIPS 205.
 *
 * SLH-DSA is a stateless hash-based signature scheme that provides
 * security based solely on the security of the underlying hash function.
 * Unlike ML-DSA which relies on lattice problems, SLH-DSA's security
 * is extremely well-understood and conservative.
 *
 * Used in QuantaVirt for:
 * - Long-term signing keys (root of trust)
 * - Firmware and hypervisor code signing
 * - Critical attestation where maximum security is required
 * - Backup signatures alongside ML-DSA (defense in depth)
 *
 * Trade-offs vs ML-DSA:
 * - Larger signatures (7-50KB vs 2-5KB)
 * - Slower signing (but verification is fast)
 * - More conservative security assumptions
 * - No state management required (stateless)
 *
 * Parameter Sets:
 * - "S" variants: Smaller signatures, slower
 * - "F" variants: Faster, larger signatures
 * - Security levels: 128, 192, 256 bits
 * - Hash functions: SHA2 or SHAKE
 *
 * Reference: FIPS 205 - Stateless Hash-Based Digital Signature Standard
 * ===========================================================================
 */

#ifndef QUANTAVIRT_PQC_SLHDSA_H
#define QUANTAVIRT_PQC_SLHDSA_H

/*
 * Use project types if already included, otherwise pull in boot/types.h.
 */
#if defined(QUANTAVIRT_TYPES_H) || defined(QUANTAVIRT_BOOT_TYPES_H)
/* Types already provided */
#else
#include <boot/types.h>
#endif

/* ===========================================================================
 * SLH-DSA Parameter Sets (FIPS 205)
 * ===========================================================================
 */

/**
 * SLH-DSA parameter set variants
 *
 * Naming: SLH-DSA-{HASH}-{SECURITY}{SIZE}
 * - HASH: SHA2 or SHAKE
 * - SECURITY: 128, 192, or 256 bit security level
 * - SIZE: S (small/slow) or F (fast/large)
 */
typedef enum {
    /* SHA2-based variants */
    SLHDSA_SHA2_128S = 0,       /* SHA2, 128-bit security, small */
    SLHDSA_SHA2_128F = 1,       /* SHA2, 128-bit security, fast */
    SLHDSA_SHA2_192S = 2,       /* SHA2, 192-bit security, small */
    SLHDSA_SHA2_192F = 3,       /* SHA2, 192-bit security, fast */
    SLHDSA_SHA2_256S = 4,       /* SHA2, 256-bit security, small */
    SLHDSA_SHA2_256F = 5,       /* SHA2, 256-bit security, fast */

    /* SHAKE-based variants */
    SLHDSA_SHAKE_128S = 6,      /* SHAKE, 128-bit security, small */
    SLHDSA_SHAKE_128F = 7,      /* SHAKE, 128-bit security, fast */
    SLHDSA_SHAKE_192S = 8,      /* SHAKE, 192-bit security, small */
    SLHDSA_SHAKE_192F = 9,      /* SHAKE, 192-bit security, fast */
    SLHDSA_SHAKE_256S = 10,     /* SHAKE, 256-bit security, small */
    SLHDSA_SHAKE_256F = 11,     /* SHAKE, 256-bit security, fast */
} slhdsa_variant_t;

/* ===========================================================================
 * Common Parameters
 * ===========================================================================
 */

#define SLHDSA_N_MAX            32      /* Max hash output size (bytes) */
#define SLHDSA_WOTS_W           16      /* Winternitz parameter */
#define SLHDSA_WOTS_LOGW        4       /* log2(w) */
#define SLHDSA_WOTS_LEN1        64      /* ceil(8n/log2(w)) for n=32 */
#define SLHDSA_WOTS_LEN2        3       /* floor(log2(len1*(w-1))/log2(w))+1 */
#define SLHDSA_WOTS_LEN         67      /* len1 + len2 */

/* ===========================================================================
 * SLH-DSA-SHA2-128s Parameters
 * ===========================================================================
 */

#define SLHDSA_SHA2_128S_N              16      /* Hash output length */
#define SLHDSA_SHA2_128S_H              63      /* Tree height */
#define SLHDSA_SHA2_128S_D              7       /* Hypertree layers */
#define SLHDSA_SHA2_128S_HP             9       /* Height per layer (h/d) */
#define SLHDSA_SHA2_128S_A              12      /* FORS trees */
#define SLHDSA_SHA2_128S_K              14      /* FORS tree height */
#define SLHDSA_SHA2_128S_WOTS_LEN       35      /* WOTS+ length */

#define SLHDSA_SHA2_128S_PK_SIZE        32      /* Public key size */
#define SLHDSA_SHA2_128S_SK_SIZE        64      /* Secret key size */
#define SLHDSA_SHA2_128S_SIG_SIZE       7856    /* Signature size */

/* ===========================================================================
 * SLH-DSA-SHA2-128f Parameters
 * ===========================================================================
 */

#define SLHDSA_SHA2_128F_N              16
#define SLHDSA_SHA2_128F_H              66
#define SLHDSA_SHA2_128F_D              22
#define SLHDSA_SHA2_128F_HP             3
#define SLHDSA_SHA2_128F_A              6
#define SLHDSA_SHA2_128F_K              33
#define SLHDSA_SHA2_128F_WOTS_LEN       35

#define SLHDSA_SHA2_128F_PK_SIZE        32
#define SLHDSA_SHA2_128F_SK_SIZE        64
#define SLHDSA_SHA2_128F_SIG_SIZE       17088

/* ===========================================================================
 * SLH-DSA-SHA2-192s Parameters
 * ===========================================================================
 */

#define SLHDSA_SHA2_192S_N              24
#define SLHDSA_SHA2_192S_H              63
#define SLHDSA_SHA2_192S_D              7
#define SLHDSA_SHA2_192S_HP             9
#define SLHDSA_SHA2_192S_A              14
#define SLHDSA_SHA2_192S_K              17
#define SLHDSA_SHA2_192S_WOTS_LEN       51

#define SLHDSA_SHA2_192S_PK_SIZE        48
#define SLHDSA_SHA2_192S_SK_SIZE        96
#define SLHDSA_SHA2_192S_SIG_SIZE       16224

/* ===========================================================================
 * SLH-DSA-SHA2-192f Parameters
 * ===========================================================================
 */

#define SLHDSA_SHA2_192F_N              24
#define SLHDSA_SHA2_192F_H              66
#define SLHDSA_SHA2_192F_D              22
#define SLHDSA_SHA2_192F_HP             3
#define SLHDSA_SHA2_192F_A              8
#define SLHDSA_SHA2_192F_K              33
#define SLHDSA_SHA2_192F_WOTS_LEN       51

#define SLHDSA_SHA2_192F_PK_SIZE        48
#define SLHDSA_SHA2_192F_SK_SIZE        96
#define SLHDSA_SHA2_192F_SIG_SIZE       35664

/* ===========================================================================
 * SLH-DSA-SHA2-256s Parameters
 * ===========================================================================
 */

#define SLHDSA_SHA2_256S_N              32
#define SLHDSA_SHA2_256S_H              64
#define SLHDSA_SHA2_256S_D              8
#define SLHDSA_SHA2_256S_HP             8
#define SLHDSA_SHA2_256S_A              14
#define SLHDSA_SHA2_256S_K              22
#define SLHDSA_SHA2_256S_WOTS_LEN       67

#define SLHDSA_SHA2_256S_PK_SIZE        64
#define SLHDSA_SHA2_256S_SK_SIZE        128
#define SLHDSA_SHA2_256S_SIG_SIZE       29792

/* ===========================================================================
 * SLH-DSA-SHA2-256f Parameters
 * ===========================================================================
 */

#define SLHDSA_SHA2_256F_N              32
#define SLHDSA_SHA2_256F_H              68
#define SLHDSA_SHA2_256F_D              17
#define SLHDSA_SHA2_256F_HP             4
#define SLHDSA_SHA2_256F_A              9
#define SLHDSA_SHA2_256F_K              35
#define SLHDSA_SHA2_256F_WOTS_LEN       67

#define SLHDSA_SHA2_256F_PK_SIZE        64
#define SLHDSA_SHA2_256F_SK_SIZE        128
#define SLHDSA_SHA2_256F_SIG_SIZE       49856

/* ===========================================================================
 * SLH-DSA-SHAKE-128s Parameters
 * ===========================================================================
 */

#define SLHDSA_SHAKE_128S_N             16
#define SLHDSA_SHAKE_128S_H             63
#define SLHDSA_SHAKE_128S_D             7
#define SLHDSA_SHAKE_128S_HP            9
#define SLHDSA_SHAKE_128S_A             12
#define SLHDSA_SHAKE_128S_K             14
#define SLHDSA_SHAKE_128S_WOTS_LEN      35

#define SLHDSA_SHAKE_128S_PK_SIZE       32
#define SLHDSA_SHAKE_128S_SK_SIZE       64
#define SLHDSA_SHAKE_128S_SIG_SIZE      7856

/* ===========================================================================
 * SLH-DSA-SHAKE-128f Parameters
 * ===========================================================================
 */

#define SLHDSA_SHAKE_128F_N             16
#define SLHDSA_SHAKE_128F_H             66
#define SLHDSA_SHAKE_128F_D             22
#define SLHDSA_SHAKE_128F_HP            3
#define SLHDSA_SHAKE_128F_A             6
#define SLHDSA_SHAKE_128F_K             33
#define SLHDSA_SHAKE_128F_WOTS_LEN      35

#define SLHDSA_SHAKE_128F_PK_SIZE       32
#define SLHDSA_SHAKE_128F_SK_SIZE       64
#define SLHDSA_SHAKE_128F_SIG_SIZE      17088

/* ===========================================================================
 * SLH-DSA-SHAKE-192s Parameters
 * ===========================================================================
 */

#define SLHDSA_SHAKE_192S_N             24
#define SLHDSA_SHAKE_192S_H             63
#define SLHDSA_SHAKE_192S_D             7
#define SLHDSA_SHAKE_192S_HP            9
#define SLHDSA_SHAKE_192S_A             14
#define SLHDSA_SHAKE_192S_K             17
#define SLHDSA_SHAKE_192S_WOTS_LEN      51

#define SLHDSA_SHAKE_192S_PK_SIZE       48
#define SLHDSA_SHAKE_192S_SK_SIZE       96
#define SLHDSA_SHAKE_192S_SIG_SIZE      16224

/* ===========================================================================
 * SLH-DSA-SHAKE-192f Parameters
 * ===========================================================================
 */

#define SLHDSA_SHAKE_192F_N             24
#define SLHDSA_SHAKE_192F_H             66
#define SLHDSA_SHAKE_192F_D             22
#define SLHDSA_SHAKE_192F_HP            3
#define SLHDSA_SHAKE_192F_A             8
#define SLHDSA_SHAKE_192F_K             33
#define SLHDSA_SHAKE_192F_WOTS_LEN      51

#define SLHDSA_SHAKE_192F_PK_SIZE       48
#define SLHDSA_SHAKE_192F_SK_SIZE       96
#define SLHDSA_SHAKE_192F_SIG_SIZE      35664

/* ===========================================================================
 * SLH-DSA-SHAKE-256s Parameters
 * ===========================================================================
 */

#define SLHDSA_SHAKE_256S_N             32
#define SLHDSA_SHAKE_256S_H             64
#define SLHDSA_SHAKE_256S_D             8
#define SLHDSA_SHAKE_256S_HP            8
#define SLHDSA_SHAKE_256S_A             14
#define SLHDSA_SHAKE_256S_K             22
#define SLHDSA_SHAKE_256S_WOTS_LEN      67

#define SLHDSA_SHAKE_256S_PK_SIZE       64
#define SLHDSA_SHAKE_256S_SK_SIZE       128
#define SLHDSA_SHAKE_256S_SIG_SIZE      29792

/* ===========================================================================
 * SLH-DSA-SHAKE-256f Parameters
 * ===========================================================================
 */

#define SLHDSA_SHAKE_256F_N             32
#define SLHDSA_SHAKE_256F_H             68
#define SLHDSA_SHAKE_256F_D             17
#define SLHDSA_SHAKE_256F_HP            4
#define SLHDSA_SHAKE_256F_A             9
#define SLHDSA_SHAKE_256F_K             35
#define SLHDSA_SHAKE_256F_WOTS_LEN      67

#define SLHDSA_SHAKE_256F_PK_SIZE       64
#define SLHDSA_SHAKE_256F_SK_SIZE       128
#define SLHDSA_SHAKE_256F_SIG_SIZE      49856

/* ===========================================================================
 * Maximum Sizes (for buffer allocation)
 * ===========================================================================
 */

#define SLHDSA_MAX_PK_SIZE              SLHDSA_SHA2_256S_PK_SIZE    /* 64 */
#define SLHDSA_MAX_SK_SIZE              SLHDSA_SHA2_256S_SK_SIZE    /* 128 */
#define SLHDSA_MAX_SIG_SIZE             SLHDSA_SHA2_256F_SIG_SIZE   /* 49856 */
#define SLHDSA_MAX_N                    32

/* ===========================================================================
 * Address Types (for internal tree addressing)
 * ===========================================================================
 */

/* Address type field values */
#define SLHDSA_ADDR_TYPE_WOTS           0
#define SLHDSA_ADDR_TYPE_WOTSPK         1
#define SLHDSA_ADDR_TYPE_HASHTREE       2
#define SLHDSA_ADDR_TYPE_FORSTREE       3
#define SLHDSA_ADDR_TYPE_FORSPK         4
#define SLHDSA_ADDR_TYPE_WOTSPRF        5
#define SLHDSA_ADDR_TYPE_FORSPRF        6

/* Address structure (32 bytes) */
typedef struct {
    uint8_t layer;              /* Layer address */
    uint8_t padding1[3];
    uint64_t tree;              /* Tree address */
    uint8_t type;               /* Address type */
    uint8_t padding2[3];
    uint32_t keypair;           /* Key pair address */
    uint32_t chain;             /* Chain address (WOTS) */
    uint32_t hash;              /* Hash address */
    uint32_t tree_height;       /* Tree height (FORS) */
    uint32_t tree_index;        /* Tree index (FORS) */
} slhdsa_addr_t;

/* ===========================================================================
 * Context Structures
 * ===========================================================================
 */

/**
 * SLH-DSA parameter context
 */
typedef struct {
    slhdsa_variant_t variant;
    
    /* Core parameters */
    uint32_t n;                 /* Security parameter (hash output bytes) */
    uint32_t h;                 /* Total tree height */
    uint32_t d;                 /* Number of layers */
    uint32_t hp;                /* Height per layer (h/d) */
    uint32_t a;                 /* FORS trees */
    uint32_t k;                 /* FORS tree height */
    
    /* Derived parameters */
    uint32_t wots_len;          /* WOTS+ chain length */
    uint32_t wots_bytes;        /* WOTS+ signature bytes */
    uint32_t fors_trees;        /* Number of FORS trees */
    uint32_t fors_height;       /* FORS tree height */
    
    /* Sizes */
    size_t pk_size;             /* Public key size */
    size_t sk_size;             /* Secret key size */
    size_t sig_size;            /* Signature size */
    
    /* Hash function selection */
    bool use_shake;             /* true = SHAKE, false = SHA2 */
} slhdsa_params_t;

/**
 * SLH-DSA keypair (for in-memory operations)
 */
typedef struct {
    slhdsa_variant_t variant;
    uint8_t *pk;                /* Public key */
    uint8_t *sk;                /* Secret key */
    size_t pk_len;
    size_t sk_len;
} slhdsa_keypair_t;

/* ===========================================================================
 * Error Codes
 * ===========================================================================
 */

#define SLHDSA_SUCCESS              0
#define SLHDSA_ERROR                -1
#define SLHDSA_ERROR_INVALID_ARG    -2
#define SLHDSA_ERROR_BUFFER_SIZE    -3
#define SLHDSA_ERROR_VERIFY_FAIL    -4
#define SLHDSA_ERROR_KEYGEN_FAIL    -5
#define SLHDSA_ERROR_RNG_FAIL       -6
#define SLHDSA_ERROR_INVALID_VARIANT -7

/* ===========================================================================
 * Parameter Functions
 * ===========================================================================
 */

/**
 * Get parameters for a variant
 *
 * @param variant   SLH-DSA variant
 * @param params    Output parameter structure
 * @return          0 on success
 */
int slhdsa_get_params(slhdsa_variant_t variant, slhdsa_params_t *params);

/**
 * Get public key size for variant
 */
size_t slhdsa_public_key_size(slhdsa_variant_t variant);

/**
 * Get secret key size for variant
 */
size_t slhdsa_secret_key_size(slhdsa_variant_t variant);

/**
 * Get signature size for variant
 */
size_t slhdsa_signature_size(slhdsa_variant_t variant);

/**
 * Get variant name as string
 */
const char *slhdsa_variant_name(slhdsa_variant_t variant);

/* ===========================================================================
 * Key Generation
 * ===========================================================================
 */

/**
 * Generate SLH-DSA keypair
 *
 * @param variant   Parameter set variant
 * @param pk        Output public key (slhdsa_public_key_size bytes)
 * @param sk        Output secret key (slhdsa_secret_key_size bytes)
 * @return          0 on success
 */
int slhdsa_keygen(slhdsa_variant_t variant, uint8_t *pk, uint8_t *sk);

/**
 * Generate keypair with explicit seed
 *
 * For deterministic key generation (testing/recovery).
 *
 * @param variant   Parameter set variant
 * @param seed      Random seed (3 * n bytes)
 * @param pk        Output public key
 * @param sk        Output secret key
 * @return          0 on success
 */
int slhdsa_keygen_seed(slhdsa_variant_t variant,
                       const uint8_t *seed,
                       uint8_t *pk, uint8_t *sk);

/**
 * Allocate and generate keypair
 *
 * @param variant   Parameter set variant
 * @param keypair   Output keypair structure (allocates memory)
 * @return          0 on success
 */
int slhdsa_keypair_generate(slhdsa_variant_t variant, slhdsa_keypair_t *keypair);

/**
 * Free keypair memory
 *
 * @param keypair   Keypair to free (securely zeroes memory)
 */
void slhdsa_keypair_free(slhdsa_keypair_t *keypair);

/* ===========================================================================
 * Signing
 * ===========================================================================
 */

/**
 * Sign a message
 *
 * @param variant   Parameter set variant
 * @param sk        Secret key
 * @param msg       Message to sign
 * @param msg_len   Message length
 * @param sig       Output signature (slhdsa_signature_size bytes)
 * @param sig_len   Output: actual signature length
 * @return          0 on success
 */
int slhdsa_sign(slhdsa_variant_t variant,
                const uint8_t *sk,
                const uint8_t *msg, size_t msg_len,
                uint8_t *sig, size_t *sig_len);

/**
 * Sign with explicit randomness
 *
 * For deterministic signatures (testing) or additional randomness.
 *
 * @param variant       Parameter set variant
 * @param sk            Secret key
 * @param msg           Message to sign
 * @param msg_len       Message length
 * @param opt_rand      Optional randomness (n bytes, NULL for random)
 * @param sig           Output signature
 * @param sig_len       Output: actual signature length
 * @return              0 on success
 */
int slhdsa_sign_randomized(slhdsa_variant_t variant,
                           const uint8_t *sk,
                           const uint8_t *msg, size_t msg_len,
                           const uint8_t *opt_rand,
                           uint8_t *sig, size_t *sig_len);

/**
 * Sign with context string (FIPS 205 Section 9.2)
 *
 * @param variant   Parameter set variant
 * @param sk        Secret key
 * @param msg       Message to sign
 * @param msg_len   Message length
 * @param ctx       Context string
 * @param ctx_len   Context length (max 255)
 * @param sig       Output signature
 * @param sig_len   Output: actual signature length
 * @return          0 on success
 */
int slhdsa_sign_ctx(slhdsa_variant_t variant,
                    const uint8_t *sk,
                    const uint8_t *msg, size_t msg_len,
                    const uint8_t *ctx, size_t ctx_len,
                    uint8_t *sig, size_t *sig_len);

/**
 * Sign pre-hashed message (HashSLH-DSA)
 *
 * For signing large messages efficiently.
 *
 * @param variant   Parameter set variant
 * @param sk        Secret key
 * @param msg_hash  Pre-hashed message (n bytes)
 * @param oid       Hash function OID
 * @param oid_len   OID length
 * @param sig       Output signature
 * @param sig_len   Output: actual signature length
 * @return          0 on success
 */
int slhdsa_sign_prehash(slhdsa_variant_t variant,
                        const uint8_t *sk,
                        const uint8_t *msg_hash,
                        const uint8_t *oid, size_t oid_len,
                        uint8_t *sig, size_t *sig_len);

/* ===========================================================================
 * Verification
 * ===========================================================================
 */

/**
 * Verify a signature
 *
 * @param variant   Parameter set variant
 * @param pk        Public key
 * @param msg       Original message
 * @param msg_len   Message length
 * @param sig       Signature to verify
 * @param sig_len   Signature length
 * @return          0 if valid, SLHDSA_ERROR_VERIFY_FAIL if invalid
 */
int slhdsa_verify(slhdsa_variant_t variant,
                  const uint8_t *pk,
                  const uint8_t *msg, size_t msg_len,
                  const uint8_t *sig, size_t sig_len);

/**
 * Verify with context string
 */
int slhdsa_verify_ctx(slhdsa_variant_t variant,
                      const uint8_t *pk,
                      const uint8_t *msg, size_t msg_len,
                      const uint8_t *ctx, size_t ctx_len,
                      const uint8_t *sig, size_t sig_len);

/**
 * Verify pre-hashed signature
 */
int slhdsa_verify_prehash(slhdsa_variant_t variant,
                          const uint8_t *pk,
                          const uint8_t *msg_hash,
                          const uint8_t *oid, size_t oid_len,
                          const uint8_t *sig, size_t sig_len);

/* ===========================================================================
 * Internal Components (for advanced use)
 * ===========================================================================
 */

/**
 * WOTS+ key generation
 */
void slhdsa_wots_keygen(const slhdsa_params_t *params,
                        const uint8_t *sk_seed,
                        const uint8_t *pub_seed,
                        slhdsa_addr_t *addr,
                        uint8_t *pk);

/**
 * WOTS+ sign
 */
void slhdsa_wots_sign(const slhdsa_params_t *params,
                      const uint8_t *msg,
                      const uint8_t *sk_seed,
                      const uint8_t *pub_seed,
                      slhdsa_addr_t *addr,
                      uint8_t *sig);

/**
 * WOTS+ public key from signature
 */
void slhdsa_wots_pk_from_sig(const slhdsa_params_t *params,
                             const uint8_t *sig,
                             const uint8_t *msg,
                             const uint8_t *pub_seed,
                             slhdsa_addr_t *addr,
                             uint8_t *pk);

/**
 * FORS sign
 */
void slhdsa_fors_sign(const slhdsa_params_t *params,
                      const uint8_t *msg,
                      const uint8_t *sk_seed,
                      const uint8_t *pub_seed,
                      slhdsa_addr_t *addr,
                      uint8_t *sig);

/**
 * FORS public key from signature
 */
void slhdsa_fors_pk_from_sig(const slhdsa_params_t *params,
                             const uint8_t *sig,
                             const uint8_t *msg,
                             const uint8_t *pub_seed,
                             slhdsa_addr_t *addr,
                             uint8_t *pk);

/* ===========================================================================
 * Hash Functions (internal, for testing)
 * ===========================================================================
 */

/**
 * PRF function (keyed hash)
 */
void slhdsa_prf(const slhdsa_params_t *params,
                const uint8_t *pub_seed,
                const uint8_t *sk_seed,
                const slhdsa_addr_t *addr,
                uint8_t *out);

/**
 * PRF message function
 */
void slhdsa_prf_msg(const slhdsa_params_t *params,
                    const uint8_t *sk_prf,
                    const uint8_t *opt_rand,
                    const uint8_t *msg, size_t msg_len,
                    uint8_t *out);

/**
 * Hash message function (H_msg)
 */
void slhdsa_hash_msg(const slhdsa_params_t *params,
                     const uint8_t *r,
                     const uint8_t *pk,
                     const uint8_t *msg, size_t msg_len,
                     uint8_t *out);

/**
 * Thash function (tweakable hash)
 */
void slhdsa_thash(const slhdsa_params_t *params,
                  const uint8_t *in, size_t in_blocks,
                  const uint8_t *pub_seed,
                  const slhdsa_addr_t *addr,
                  uint8_t *out);

/* ===========================================================================
 * Utility Functions
 * ===========================================================================
 */

/**
 * Initialize address structure
 */
void slhdsa_addr_init(slhdsa_addr_t *addr);

/**
 * Set address layer
 */
void slhdsa_addr_set_layer(slhdsa_addr_t *addr, uint32_t layer);

/**
 * Set address tree
 */
void slhdsa_addr_set_tree(slhdsa_addr_t *addr, uint64_t tree);

/**
 * Set address type
 */
void slhdsa_addr_set_type(slhdsa_addr_t *addr, uint32_t type);

/**
 * Set address keypair
 */
void slhdsa_addr_set_keypair(slhdsa_addr_t *addr, uint32_t keypair);

/**
 * Copy address subtree
 */
void slhdsa_addr_copy_subtree(slhdsa_addr_t *dest, const slhdsa_addr_t *src);

/**
 * Convert address to bytes
 */
void slhdsa_addr_to_bytes(uint8_t *out, const slhdsa_addr_t *addr);

/* ===========================================================================
 * Testing and Validation
 * ===========================================================================
 */

/**
 * Run SLH-DSA self-test
 *
 * Tests all variants with known-answer tests.
 *
 * @return  0 if all tests pass, number of failures otherwise
 */
int slhdsa_self_test(void);

/**
 * Run KAT (Known Answer Test) for specific variant
 *
 * @param variant   Variant to test
 * @return          0 if test passes
 */
int slhdsa_kat_test(slhdsa_variant_t variant);

#endif /* QUANTAVIRT_PQC_SLHDSA_H */
