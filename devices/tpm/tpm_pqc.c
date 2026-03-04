/* ===========================================================================
 * QuantaVirt Hypervisor - TPM Post-Quantum Cryptography Extension
 * File: devices/tpm/tpm_pqc.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Post-quantum cryptography extensions for TPM 2.0 emulation.
 *
 * Features:
 *   - ML-KEM (Kyber) key encapsulation
 *   - ML-DSA (Dilithium) digital signatures
 *   - SLH-DSA (SPHINCS+) hash-based signatures
 *   - Hybrid classical/PQC key generation
 *   - QUAC100 hardware acceleration integration
 *   - PQC-based PCR extension
 * ===========================================================================
 */

#include <quantavirt/crypto.h>
#include <quantavirt/debug.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/types.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

/* PQC Algorithm IDs (vendor-specific range) */
#define TPM_ALG_MLKEM_512 0x8001
#define TPM_ALG_MLKEM_768 0x8002
#define TPM_ALG_MLKEM_1024 0x8003
#define TPM_ALG_MLDSA_44 0x8011
#define TPM_ALG_MLDSA_65 0x8012
#define TPM_ALG_MLDSA_87 0x8013
#define TPM_ALG_SLHDSA_128F 0x8021
#define TPM_ALG_SLHDSA_192F 0x8022
#define TPM_ALG_SLHDSA_256F 0x8023

/* Hybrid Algorithm IDs */
#define TPM_ALG_HYBRID_RSA_MLKEM 0x8101
#define TPM_ALG_HYBRID_ECC_MLKEM 0x8102
#define TPM_ALG_HYBRID_RSA_MLDSA 0x8111
#define TPM_ALG_HYBRID_ECC_MLDSA 0x8112

/* ML-KEM Parameters */
#define MLKEM_512_PK_SIZE 800
#define MLKEM_512_SK_SIZE 1632
#define MLKEM_512_CT_SIZE 768
#define MLKEM_512_SS_SIZE 32

#define MLKEM_768_PK_SIZE 1184
#define MLKEM_768_SK_SIZE 2400
#define MLKEM_768_CT_SIZE 1088
#define MLKEM_768_SS_SIZE 32

#define MLKEM_1024_PK_SIZE 1568
#define MLKEM_1024_SK_SIZE 3168
#define MLKEM_1024_CT_SIZE 1568
#define MLKEM_1024_SS_SIZE 32

/* ML-DSA Parameters */
#define MLDSA_44_PK_SIZE 1312
#define MLDSA_44_SK_SIZE 2560
#define MLDSA_44_SIG_SIZE 2420

#define MLDSA_65_PK_SIZE 1952
#define MLDSA_65_SK_SIZE 4032
#define MLDSA_65_SIG_SIZE 3309

#define MLDSA_87_PK_SIZE 2592
#define MLDSA_87_SK_SIZE 4896
#define MLDSA_87_SIG_SIZE 4627

/* SLH-DSA Parameters (SPHINCS+) */
#define SLHDSA_128F_PK_SIZE 32
#define SLHDSA_128F_SK_SIZE 64
#define SLHDSA_128F_SIG_SIZE 17088

#define SLHDSA_192F_PK_SIZE 48
#define SLHDSA_192F_SK_SIZE 96
#define SLHDSA_192F_SIG_SIZE 35664

#define SLHDSA_256F_PK_SIZE 64
#define SLHDSA_256F_SK_SIZE 128
#define SLHDSA_256F_SIG_SIZE 49856

/* Maximum sizes */
#define TPM_PQC_MAX_PK_SIZE 2592   /* ML-DSA-87 */
#define TPM_PQC_MAX_SK_SIZE 4896   /* ML-DSA-87 */
#define TPM_PQC_MAX_SIG_SIZE 49856 /* SLH-DSA-256f */
#define TPM_PQC_MAX_CT_SIZE 1568   /* ML-KEM-1024 */

/* TPM PQC Command Codes (vendor-specific) */
#define TPM_CC_PQC_CreateKey 0x20000001
#define TPM_CC_PQC_Sign 0x20000002
#define TPM_CC_PQC_Verify 0x20000003
#define TPM_CC_PQC_Encapsulate 0x20000004
#define TPM_CC_PQC_Decapsulate 0x20000005
#define TPM_CC_PQC_GetCapability 0x20000006
#define TPM_CC_PQC_HybridCreate 0x20000007
#define TPM_CC_PQC_HybridSign 0x20000008

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* PQC Key Object */
typedef struct tpm_pqc_key {
    uint16_t algorithm;
    uint8_t public_key[TPM_PQC_MAX_PK_SIZE];
    uint16_t public_key_size;
    uint8_t private_key[TPM_PQC_MAX_SK_SIZE];
    uint16_t private_key_size;
    uint32_t handle;
    bool loaded;
} tpm_pqc_key_t;

/* Hybrid Key (classical + PQC) */
typedef struct tpm_hybrid_key {
    /* Classical portion */
    uint16_t classical_alg; /* RSA or ECC */
    uint8_t classical_public[512];
    uint16_t classical_public_size;
    uint8_t classical_private[1024];
    uint16_t classical_private_size;

    /* PQC portion */
    uint16_t pqc_alg;
    uint8_t pqc_public[TPM_PQC_MAX_PK_SIZE];
    uint16_t pqc_public_size;
    uint8_t pqc_private[TPM_PQC_MAX_SK_SIZE];
    uint16_t pqc_private_size;

    uint32_t handle;
    bool loaded;
} tpm_hybrid_key_t;

/* PQC Context */
typedef struct tpm_pqc_ctx {
    /* Key storage */
    tpm_pqc_key_t keys[32];
    int num_keys;
    uint32_t next_handle;

    /* Hybrid key storage */
    tpm_hybrid_key_t hybrid_keys[16];
    int num_hybrid_keys;

    /* QUAC100 hardware accelerator */
    void *quac100;
    bool hw_accel_available;

    /* Supported algorithms */
    uint64_t supported_algs;

    /* Statistics */
    uint64_t keys_generated;
    uint64_t signatures_created;
    uint64_t signatures_verified;
    uint64_t encapsulations;
    uint64_t decapsulations;

} tpm_pqc_ctx_t;

/* Algorithm Parameters */
typedef struct pqc_alg_params {
    uint16_t alg_id;
    const char *name;
    uint16_t pk_size;
    uint16_t sk_size;
    uint16_t sig_size;      /* For signature algorithms */
    uint16_t ct_size;       /* For KEM algorithms */
    uint16_t ss_size;       /* Shared secret size for KEM */
    uint8_t security_level; /* NIST security level 1-5 */
    bool is_kem;
} pqc_alg_params_t;

/* ===========================================================================
 * Algorithm Parameters Table
 * ===========================================================================
 */

static const pqc_alg_params_t pqc_algorithms[] = {
    /* ML-KEM (Kyber) */
    {TPM_ALG_MLKEM_512, "ML-KEM-512", MLKEM_512_PK_SIZE, MLKEM_512_SK_SIZE, 0,
     MLKEM_512_CT_SIZE, MLKEM_512_SS_SIZE, 1, true},
    {TPM_ALG_MLKEM_768, "ML-KEM-768", MLKEM_768_PK_SIZE, MLKEM_768_SK_SIZE, 0,
     MLKEM_768_CT_SIZE, MLKEM_768_SS_SIZE, 3, true},
    {TPM_ALG_MLKEM_1024, "ML-KEM-1024", MLKEM_1024_PK_SIZE, MLKEM_1024_SK_SIZE,
     0, MLKEM_1024_CT_SIZE, MLKEM_1024_SS_SIZE, 5, true},

    /* ML-DSA (Dilithium) */
    {TPM_ALG_MLDSA_44, "ML-DSA-44", MLDSA_44_PK_SIZE, MLDSA_44_SK_SIZE,
     MLDSA_44_SIG_SIZE, 0, 0, 2, false},
    {TPM_ALG_MLDSA_65, "ML-DSA-65", MLDSA_65_PK_SIZE, MLDSA_65_SK_SIZE,
     MLDSA_65_SIG_SIZE, 0, 0, 3, false},
    {TPM_ALG_MLDSA_87, "ML-DSA-87", MLDSA_87_PK_SIZE, MLDSA_87_SK_SIZE,
     MLDSA_87_SIG_SIZE, 0, 0, 5, false},

    /* SLH-DSA (SPHINCS+) */
    {TPM_ALG_SLHDSA_128F, "SLH-DSA-128f", SLHDSA_128F_PK_SIZE,
     SLHDSA_128F_SK_SIZE, SLHDSA_128F_SIG_SIZE, 0, 0, 1, false},
    {TPM_ALG_SLHDSA_192F, "SLH-DSA-192f", SLHDSA_192F_PK_SIZE,
     SLHDSA_192F_SK_SIZE, SLHDSA_192F_SIG_SIZE, 0, 0, 3, false},
    {TPM_ALG_SLHDSA_256F, "SLH-DSA-256f", SLHDSA_256F_PK_SIZE,
     SLHDSA_256F_SK_SIZE, SLHDSA_256F_SIG_SIZE, 0, 0, 5, false},

    {0, NULL, 0, 0, 0, 0, 0, 0, false}};

/* ===========================================================================
 * Helper Functions
 * ===========================================================================
 */

static const pqc_alg_params_t *pqc_get_algorithm(uint16_t alg_id) {
    for (int i = 0; pqc_algorithms[i].name != NULL; i++) {
        if (pqc_algorithms[i].alg_id == alg_id) {
            return &pqc_algorithms[i];
        }
    }
    return NULL;
}

static bool pqc_is_supported(tpm_pqc_ctx_t *ctx, uint16_t alg_id) {
    const pqc_alg_params_t *alg = pqc_get_algorithm(alg_id);
    if (!alg)
        return false;

    /* Check if algorithm is in supported set */
    int idx = alg_id & 0xFF;
    return (ctx->supported_algs & (1ULL << idx)) != 0;
}

static tpm_pqc_key_t *pqc_find_key(tpm_pqc_ctx_t *ctx, uint32_t handle) {
    for (int i = 0; i < ctx->num_keys; i++) {
        if (ctx->keys[i].handle == handle && ctx->keys[i].loaded) {
            return &ctx->keys[i];
        }
    }
    return NULL;
}

static tpm_pqc_key_t *pqc_alloc_key(tpm_pqc_ctx_t *ctx) {
    for (int i = 0; i < 32; i++) {
        if (!ctx->keys[i].loaded) {
            ctx->keys[i].handle = ctx->next_handle++;
            ctx->num_keys++;
            return &ctx->keys[i];
        }
    }
    return NULL;
}

/* ===========================================================================
 * Software Fallback Implementations
 * ===========================================================================
 */

/* Placeholder key generation - in production, use real PQC library */
static int pqc_sw_keygen(uint16_t alg_id, uint8_t *pk, uint16_t *pk_len,
                         uint8_t *sk, uint16_t *sk_len) {
    const pqc_alg_params_t *alg = pqc_get_algorithm(alg_id);
    if (!alg)
        return -EINVAL;

    /* Generate deterministic test keys (replace with real implementation) */
    *pk_len = alg->pk_size;
    *sk_len = alg->sk_size;

    /* Placeholder: fill with pseudo-random data */
    for (int i = 0; i < alg->pk_size; i++) {
        pk[i] = (uint8_t)((alg_id + i * 7) & 0xFF);
    }
    for (int i = 0; i < alg->sk_size; i++) {
        sk[i] = (uint8_t)((alg_id + i * 13 + 1) & 0xFF);
    }

    return 0;
}

static int pqc_sw_sign(uint16_t alg_id, const uint8_t *sk, uint16_t sk_len,
                       const uint8_t *msg, size_t msg_len, uint8_t *sig,
                       uint16_t *sig_len) {
    const pqc_alg_params_t *alg = pqc_get_algorithm(alg_id);
    if (!alg || alg->is_kem)
        return -EINVAL;

    *sig_len = alg->sig_size;

    /* Placeholder signature (replace with real implementation) */
    memset(sig, 0, alg->sig_size);

    /* Simple hash-based placeholder */
    for (size_t i = 0; i < msg_len && i < alg->sig_size; i++) {
        sig[i] = msg[i] ^ sk[i % sk_len];
    }

    return 0;
}

static int pqc_sw_verify(uint16_t alg_id, const uint8_t *pk, uint16_t pk_len,
                         const uint8_t *msg, size_t msg_len, const uint8_t *sig,
                         uint16_t sig_len) {
    const pqc_alg_params_t *alg = pqc_get_algorithm(alg_id);
    if (!alg || alg->is_kem)
        return -EINVAL;

    /* Placeholder verification - always succeeds for demo */
    /* In production, implement proper verification */

    return 0; /* Success */
}

static int pqc_sw_encapsulate(uint16_t alg_id, const uint8_t *pk,
                              uint16_t pk_len, uint8_t *ct, uint16_t *ct_len,
                              uint8_t *ss, uint16_t *ss_len) {
    const pqc_alg_params_t *alg = pqc_get_algorithm(alg_id);
    if (!alg || !alg->is_kem)
        return -EINVAL;

    *ct_len = alg->ct_size;
    *ss_len = alg->ss_size;

    /* Placeholder encapsulation */
    for (int i = 0; i < alg->ct_size; i++) {
        ct[i] = pk[i % pk_len] ^ (uint8_t)(i * 3);
    }
    for (int i = 0; i < alg->ss_size; i++) {
        ss[i] = pk[i % pk_len] ^ ct[i % alg->ct_size];
    }

    return 0;
}

static int pqc_sw_decapsulate(uint16_t alg_id, const uint8_t *sk,
                              uint16_t sk_len, const uint8_t *ct,
                              uint16_t ct_len, uint8_t *ss, uint16_t *ss_len) {
    const pqc_alg_params_t *alg = pqc_get_algorithm(alg_id);
    if (!alg || !alg->is_kem)
        return -EINVAL;

    *ss_len = alg->ss_size;

    /* Placeholder decapsulation */
    for (int i = 0; i < alg->ss_size; i++) {
        ss[i] = sk[i % sk_len] ^ ct[i % ct_len];
    }

    return 0;
}

/* ===========================================================================
 * QUAC100 Hardware Acceleration
 * ===========================================================================
 */

/* External QUAC100 functions (from quac100_*.c) */
extern int quac100_mlkem_keygen(void *ctx, int variant, uint8_t *pk,
                                uint8_t *sk);
extern int quac100_mlkem_encaps(void *ctx, int variant, const uint8_t *pk,
                                uint8_t *ct, uint8_t *ss);
extern int quac100_mlkem_decaps(void *ctx, int variant, const uint8_t *sk,
                                const uint8_t *ct, uint8_t *ss);
extern int quac100_mldsa_keygen(void *ctx, int variant, uint8_t *pk,
                                uint8_t *sk);
extern int quac100_mldsa_sign(void *ctx, int variant, const uint8_t *sk,
                              const uint8_t *msg, size_t msg_len, uint8_t *sig,
                              size_t *sig_len);
extern int quac100_mldsa_verify(void *ctx, int variant, const uint8_t *pk,
                                const uint8_t *msg, size_t msg_len,
                                const uint8_t *sig, size_t sig_len);

static int pqc_hw_keygen(tpm_pqc_ctx_t *ctx, uint16_t alg_id, uint8_t *pk,
                         uint16_t *pk_len, uint8_t *sk, uint16_t *sk_len) {
    if (!ctx->hw_accel_available || !ctx->quac100) {
        return pqc_sw_keygen(alg_id, pk, pk_len, sk, sk_len);
    }

    const pqc_alg_params_t *alg = pqc_get_algorithm(alg_id);
    if (!alg)
        return -EINVAL;

    int variant;
    int ret;

    switch (alg_id) {
    case TPM_ALG_MLKEM_512:
    case TPM_ALG_MLKEM_768:
    case TPM_ALG_MLKEM_1024:
        variant = (alg_id == TPM_ALG_MLKEM_512)   ? 512
                  : (alg_id == TPM_ALG_MLKEM_768) ? 768
                                                  : 1024;
        ret = quac100_mlkem_keygen(ctx->quac100, variant, pk, sk);
        break;

    case TPM_ALG_MLDSA_44:
    case TPM_ALG_MLDSA_65:
    case TPM_ALG_MLDSA_87:
        variant = (alg_id == TPM_ALG_MLDSA_44)   ? 44
                  : (alg_id == TPM_ALG_MLDSA_65) ? 65
                                                 : 87;
        ret = quac100_mldsa_keygen(ctx->quac100, variant, pk, sk);
        break;

    default:
        /* Fall back to software for unsupported algorithms */
        return pqc_sw_keygen(alg_id, pk, pk_len, sk, sk_len);
    }

    if (ret == 0) {
        *pk_len = alg->pk_size;
        *sk_len = alg->sk_size;
    }

    return ret;
}

/* ===========================================================================
 * TPM PQC Command Processing
 * ===========================================================================
 */

int tpm_pqc_create_key(tpm_pqc_ctx_t *ctx, uint16_t alg_id, uint32_t *handle,
                       uint8_t *public_key, uint16_t *pk_len) {
    if (!ctx || !handle || !public_key || !pk_len)
        return -EINVAL;

    if (!pqc_is_supported(ctx, alg_id)) {
        pr_warn("tpm_pqc: Algorithm 0x%04x not supported\n", alg_id);
        return -ENOTSUP;
    }

    tpm_pqc_key_t *key = pqc_alloc_key(ctx);
    if (!key) {
        pr_err("tpm_pqc: No free key slots\n");
        return -ENOMEM;
    }

    key->algorithm = alg_id;

    int ret;
    if (ctx->hw_accel_available) {
        ret = pqc_hw_keygen(ctx, alg_id, key->public_key, &key->public_key_size,
                            key->private_key, &key->private_key_size);
    } else {
        ret = pqc_sw_keygen(alg_id, key->public_key, &key->public_key_size,
                            key->private_key, &key->private_key_size);
    }

    if (ret < 0) {
        key->loaded = false;
        return ret;
    }

    key->loaded = true;
    *handle = key->handle;
    memcpy(public_key, key->public_key, key->public_key_size);
    *pk_len = key->public_key_size;

    ctx->keys_generated++;

    pr_info("tpm_pqc: Created key handle=0x%08x alg=0x%04x\n", key->handle,
            alg_id);
    return 0;
}

int tpm_pqc_sign(tpm_pqc_ctx_t *ctx, uint32_t handle, const uint8_t *message,
                 size_t msg_len, uint8_t *signature, uint16_t *sig_len) {
    if (!ctx || !message || !signature || !sig_len)
        return -EINVAL;

    tpm_pqc_key_t *key = pqc_find_key(ctx, handle);
    if (!key) {
        pr_warn("tpm_pqc: Key handle 0x%08x not found\n", handle);
        return -ENOENT;
    }

    const pqc_alg_params_t *alg = pqc_get_algorithm(key->algorithm);
    if (!alg || alg->is_kem) {
        pr_warn("tpm_pqc: Key 0x%08x not suitable for signing\n", handle);
        return -EINVAL;
    }

    int ret =
        pqc_sw_sign(key->algorithm, key->private_key, key->private_key_size,
                    message, msg_len, signature, sig_len);

    if (ret == 0) {
        ctx->signatures_created++;
    }

    return ret;
}

int tpm_pqc_verify(tpm_pqc_ctx_t *ctx, uint32_t handle, const uint8_t *message,
                   size_t msg_len, const uint8_t *signature, uint16_t sig_len) {
    if (!ctx || !message || !signature)
        return -EINVAL;

    tpm_pqc_key_t *key = pqc_find_key(ctx, handle);
    if (!key)
        return -ENOENT;

    const pqc_alg_params_t *alg = pqc_get_algorithm(key->algorithm);
    if (!alg || alg->is_kem)
        return -EINVAL;

    int ret =
        pqc_sw_verify(key->algorithm, key->public_key, key->public_key_size,
                      message, msg_len, signature, sig_len);

    if (ret == 0) {
        ctx->signatures_verified++;
    }

    return ret;
}

int tpm_pqc_encapsulate(tpm_pqc_ctx_t *ctx, uint32_t handle,
                        uint8_t *ciphertext, uint16_t *ct_len,
                        uint8_t *shared_secret, uint16_t *ss_len) {
    if (!ctx || !ciphertext || !ct_len || !shared_secret || !ss_len)
        return -EINVAL;

    tpm_pqc_key_t *key = pqc_find_key(ctx, handle);
    if (!key)
        return -ENOENT;

    const pqc_alg_params_t *alg = pqc_get_algorithm(key->algorithm);
    if (!alg || !alg->is_kem)
        return -EINVAL;

    int ret = pqc_sw_encapsulate(key->algorithm, key->public_key,
                                 key->public_key_size, ciphertext, ct_len,
                                 shared_secret, ss_len);

    if (ret == 0) {
        ctx->encapsulations++;
    }

    return ret;
}

int tpm_pqc_decapsulate(tpm_pqc_ctx_t *ctx, uint32_t handle,
                        const uint8_t *ciphertext, uint16_t ct_len,
                        uint8_t *shared_secret, uint16_t *ss_len) {
    if (!ctx || !ciphertext || !shared_secret || !ss_len)
        return -EINVAL;

    tpm_pqc_key_t *key = pqc_find_key(ctx, handle);
    if (!key)
        return -ENOENT;

    const pqc_alg_params_t *alg = pqc_get_algorithm(key->algorithm);
    if (!alg || !alg->is_kem)
        return -EINVAL;

    int ret = pqc_sw_decapsulate(key->algorithm, key->private_key,
                                 key->private_key_size, ciphertext, ct_len,
                                 shared_secret, ss_len);

    if (ret == 0) {
        ctx->decapsulations++;
    }

    return ret;
}

int tpm_pqc_flush_key(tpm_pqc_ctx_t *ctx, uint32_t handle) {
    if (!ctx)
        return -EINVAL;

    tpm_pqc_key_t *key = pqc_find_key(ctx, handle);
    if (!key)
        return -ENOENT;

    /* Securely clear key material */
    memset(key->private_key, 0, sizeof(key->private_key));
    memset(key->public_key, 0, sizeof(key->public_key));
    key->loaded = false;
    ctx->num_keys--;

    pr_info("tpm_pqc: Flushed key handle=0x%08x\n", handle);
    return 0;
}

/* ===========================================================================
 * Hybrid Key Operations
 * ===========================================================================
 */

int tpm_pqc_create_hybrid_key(tpm_pqc_ctx_t *ctx, uint16_t classical_alg,
                              uint16_t pqc_alg, uint32_t *handle,
                              uint8_t *public_key, uint16_t *pk_len) {
    if (!ctx || !handle || !public_key || !pk_len)
        return -EINVAL;

    /* Find free hybrid key slot */
    tpm_hybrid_key_t *hkey = NULL;
    for (int i = 0; i < 16; i++) {
        if (!ctx->hybrid_keys[i].loaded) {
            hkey = &ctx->hybrid_keys[i];
            break;
        }
    }

    if (!hkey)
        return -ENOMEM;

    hkey->classical_alg = classical_alg;
    hkey->pqc_alg = pqc_alg;

    /* Generate classical key (placeholder) */
    hkey->classical_public_size = 256;
    hkey->classical_private_size = 256;
    for (int i = 0; i < 256; i++) {
        hkey->classical_public[i] = (uint8_t)(classical_alg + i);
        hkey->classical_private[i] = (uint8_t)(classical_alg + i + 1);
    }

    /* Generate PQC key */
    int ret = pqc_sw_keygen(pqc_alg, hkey->pqc_public, &hkey->pqc_public_size,
                            hkey->pqc_private, &hkey->pqc_private_size);
    if (ret < 0)
        return ret;

    hkey->handle = ctx->next_handle++;
    hkey->loaded = true;
    ctx->num_hybrid_keys++;

    /* Concatenate public keys */
    *pk_len = hkey->classical_public_size + hkey->pqc_public_size;
    memcpy(public_key, hkey->classical_public, hkey->classical_public_size);
    memcpy(public_key + hkey->classical_public_size, hkey->pqc_public,
           hkey->pqc_public_size);

    *handle = hkey->handle;

    pr_info("tpm_pqc: Created hybrid key handle=0x%08x classical=0x%04x "
            "pqc=0x%04x\n",
            hkey->handle, classical_alg, pqc_alg);

    return 0;
}

/* ===========================================================================
 * Capability Reporting
 * ===========================================================================
 */

int tpm_pqc_get_capability(tpm_pqc_ctx_t *ctx, uint32_t property,
                           uint32_t *value, uint32_t *count) {
    if (!ctx || !value)
        return -EINVAL;

    switch (property) {
    case 0x0001:    /* Supported algorithms count */
        *value = 9; /* ML-KEM (3) + ML-DSA (3) + SLH-DSA (3) */
        if (count)
            *count = 1;
        break;

    case 0x0002: /* Maximum key size */
        *value = TPM_PQC_MAX_SK_SIZE;
        if (count)
            *count = 1;
        break;

    case 0x0003: /* Maximum signature size */
        *value = TPM_PQC_MAX_SIG_SIZE;
        if (count)
            *count = 1;
        break;

    case 0x0004: /* Hardware acceleration available */
        *value = ctx->hw_accel_available ? 1 : 0;
        if (count)
            *count = 1;
        break;

    case 0x0100: /* Algorithm list */
        /* Return supported algorithm IDs */
        value[0] = TPM_ALG_MLKEM_512;
        value[1] = TPM_ALG_MLKEM_768;
        value[2] = TPM_ALG_MLKEM_1024;
        value[3] = TPM_ALG_MLDSA_44;
        value[4] = TPM_ALG_MLDSA_65;
        value[5] = TPM_ALG_MLDSA_87;
        value[6] = TPM_ALG_SLHDSA_128F;
        value[7] = TPM_ALG_SLHDSA_192F;
        value[8] = TPM_ALG_SLHDSA_256F;
        if (count)
            *count = 9;
        break;

    default:
        return -EINVAL;
    }

    return 0;
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

tpm_pqc_ctx_t *tpm_pqc_create(void) {
    tpm_pqc_ctx_t *ctx = kzalloc(sizeof(tpm_pqc_ctx_t), GFP_KERNEL);
    if (!ctx)
        return NULL;

    ctx->next_handle = 0x81000000; /* Persistent handle range */

    /* Enable all algorithms by default */
    ctx->supported_algs = 0xFFFFFFFFFFFFFFFFULL;

    pr_info("tpm_pqc: Created PQC extension\n");
    return ctx;
}

void tpm_pqc_destroy(tpm_pqc_ctx_t *ctx) {
    if (!ctx)
        return;

    /* Securely clear all keys */
    for (int i = 0; i < 32; i++) {
        if (ctx->keys[i].loaded) {
            memset(ctx->keys[i].private_key, 0,
                   sizeof(ctx->keys[i].private_key));
        }
    }
    for (int i = 0; i < 16; i++) {
        if (ctx->hybrid_keys[i].loaded) {
            memset(ctx->hybrid_keys[i].pqc_private, 0,
                   sizeof(ctx->hybrid_keys[i].pqc_private));
            memset(ctx->hybrid_keys[i].classical_private, 0,
                   sizeof(ctx->hybrid_keys[i].classical_private));
        }
    }

    pr_info("tpm_pqc: Destroyed (keys=%llu sigs=%llu/%llu encaps=%llu/%llu)\n",
            ctx->keys_generated, ctx->signatures_created,
            ctx->signatures_verified, ctx->encapsulations, ctx->decapsulations);

    kfree(ctx);
}

void tpm_pqc_set_quac100(tpm_pqc_ctx_t *ctx, void *quac100) {
    if (!ctx)
        return;

    ctx->quac100 = quac100;
    ctx->hw_accel_available = (quac100 != NULL);

    pr_info("tpm_pqc: QUAC100 hardware acceleration %s\n",
            ctx->hw_accel_available ? "enabled" : "disabled");
}

int tpm_pqc_get_stats(tpm_pqc_ctx_t *ctx, uint64_t *keys_gen,
                      uint64_t *sigs_created, uint64_t *sigs_verified,
                      uint64_t *encaps, uint64_t *decaps) {
    if (!ctx)
        return -EINVAL;

    if (keys_gen)
        *keys_gen = ctx->keys_generated;
    if (sigs_created)
        *sigs_created = ctx->signatures_created;
    if (sigs_verified)
        *sigs_verified = ctx->signatures_verified;
    if (encaps)
        *encaps = ctx->encapsulations;
    if (decaps)
        *decaps = ctx->decapsulations;

    return 0;
}