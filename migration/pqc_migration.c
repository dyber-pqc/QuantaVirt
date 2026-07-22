/* ===========================================================================
 * QuantaVirt Hypervisor - PQC-Secured Migration
 * File: migration/pqc_migration.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Post-quantum cryptographic protection for VM live migration.
 *
 * Provides end-to-end confidentiality, integrity, and authenticity
 * for migration data using FIPS 203/204 algorithms:
 * - ML-KEM (FIPS 203): Key encapsulation for symmetric key agreement
 * - ML-DSA (FIPS 204): Digital signatures on migration manifest
 * - AES-256-GCM: Symmetric encryption with derived session keys
 * - HKDF: Key derivation from ML-KEM shared secret
 *
 * Features:
 * - ML-KEM key encapsulation handshake with target host
 * - Session key derivation from shared secret
 * - AES-256-GCM encryption/decryption of migration data
 * - ML-DSA signature on migration manifest
 * - Key rotation during long migrations
 * - Integrity verification of transferred state
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/log.h>
#include <pqc/crypto.h>
#include <pqc/mlkem.h>
#include <pqc/mldsa.h>
#include <pqc/sha3.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define PQC_MIG_SESSION_KEY_SIZE        32      /* AES-256 key size */
#define PQC_MIG_IV_SIZE                 12      /* GCM nonce size */
#define PQC_MIG_TAG_SIZE                16      /* GCM tag size */
#define PQC_MIG_KEY_ROTATION_BYTES      (1ULL << 30)  /* Rekey every 1 GB */
#define PQC_MIG_KEY_ROTATION_INTERVAL   (64ULL * 1024 * 1024)
#define PQC_MIG_MAX_MANIFEST_SIZE       (64 * 1024)   /* 64 KB max manifest */
#define PQC_MIG_HKDF_INFO_LEN          32
#define PQC_MIG_NONCE_COUNTER_MAX       0xFFFFFFFFULL

/* Key derivation labels */
#define PQC_MIG_LABEL_ENCRYPT   "quantavirt-migration-encrypt-v1"
#define PQC_MIG_LABEL_AUTH      "quantavirt-migration-auth-v1"
#define PQC_MIG_LABEL_REKEY     "quantavirt-migration-rekey-v1"
/*
 * Direction-separated encryption-key labels. The two peers derive DIFFERENT
 * keys for each direction from the same shared secret, so the source's send
 * key equals the target's receive key and vice versa. This prevents AES-GCM
 * (key, nonce) reuse across directions (both sides start the nonce counter at
 * 0), which would otherwise be catastrophic.
 */
#define PQC_MIG_LABEL_ENC_S2T   "quantavirt-migration-encrypt-s2t-v1"
#define PQC_MIG_LABEL_ENC_T2S   "quantavirt-migration-encrypt-t2s-v1"

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/**
 * PQC migration handshake message
 */
typedef struct {
    uint8_t     mlkem_public_key[MLKEM_MAX_PUBLIC_KEY_SIZE];
    uint32_t    pk_size;
    uint32_t    mlkem_variant;
    uint32_t    mldsa_variant;
    uint8_t     mldsa_public_key[MLDSA_MAX_PUBLIC_KEY_SIZE];
    uint32_t    mldsa_pk_size;
    uint8_t     nonce[32];          /* Random nonce for freshness */
} __attribute__((packed)) pqc_mig_handshake_t;

/**
 * PQC migration handshake response
 */
typedef struct {
    uint8_t     mlkem_ciphertext[MLKEM_MAX_CIPHERTEXT_SIZE];
    uint32_t    ct_size;
    uint8_t     signature[MLDSA_MAX_SIGNATURE_SIZE];
    uint32_t    sig_size;
    uint8_t     nonce[32];          /* Response nonce */
} __attribute__((packed)) pqc_mig_handshake_resp_t;

/**
 * Session key material derived from ML-KEM shared secret
 */
typedef struct {
    uint8_t     encrypt_key[PQC_MIG_SESSION_KEY_SIZE];  /* our send direction */
    uint8_t     decrypt_key[PQC_MIG_SESSION_KEY_SIZE];  /* our recv direction */
    uint8_t     auth_key[PQC_MIG_SESSION_KEY_SIZE];
    uint64_t    nonce_counter;
    uint64_t    bytes_encrypted;
    uint32_t    key_generation;     /* Incremented on each rekey */
} pqc_mig_session_keys_t;

/**
 * Encrypted data frame header
 */
typedef struct {
    uint32_t    key_generation;     /* Which key was used */
    uint8_t     iv[PQC_MIG_IV_SIZE];
    uint32_t    plaintext_len;
    uint32_t    ciphertext_len;
    uint8_t     tag[PQC_MIG_TAG_SIZE];
} __attribute__((packed)) pqc_mig_frame_hdr_t;

/**
 * Migration manifest for integrity verification
 */
typedef struct {
    uint64_t    vm_id;
    uint64_t    guest_ram_size;
    uint64_t    total_pages;
    uint64_t    pages_transferred;
    uint8_t     ram_hash[SHA3_256_SIZE];     /* SHA3-256 of all RAM */
    uint8_t     device_state_hash[SHA3_256_SIZE];
    uint8_t     vcpu_state_hash[SHA3_256_SIZE];
    uint64_t    timestamp_ns;
    uint32_t    version;
} __attribute__((packed)) pqc_mig_manifest_t;

/**
 * PQC migration statistics
 */
typedef struct {
    uint64_t    bytes_encrypted;
    uint64_t    bytes_decrypted;
    uint64_t    frames_encrypted;
    uint64_t    frames_decrypted;
    uint64_t    rekeys_performed;
    uint64_t    signatures_generated;
    uint64_t    signatures_verified;
    uint64_t    handshakes_completed;
    uint64_t    errors;
} pqc_mig_stats_t;

/**
 * PQC migration context
 */
typedef struct {
    /* ML-KEM key pair (source generates, target decapsulates) */
    mlkem_variant_t     mlkem_variant;
    uint8_t             mlkem_pk[MLKEM_MAX_PUBLIC_KEY_SIZE];
    uint8_t             mlkem_sk[MLKEM_MAX_SECRET_KEY_SIZE];
    uint32_t            mlkem_pk_size;
    uint32_t            mlkem_sk_size;

    /* ML-DSA key pair (for signing manifest) */
    mldsa_variant_t     mldsa_variant;
    uint8_t             mldsa_pk[MLDSA_MAX_PUBLIC_KEY_SIZE];
    uint8_t             mldsa_sk[MLDSA_MAX_SECRET_KEY_SIZE];
    uint32_t            mldsa_pk_size;
    uint32_t            mldsa_sk_size;

    /* Peer's public keys (received during handshake) */
    uint8_t             peer_mlkem_pk[MLKEM_MAX_PUBLIC_KEY_SIZE];
    uint32_t            peer_mlkem_pk_size;
    uint8_t             peer_mldsa_pk[MLDSA_MAX_PUBLIC_KEY_SIZE];
    uint32_t            peer_mldsa_pk_size;
    /*
     * True once the peer's ML-DSA key has been provisioned out-of-band as a
     * trust anchor (see pqc_migration_set_peer_pubkey). The source refuses to
     * complete a handshake unless this is set, so the peer's signature is never
     * verified against an unauthenticated (attacker-supplied) key.
     */
    bool                peer_key_pinned;

    /* Shared secret from ML-KEM */
    uint8_t             shared_secret[MLKEM_SHARED_SECRET_SIZE];
    bool                secret_established;

    /* Session keys derived from shared secret */
    pqc_mig_session_keys_t session;

    /* State */
    bool                is_source;
    bool                handshake_done;
    bool                initialized;

    /* Statistics */
    pqc_mig_stats_t     stats;
} pqc_mig_ctx_t;

/* Forward declarations */
int pqc_migration_rekey(pqc_mig_ctx_t *ctx);

/* ===========================================================================
 * Internal Helpers
 * ===========================================================================
 */

/*
 * Build the signed handshake transcript that binds the ML-KEM ciphertext to
 * both handshake nonces:
 *
 *     transcript = ciphertext || source_nonce || response_nonce
 *
 * Signing/verifying this transcript (instead of the bare ciphertext) makes the
 * ML-DSA signature cover the full session context, defeating replay and
 * ciphertext-substitution attacks. Returns the transcript length, or -EINVAL
 * if it would not fit @out_cap.
 */
static int pqc_mig_build_transcript(uint8_t *out, size_t out_cap,
                                    const uint8_t *ct, uint32_t ct_size,
                                    const uint8_t *src_nonce,
                                    const uint8_t *resp_nonce,
                                    uint32_t nonce_len)
{
    size_t n = 0;
    size_t total = (size_t)ct_size + (size_t)nonce_len * 2;

    if (!out || !ct || !src_nonce || !resp_nonce || total > out_cap)
        return -EINVAL;

    for (uint32_t i = 0; i < ct_size; i++)
        out[n++] = ct[i];
    for (uint32_t i = 0; i < nonce_len; i++)
        out[n++] = src_nonce[i];
    for (uint32_t i = 0; i < nonce_len; i++)
        out[n++] = resp_nonce[i];

    return (int)total;
}

/**
 * Derive session keys from ML-KEM shared secret using HKDF
 */
static int pqc_mig_derive_keys(pqc_mig_ctx_t *ctx)
{
    int ret;

    if (!ctx || !ctx->secret_established)
        return -EINVAL;

    /*
     * Derive direction-separated send/receive keys. The source sends on the
     * s2t key and receives on the t2s key; the target is the mirror image, so
     * each side's send key equals the other's receive key. This guarantees the
     * two directions never share an AES-GCM key, eliminating (key, nonce)
     * reuse even though both peers start their nonce counter at 0.
     */
    const char *send_label = ctx->is_source
        ? PQC_MIG_LABEL_ENC_S2T : PQC_MIG_LABEL_ENC_T2S;
    const char *recv_label = ctx->is_source
        ? PQC_MIG_LABEL_ENC_T2S : PQC_MIG_LABEL_ENC_S2T;

    /* Both direction labels are the same length (compile-time checked). */
    const size_t label_len = sizeof(PQC_MIG_LABEL_ENC_S2T) - 1;
    _Static_assert(sizeof(PQC_MIG_LABEL_ENC_S2T) == sizeof(PQC_MIG_LABEL_ENC_T2S),
                   "directional key labels must be equal length");

    /* Derive our send (encryption) key */
    ret = crypto_hkdf(NULL, 0,
                      ctx->shared_secret, MLKEM_SHARED_SECRET_SIZE,
                      (const uint8_t *)send_label,
                      label_len,
                      ctx->session.encrypt_key,
                      PQC_MIG_SESSION_KEY_SIZE);
    if (ret < 0) {
        pr_err("pqc_migration: failed to derive encryption key: %d\n",
               ret);
        return ret;
    }

    /* Derive our receive (decryption) key */
    ret = crypto_hkdf(NULL, 0,
                      ctx->shared_secret, MLKEM_SHARED_SECRET_SIZE,
                      (const uint8_t *)recv_label,
                      label_len,
                      ctx->session.decrypt_key,
                      PQC_MIG_SESSION_KEY_SIZE);
    if (ret < 0) {
        pr_err("pqc_migration: failed to derive decryption key: %d\n",
               ret);
        return ret;
    }

    /* Derive authentication key */
    ret = crypto_hkdf(NULL, 0,
                      ctx->shared_secret, MLKEM_SHARED_SECRET_SIZE,
                      (const uint8_t *)PQC_MIG_LABEL_AUTH,
                      sizeof(PQC_MIG_LABEL_AUTH) - 1,
                      ctx->session.auth_key,
                      PQC_MIG_SESSION_KEY_SIZE);
    if (ret < 0) {
        pr_err("pqc_migration: failed to derive auth key: %d\n", ret);
        return ret;
    }

    ctx->session.nonce_counter = 0;
    ctx->session.bytes_encrypted = 0;
    ctx->session.key_generation = 0;

    pr_info("pqc_migration: session keys derived successfully\n");
    return 0;
}

/**
 * Generate nonce from counter (deterministic, non-repeating)
 */
static void pqc_mig_generate_nonce(pqc_mig_ctx_t *ctx,
                                   uint8_t nonce[PQC_MIG_IV_SIZE])
{
    uint64_t counter;

    if (!ctx || !nonce)
        return;

    counter = ctx->session.nonce_counter++;

    /* Nonce = key_generation (4 bytes) || counter (8 bytes) */
    nonce[0] = (uint8_t)(ctx->session.key_generation >> 24);
    nonce[1] = (uint8_t)(ctx->session.key_generation >> 16);
    nonce[2] = (uint8_t)(ctx->session.key_generation >> 8);
    nonce[3] = (uint8_t)(ctx->session.key_generation);
    nonce[4] = (uint8_t)(counter >> 56);
    nonce[5] = (uint8_t)(counter >> 48);
    nonce[6] = (uint8_t)(counter >> 40);
    nonce[7] = (uint8_t)(counter >> 32);
    nonce[8] = (uint8_t)(counter >> 24);
    nonce[9] = (uint8_t)(counter >> 16);
    nonce[10] = (uint8_t)(counter >> 8);
    nonce[11] = (uint8_t)(counter);
}

/**
 * Check if key rotation is needed
 */
static bool pqc_mig_needs_rekey(pqc_mig_ctx_t *ctx)
{
    if (!ctx)
        return false;

    return (ctx->session.bytes_encrypted >= PQC_MIG_KEY_ROTATION_BYTES) ||
           (ctx->session.nonce_counter >= PQC_MIG_NONCE_COUNTER_MAX);
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

/**
 * Initialize PQC migration security context
 *
 * Generates ML-KEM and ML-DSA key pairs for this host.
 *
 * @param is_source     true if this is the source (sender)
 * @return              Allocated context, or NULL on failure
 */
pqc_mig_ctx_t *pqc_migration_init(bool is_source)
{
    pqc_mig_ctx_t *ctx;
    int ret;

    ctx = kzalloc(sizeof(*ctx), 0);
    if (!ctx) {
        pr_err("pqc_migration: failed to allocate context\n");
        return NULL;
    }

    ctx->is_source = is_source;
    ctx->mlkem_variant = MLKEM_1024;    /* Security Level 5 */
    ctx->mldsa_variant = MLDSA_65;      /* Security Level 3 */

    /* Generate ML-KEM keypair */
    ctx->mlkem_pk_size = (uint32_t)mlkem_public_key_size(ctx->mlkem_variant);
    ctx->mlkem_sk_size = (uint32_t)mlkem_secret_key_size(ctx->mlkem_variant);

    ret = mlkem_keygen(ctx->mlkem_variant, ctx->mlkem_pk, ctx->mlkem_sk);
    if (ret < 0) {
        pr_err("pqc_migration: ML-KEM keygen failed: %d\n", ret);
        kfree(ctx);
        return NULL;
    }

    /* Generate ML-DSA keypair */
    ctx->mldsa_pk_size = (uint32_t)mldsa_public_key_size(ctx->mldsa_variant);
    ctx->mldsa_sk_size = (uint32_t)mldsa_secret_key_size(ctx->mldsa_variant);

    ret = mldsa_keygen(ctx->mldsa_variant, ctx->mldsa_pk, ctx->mldsa_sk);
    if (ret < 0) {
        pr_err("pqc_migration: ML-DSA keygen failed: %d\n", ret);
        crypto_secure_zero(ctx->mlkem_sk, sizeof(ctx->mlkem_sk));
        kfree(ctx);
        return NULL;
    }

    ctx->secret_established = false;
    ctx->handshake_done = false;
    ctx->initialized = true;

    pr_info("pqc_migration: initialized (%s) - ML-KEM-%u, ML-DSA-%u\n",
            is_source ? "source" : "target",
            (ctx->mlkem_variant == MLKEM_1024) ? 1024 :
            (ctx->mlkem_variant == MLKEM_768) ? 768 : 512,
            (ctx->mldsa_variant == MLDSA_87) ? 87 :
            (ctx->mldsa_variant == MLDSA_65) ? 65 : 44);

    return ctx;
}

/**
 * Clean up PQC migration context
 *
 * Securely zeroes all key material before freeing.
 *
 * @param ctx   PQC migration context
 */
void pqc_migration_cleanup(pqc_mig_ctx_t *ctx)
{
    if (!ctx)
        return;

    /* Securely zero all sensitive key material */
    crypto_secure_zero(ctx->mlkem_sk, sizeof(ctx->mlkem_sk));
    crypto_secure_zero(ctx->mldsa_sk, sizeof(ctx->mldsa_sk));
    crypto_secure_zero(ctx->shared_secret, sizeof(ctx->shared_secret));
    crypto_secure_zero(ctx->session.encrypt_key,
                       sizeof(ctx->session.encrypt_key));
    crypto_secure_zero(ctx->session.decrypt_key,
                       sizeof(ctx->session.decrypt_key));
    crypto_secure_zero(ctx->session.auth_key,
                       sizeof(ctx->session.auth_key));

    ctx->initialized = false;
    kfree(ctx);

    pr_debug("pqc_migration: cleaned up (keys zeroed)\n");
}

/**
 * Provision the peer's ML-DSA public key as an out-of-band trust anchor.
 *
 * This MUST be called before pqc_migration_handshake() on the source side so
 * the peer's handshake signature is verified against a known-good key rather
 * than an unauthenticated one supplied on the wire (which would allow a MITM
 * to forge the handshake). On the target side it is optional: if set, the
 * source key presented on the wire must match this anchor exactly.
 *
 * @param ctx           PQC migration context
 * @param mldsa_pk      Peer's ML-DSA public key (obtained out-of-band)
 * @param mldsa_pk_size Length of @mldsa_pk in bytes
 * @return              0 on success, negative errno on failure
 */
int pqc_migration_set_peer_pubkey(pqc_mig_ctx_t *ctx,
                                  const uint8_t *mldsa_pk,
                                  uint32_t mldsa_pk_size)
{
    if (!ctx || !mldsa_pk)
        return -EINVAL;

    if (mldsa_pk_size == 0 ||
        mldsa_pk_size > sizeof(ctx->peer_mldsa_pk) ||
        mldsa_pk_size != mldsa_public_key_size(ctx->mldsa_variant))
        return -EINVAL;

    for (uint32_t i = 0; i < mldsa_pk_size; i++)
        ctx->peer_mldsa_pk[i] = mldsa_pk[i];
    ctx->peer_mldsa_pk_size = mldsa_pk_size;
    ctx->peer_key_pinned = true;

    pr_info("pqc_migration: peer ML-DSA trust anchor provisioned (%u bytes)\n",
            mldsa_pk_size);
    return 0;
}

/**
 * Perform ML-KEM key encapsulation handshake
 *
 * Source side:
 *   1. Sends its ML-KEM public key and ML-DSA public key
 *   2. Receives ciphertext from target
 *   3. Decapsulates to obtain shared secret
 *
 * Target side:
 *   1. Receives source's ML-KEM public key
 *   2. Encapsulates to generate shared secret + ciphertext
 *   3. Sends ciphertext (signed) back to source
 *
 * @param ctx       PQC migration context
 * @param send_fn   Function to send data to peer
 * @param recv_fn   Function to receive data from peer
 * @param io_ctx    Opaque context for send/recv functions
 * @return          0 on success, negative errno on failure
 */
int pqc_migration_handshake(pqc_mig_ctx_t *ctx,
                            int (*send_fn)(void *, const void *, size_t),
                            int (*recv_fn)(void *, void *, size_t),
                            void *io_ctx)
{
    int ret;

    if (!ctx || !ctx->initialized || !send_fn || !recv_fn)
        return -EINVAL;

    if (ctx->handshake_done) {
        pr_warn("pqc_migration: handshake already completed\n");
        return 0;
    }

    pr_info("pqc_migration: starting handshake as %s\n",
            ctx->is_source ? "source" : "target");

    if (ctx->is_source) {
        /* Source: send public keys, receive ciphertext */
        pqc_mig_handshake_t hs_msg;
        pqc_mig_handshake_resp_t hs_resp;

        /* Prepare handshake message */
        for (uint32_t i = 0; i < ctx->mlkem_pk_size; i++)
            hs_msg.mlkem_public_key[i] = ctx->mlkem_pk[i];
        hs_msg.pk_size = ctx->mlkem_pk_size;
        hs_msg.mlkem_variant = (uint32_t)ctx->mlkem_variant;
        hs_msg.mldsa_variant = (uint32_t)ctx->mldsa_variant;
        for (uint32_t i = 0; i < ctx->mldsa_pk_size; i++)
            hs_msg.mldsa_public_key[i] = ctx->mldsa_pk[i];
        hs_msg.mldsa_pk_size = ctx->mldsa_pk_size;

        /* Generate random nonce */
        ret = crypto_random_bytes(hs_msg.nonce, sizeof(hs_msg.nonce));
        if (ret < 0) {
            pr_err("pqc_migration: failed to generate nonce: %d\n", ret);
            return ret;
        }

        /* Send handshake message */
        ret = send_fn(io_ctx, &hs_msg, sizeof(hs_msg));
        if (ret < 0) {
            pr_err("pqc_migration: failed to send handshake: %d\n", ret);
            return ret;
        }

        /* Receive handshake response */
        ret = recv_fn(io_ctx, &hs_resp, sizeof(hs_resp));
        if (ret < 0) {
            pr_err("pqc_migration: failed to receive response: %d\n",
                   ret);
            return ret;
        }

        /*
         * SECURITY: bound the attacker-controlled response sizes before they
         * are used as read lengths into the fixed ciphertext/signature buffers.
         */
        if (hs_resp.ct_size == 0 ||
            hs_resp.ct_size > sizeof(hs_resp.mlkem_ciphertext) ||
            hs_resp.sig_size == 0 ||
            hs_resp.sig_size > sizeof(hs_resp.signature)) {
            pr_err("pqc_migration: rejecting handshake response with "
                   "invalid sizes\n");
            ctx->stats.errors++;
            return -EINVAL;
        }

        /*
         * SECURITY (C8): refuse to authenticate the peer unless its ML-DSA
         * public key was provisioned out-of-band as a trust anchor. Without a
         * pinned key the verification below would run against an all-zero key
         * (ctx is zero-initialized), so any MITM could forge the handshake.
         * Fail closed rather than trust an unauthenticated key.
         */
        if (!ctx->peer_key_pinned ||
            ctx->peer_mldsa_pk_size !=
                mldsa_public_key_size(ctx->mldsa_variant)) {
            pr_err("pqc_migration: peer ML-DSA key not provisioned — "
                   "refusing unauthenticated handshake (MITM risk)\n");
            ctx->stats.errors++;
            return -EACCES;
        }

        /*
         * Verify the peer's signature over the full transcript
         * (ciphertext || our_nonce || peer_nonce) rather than the bare
         * ciphertext, binding the signature to this specific session and to
         * both nonces.
         */
        {
            uint8_t transcript[MLKEM_MAX_CIPHERTEXT_SIZE + 64];
            int tlen = pqc_mig_build_transcript(
                transcript, sizeof(transcript),
                hs_resp.mlkem_ciphertext, hs_resp.ct_size,
                hs_msg.nonce, hs_resp.nonce,
                (uint32_t)sizeof(hs_msg.nonce));
            if (tlen < 0) {
                ctx->stats.errors++;
                return tlen;
            }
            ret = mldsa_verify(ctx->mldsa_variant,
                               transcript, (size_t)tlen,
                               hs_resp.signature,
                               hs_resp.sig_size,
                               ctx->peer_mldsa_pk);
        }
        if (ret < 0) {
            pr_err("pqc_migration: handshake signature "
                   "verification failed\n");
            ctx->stats.errors++;
            return -EACCES;
        }

        /* Decapsulate to recover shared secret */
        ret = mlkem_decaps(ctx->mlkem_variant,
                           ctx->mlkem_sk,
                           hs_resp.mlkem_ciphertext,
                           ctx->shared_secret);
        if (ret < 0) {
            pr_err("pqc_migration: ML-KEM decapsulation failed: %d\n",
                   ret);
            ctx->stats.errors++;
            return ret;
        }
    } else {
        /* Target: receive public keys, encapsulate, send ciphertext */
        pqc_mig_handshake_t hs_msg;
        pqc_mig_handshake_resp_t hs_resp;

        /* Receive handshake message */
        ret = recv_fn(io_ctx, &hs_msg, sizeof(hs_msg));
        if (ret < 0) {
            pr_err("pqc_migration: failed to receive handshake: %d\n",
                   ret);
            return ret;
        }

        /*
         * SECURITY: bound every attacker-controlled size/variant from the wire
         * before it is used as a copy length or buffer selector. Without this,
         * a malicious peer sending an oversized pk_size overflows the fixed
         * peer-key buffers (remote memory corruption).
         */
        if (hs_msg.mlkem_variant > (uint32_t)MLKEM_VARIANT_1024 ||
            hs_msg.mldsa_variant > (uint32_t)MLDSA_VARIANT_87 ||
            hs_msg.pk_size == 0 ||
            hs_msg.pk_size > sizeof(ctx->peer_mlkem_pk) ||
            hs_msg.pk_size !=
                mlkem_public_key_size((mlkem_variant_t)hs_msg.mlkem_variant) ||
            hs_msg.mldsa_pk_size == 0 ||
            hs_msg.mldsa_pk_size > sizeof(ctx->peer_mldsa_pk) ||
            hs_msg.mldsa_pk_size !=
                mldsa_public_key_size((mldsa_variant_t)hs_msg.mldsa_variant)) {
            pr_err("pqc_migration: rejecting handshake with invalid "
                   "variant/key sizes\n");
            ctx->stats.errors++;
            return -EINVAL;
        }

        /*
         * SECURITY (C8): if a trust anchor was pinned out-of-band, the peer's
         * presented ML-DSA key MUST match it exactly. Otherwise accept it
         * (trust-on-first-use) but leave the channel unauthenticated.
         */
        if (ctx->peer_key_pinned) {
            bool match = (hs_msg.mldsa_pk_size == ctx->peer_mldsa_pk_size);
            for (uint32_t i = 0; match && i < hs_msg.mldsa_pk_size; i++)
                if (hs_msg.mldsa_public_key[i] != ctx->peer_mldsa_pk[i])
                    match = false;
            if (!match) {
                pr_err("pqc_migration: presented peer key does not match "
                       "pinned trust anchor — rejecting\n");
                ctx->stats.errors++;
                return -EACCES;
            }
        }

        /* Store peer's public keys */
        for (uint32_t i = 0; i < hs_msg.pk_size; i++)
            ctx->peer_mlkem_pk[i] = hs_msg.mlkem_public_key[i];
        ctx->peer_mlkem_pk_size = hs_msg.pk_size;
        for (uint32_t i = 0; i < hs_msg.mldsa_pk_size; i++)
            ctx->peer_mldsa_pk[i] = hs_msg.mldsa_public_key[i];
        ctx->peer_mldsa_pk_size = hs_msg.mldsa_pk_size;

        /* Encapsulate using source's ML-KEM public key */
        uint32_t ct_size = (uint32_t)mlkem_ciphertext_size(
            (mlkem_variant_t)hs_msg.mlkem_variant);

        ret = mlkem_encaps((mlkem_variant_t)hs_msg.mlkem_variant,
                           hs_msg.mlkem_public_key,
                           hs_resp.mlkem_ciphertext,
                           ctx->shared_secret);
        if (ret < 0) {
            pr_err("pqc_migration: ML-KEM encapsulation failed: %d\n",
                   ret);
            ctx->stats.errors++;
            return ret;
        }
        hs_resp.ct_size = ct_size;

        /* Generate the response nonce BEFORE signing so it can be bound in. */
        ret = crypto_random_bytes(hs_resp.nonce, sizeof(hs_resp.nonce));
        if (ret < 0)
            return ret;

        /*
         * Sign the full transcript (ciphertext || source_nonce || resp_nonce)
         * rather than the bare ciphertext, so the signature binds this session
         * and both nonces (replay / substitution resistance).
         */
        size_t sig_len = 0;
        {
            uint8_t transcript[MLKEM_MAX_CIPHERTEXT_SIZE + 64];
            int tlen = pqc_mig_build_transcript(
                transcript, sizeof(transcript),
                hs_resp.mlkem_ciphertext, ct_size,
                hs_msg.nonce, hs_resp.nonce,
                (uint32_t)sizeof(hs_msg.nonce));
            if (tlen < 0) {
                ctx->stats.errors++;
                return tlen;
            }
            ret = mldsa_sign(ctx->mldsa_variant,
                             hs_resp.signature, &sig_len,
                             transcript, (size_t)tlen,
                             ctx->mldsa_sk);
        }
        if (ret < 0) {
            pr_err("pqc_migration: ML-DSA signing failed: %d\n", ret);
            ctx->stats.errors++;
            return ret;
        }
        hs_resp.sig_size = (uint32_t)sig_len;
        ctx->stats.signatures_generated++;

        /* Send response */
        ret = send_fn(io_ctx, &hs_resp, sizeof(hs_resp));
        if (ret < 0) {
            pr_err("pqc_migration: failed to send response: %d\n", ret);
            return ret;
        }
    }

    ctx->secret_established = true;
    ctx->stats.handshakes_completed++;

    /* Derive session keys from shared secret */
    ret = pqc_mig_derive_keys(ctx);
    if (ret < 0) {
        ctx->secret_established = false;
        return ret;
    }

    ctx->handshake_done = true;

    pr_info("pqc_migration: handshake completed, "
            "session keys established\n");

    return 0;
}

/**
 * Encrypt migration data with AES-256-GCM
 *
 * @param ctx           PQC migration context
 * @param plaintext     Input data to encrypt
 * @param plaintext_len Length of plaintext
 * @param output        Output buffer (must be >= plaintext_len +
 *                      sizeof(pqc_mig_frame_hdr_t))
 * @param output_len    Output: actual output length
 * @return              0 on success, negative errno on failure
 */
int pqc_migration_encrypt(pqc_mig_ctx_t *ctx,
                          const void *plaintext, uint32_t plaintext_len,
                          void *output, uint32_t *output_len)
{
    pqc_mig_frame_hdr_t *hdr;
    uint8_t *ciphertext;
    int ret;

    if (!ctx || !ctx->initialized || !ctx->handshake_done)
        return -EINVAL;

    if (!plaintext || !output || !output_len || plaintext_len == 0)
        return -EINVAL;

    /* Check if rekey is needed */
    if (pqc_mig_needs_rekey(ctx)) {
        ret = pqc_migration_rekey(ctx);
        if (ret < 0) {
            pr_warn("pqc_migration: rekey failed, continuing "
                    "with current key\n");
        }
    }

    /* Set up frame header */
    hdr = (pqc_mig_frame_hdr_t *)output;
    ciphertext = (uint8_t *)output + sizeof(pqc_mig_frame_hdr_t);

    hdr->key_generation = ctx->session.key_generation;
    hdr->plaintext_len = plaintext_len;
    hdr->ciphertext_len = plaintext_len;  /* AES-GCM: same size */

    /* Generate nonce */
    pqc_mig_generate_nonce(ctx, hdr->iv);

    /* Encrypt with AES-256-GCM */
    ret = crypto_aead_encrypt(CIPHER_AES_256_GCM,
                              ctx->session.encrypt_key,
                              hdr->iv,
                              (const uint8_t *)hdr,
                              sizeof(uint32_t),     /* AAD: key_generation */
                              (const uint8_t *)plaintext,
                              plaintext_len,
                              ciphertext,
                              hdr->tag);
    if (ret < 0) {
        pr_err("pqc_migration: encryption failed: %d\n", ret);
        ctx->stats.errors++;
        return ret;
    }

    *output_len = sizeof(pqc_mig_frame_hdr_t) + plaintext_len;

    ctx->session.bytes_encrypted += plaintext_len;
    ctx->stats.bytes_encrypted += plaintext_len;
    ctx->stats.frames_encrypted++;

    return 0;
}

/**
 * Decrypt migration data
 *
 * @param ctx           PQC migration context
 * @param input         Encrypted frame (header + ciphertext)
 * @param input_len     Length of input
 * @param plaintext     Output buffer for decrypted data
 * @param plaintext_len Output: actual plaintext length
 * @return              0 on success, negative errno on failure
 */
int pqc_migration_decrypt(pqc_mig_ctx_t *ctx,
                          const void *input, uint32_t input_len,
                          void *plaintext, uint32_t *plaintext_len)
{
    const pqc_mig_frame_hdr_t *hdr;
    const uint8_t *ciphertext;
    int ret;

    if (!ctx || !ctx->initialized || !ctx->handshake_done)
        return -EINVAL;

    if (!input || !plaintext || !plaintext_len)
        return -EINVAL;

    if (input_len < sizeof(pqc_mig_frame_hdr_t))
        return -EINVAL;

    hdr = (const pqc_mig_frame_hdr_t *)input;
    ciphertext = (const uint8_t *)input + sizeof(pqc_mig_frame_hdr_t);

    /* Verify key generation matches */
    if (hdr->key_generation != ctx->session.key_generation) {
        pr_err("pqc_migration: key generation mismatch: "
               "expected=%u got=%u\n",
               ctx->session.key_generation, hdr->key_generation);
        ctx->stats.errors++;
        return -EACCES;
    }

    /* Verify input contains enough data */
    if (input_len < sizeof(pqc_mig_frame_hdr_t) + hdr->ciphertext_len)
        return -EINVAL;

    /* Decrypt with AES-256-GCM using our receive-direction key. */
    ret = crypto_aead_decrypt(CIPHER_AES_256_GCM,
                              ctx->session.decrypt_key,
                              hdr->iv,
                              (const uint8_t *)hdr,
                              sizeof(uint32_t),     /* AAD: key_generation */
                              ciphertext,
                              hdr->ciphertext_len,
                              hdr->tag,
                              (uint8_t *)plaintext);
    if (ret < 0) {
        pr_err("pqc_migration: decryption failed (integrity check): "
               "%d\n", ret);
        ctx->stats.errors++;
        return ret;
    }

    *plaintext_len = hdr->plaintext_len;

    ctx->stats.bytes_decrypted += hdr->plaintext_len;
    ctx->stats.frames_decrypted++;

    return 0;
}

/**
 * Sign migration manifest with ML-DSA
 *
 * Creates a digital signature over the migration manifest to
 * ensure integrity of the entire migration state.
 *
 * @param ctx           PQC migration context
 * @param manifest      Migration manifest to sign
 * @param signature     Output signature buffer
 * @param sig_len       Output: actual signature length
 * @return              0 on success, negative errno on failure
 */
int pqc_migration_verify(pqc_mig_ctx_t *ctx,
                         const pqc_mig_manifest_t *manifest,
                         uint8_t *signature, size_t *sig_len)
{
    int ret;

    if (!ctx || !ctx->initialized || !manifest || !signature || !sig_len)
        return -EINVAL;

    /* Sign the manifest */
    ret = mldsa_sign(ctx->mldsa_variant,
                     signature, sig_len,
                     (const uint8_t *)manifest,
                     sizeof(*manifest),
                     ctx->mldsa_sk);
    if (ret < 0) {
        pr_err("pqc_migration: manifest signing failed: %d\n", ret);
        ctx->stats.errors++;
        return ret;
    }

    ctx->stats.signatures_generated++;

    pr_info("pqc_migration: manifest signed (%zu bytes)\n", *sig_len);
    return 0;
}

/**
 * Verify a signed migration manifest
 *
 * @param ctx           PQC migration context
 * @param manifest      Manifest to verify
 * @param signature     Signature to check
 * @param sig_len       Signature length
 * @return              0 if valid, negative errno if invalid
 */
int pqc_migration_verify_manifest(pqc_mig_ctx_t *ctx,
                                  const pqc_mig_manifest_t *manifest,
                                  const uint8_t *signature,
                                  size_t sig_len)
{
    int ret;

    if (!ctx || !ctx->initialized || !manifest || !signature)
        return -EINVAL;

    /* Verify using peer's ML-DSA public key */
    ret = mldsa_verify(ctx->mldsa_variant,
                       (const uint8_t *)manifest,
                       sizeof(*manifest),
                       signature, sig_len,
                       ctx->peer_mldsa_pk);
    if (ret < 0) {
        pr_err("pqc_migration: manifest verification FAILED\n");
        ctx->stats.errors++;
        return -EACCES;
    }

    ctx->stats.signatures_verified++;

    pr_info("pqc_migration: manifest verified successfully\n");
    return 0;
}

/**
 * Perform key rotation during long migration
 *
 * Derives new session keys from the current keys + counter.
 * Both source and target must call this at the same point
 * (synchronized by byte counter in frame headers).
 *
 * @param ctx   PQC migration context
 * @return      0 on success, negative errno on failure
 */
int pqc_migration_rekey(pqc_mig_ctx_t *ctx)
{
    uint8_t rekey_input[PQC_MIG_SESSION_KEY_SIZE + 4];
    int ret;

    if (!ctx || !ctx->initialized || !ctx->handshake_done)
        return -EINVAL;

    pr_info("pqc_migration: performing key rotation "
            "(generation %u -> %u, bytes=%llu)\n",
            ctx->session.key_generation,
            ctx->session.key_generation + 1,
            (unsigned long long)ctx->session.bytes_encrypted);

    /* Derive rekey input: current key || generation */
    for (uint32_t i = 0; i < PQC_MIG_SESSION_KEY_SIZE; i++)
        rekey_input[i] = ctx->session.encrypt_key[i];
    rekey_input[PQC_MIG_SESSION_KEY_SIZE + 0] =
        (uint8_t)(ctx->session.key_generation >> 24);
    rekey_input[PQC_MIG_SESSION_KEY_SIZE + 1] =
        (uint8_t)(ctx->session.key_generation >> 16);
    rekey_input[PQC_MIG_SESSION_KEY_SIZE + 2] =
        (uint8_t)(ctx->session.key_generation >> 8);
    rekey_input[PQC_MIG_SESSION_KEY_SIZE + 3] =
        (uint8_t)(ctx->session.key_generation);

    /* Derive new encryption key */
    uint8_t new_encrypt_key[PQC_MIG_SESSION_KEY_SIZE];
    ret = crypto_hkdf(NULL, 0,
                      rekey_input, sizeof(rekey_input),
                      (const uint8_t *)PQC_MIG_LABEL_REKEY,
                      sizeof(PQC_MIG_LABEL_REKEY) - 1,
                      new_encrypt_key, PQC_MIG_SESSION_KEY_SIZE);
    if (ret < 0) {
        pr_err("pqc_migration: rekey derivation failed: %d\n", ret);
        crypto_secure_zero(rekey_input, sizeof(rekey_input));
        return ret;
    }

    /* Derive new auth key */
    uint8_t new_auth_key[PQC_MIG_SESSION_KEY_SIZE];
    ret = crypto_hkdf(NULL, 0,
                      rekey_input, sizeof(rekey_input),
                      (const uint8_t *)PQC_MIG_LABEL_AUTH,
                      sizeof(PQC_MIG_LABEL_AUTH) - 1,
                      new_auth_key, PQC_MIG_SESSION_KEY_SIZE);
    if (ret < 0) {
        pr_err("pqc_migration: rekey auth derivation failed: %d\n", ret);
        crypto_secure_zero(rekey_input, sizeof(rekey_input));
        crypto_secure_zero(new_encrypt_key, sizeof(new_encrypt_key));
        return ret;
    }

    /* Rotate the receive-direction key from the current one, keeping the two
     * directions separated across rekeys (symmetric to the peer, whose send
     * key equals our receive key). */
    uint8_t rekey_input_rx[PQC_MIG_SESSION_KEY_SIZE + 4];
    for (uint32_t i = 0; i < PQC_MIG_SESSION_KEY_SIZE; i++)
        rekey_input_rx[i] = ctx->session.decrypt_key[i];
    rekey_input_rx[PQC_MIG_SESSION_KEY_SIZE + 0] =
        (uint8_t)(ctx->session.key_generation >> 24);
    rekey_input_rx[PQC_MIG_SESSION_KEY_SIZE + 1] =
        (uint8_t)(ctx->session.key_generation >> 16);
    rekey_input_rx[PQC_MIG_SESSION_KEY_SIZE + 2] =
        (uint8_t)(ctx->session.key_generation >> 8);
    rekey_input_rx[PQC_MIG_SESSION_KEY_SIZE + 3] =
        (uint8_t)(ctx->session.key_generation);

    uint8_t new_decrypt_key[PQC_MIG_SESSION_KEY_SIZE];
    ret = crypto_hkdf(NULL, 0,
                      rekey_input_rx, sizeof(rekey_input_rx),
                      (const uint8_t *)PQC_MIG_LABEL_REKEY,
                      sizeof(PQC_MIG_LABEL_REKEY) - 1,
                      new_decrypt_key, PQC_MIG_SESSION_KEY_SIZE);
    crypto_secure_zero(rekey_input_rx, sizeof(rekey_input_rx));
    if (ret < 0) {
        pr_err("pqc_migration: rekey decrypt derivation failed: %d\n", ret);
        crypto_secure_zero(rekey_input, sizeof(rekey_input));
        crypto_secure_zero(new_encrypt_key, sizeof(new_encrypt_key));
        crypto_secure_zero(new_auth_key, sizeof(new_auth_key));
        return ret;
    }

    /* Securely zero old keys and install new ones */
    crypto_secure_zero(ctx->session.encrypt_key,
                       PQC_MIG_SESSION_KEY_SIZE);
    crypto_secure_zero(ctx->session.decrypt_key,
                       PQC_MIG_SESSION_KEY_SIZE);
    crypto_secure_zero(ctx->session.auth_key,
                       PQC_MIG_SESSION_KEY_SIZE);

    for (uint32_t i = 0; i < PQC_MIG_SESSION_KEY_SIZE; i++) {
        ctx->session.encrypt_key[i] = new_encrypt_key[i];
        ctx->session.decrypt_key[i] = new_decrypt_key[i];
        ctx->session.auth_key[i] = new_auth_key[i];
    }

    /* Clean up temporaries */
    crypto_secure_zero(rekey_input, sizeof(rekey_input));
    crypto_secure_zero(new_encrypt_key, sizeof(new_encrypt_key));
    crypto_secure_zero(new_decrypt_key, sizeof(new_decrypt_key));
    crypto_secure_zero(new_auth_key, sizeof(new_auth_key));

    /* Increment generation and reset counters */
    ctx->session.key_generation++;
    ctx->session.nonce_counter = 0;
    ctx->session.bytes_encrypted = 0;

    ctx->stats.rekeys_performed++;

    pr_info("pqc_migration: key rotation complete "
            "(generation=%u)\n", ctx->session.key_generation);

    return 0;
}

/**
 * Get PQC migration statistics
 *
 * @param ctx       PQC migration context
 * @param stats     Output statistics
 * @return          0 on success
 */
int pqc_migration_get_stats(pqc_mig_ctx_t *ctx, pqc_mig_stats_t *stats)
{
    if (!ctx || !stats)
        return -EINVAL;

    *stats = ctx->stats;
    return 0;
}

/**
 * Check if PQC session is established
 *
 * @param ctx   PQC migration context
 * @return      true if handshake is complete and keys are ready
 */
bool pqc_migration_is_ready(pqc_mig_ctx_t *ctx)
{
    if (!ctx || !ctx->initialized)
        return false;

    return ctx->handshake_done && ctx->secret_established;
}
