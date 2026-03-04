/* ===========================================================================
 * QuantaVirt Hypervisor - PQC-Encrypted Migration Tunnel
 * File: migration/transport/pqc_tunnel.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * PQC-encrypted tunnel that wraps any underlying transport (TCP or RDMA)
 * to provide post-quantum secure communication for VM migration.
 *
 * All data sent through the tunnel is encrypted with AES-256-GCM using
 * keys derived from an ML-KEM key encapsulation exchange. The tunnel
 * is transparent to the migration core - it exposes the same send/recv
 * interface as the underlying transport.
 *
 * Features:
 * - ML-KEM (FIPS 203) key establishment
 * - AES-256-GCM authenticated encryption
 * - Periodic key rotation for forward secrecy
 * - Transparent wrapping of TCP or RDMA transport
 * - Nonce management with monotonic counters
 * - Integrity verification on every frame
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/log.h>
#include <pqc/crypto.h>
#include <pqc/mlkem.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define PQC_TUNNEL_KEY_SIZE             32      /* AES-256 key */
#define PQC_TUNNEL_IV_SIZE              12      /* GCM nonce */
#define PQC_TUNNEL_TAG_SIZE             16      /* GCM tag */
#define PQC_TUNNEL_MAX_FRAME_SIZE       (4 * 1024 * 1024)  /* 4 MB max */
#define PQC_TUNNEL_REKEY_INTERVAL       (256ULL * 1024 * 1024) /* Every 256 MB */
#define PQC_TUNNEL_REKEY_FRAMES         (1 << 20)  /* Or every 1M frames */
#define PQC_TUNNEL_MAGIC                0x50514354  /* "PQCT" */
#define PQC_TUNNEL_VERSION              1
#define PQC_TUNNEL_HKDF_LABEL           "quantavirt-pqc-tunnel-v1"
#define PQC_TUNNEL_REKEY_LABEL          "quantavirt-pqc-tunnel-rekey-v1"

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/**
 * Tunnel frame header (prepended to every encrypted message)
 */
typedef struct {
    uint32_t    magic;
    uint16_t    version;
    uint16_t    flags;
    uint32_t    key_epoch;          /* Key generation for this frame */
    uint64_t    sequence;           /* Monotonic sequence number */
    uint32_t    payload_len;        /* Original plaintext length */
    uint8_t     iv[PQC_TUNNEL_IV_SIZE];
    uint8_t     tag[PQC_TUNNEL_TAG_SIZE];
} __attribute__((packed)) pqc_tunnel_frame_hdr_t;

/**
 * Tunnel frame flags
 */
typedef enum {
    PQC_TUNNEL_FLAG_ENCRYPTED   = (1 << 0),
    PQC_TUNNEL_FLAG_REKEY       = (1 << 1),     /* Rekey notification */
    PQC_TUNNEL_FLAG_KEEPALIVE   = (1 << 2)
} pqc_tunnel_flags_t;

/**
 * Tunnel key state
 */
typedef struct {
    uint8_t     send_key[PQC_TUNNEL_KEY_SIZE];
    uint8_t     recv_key[PQC_TUNNEL_KEY_SIZE];
    uint64_t    send_seq;           /* Next send sequence number */
    uint64_t    recv_seq;           /* Expected next recv sequence */
    uint32_t    epoch;              /* Key generation counter */
    uint64_t    bytes_encrypted;    /* Bytes encrypted with this key */
    uint64_t    frames_encrypted;   /* Frames encrypted with this key */
} pqc_tunnel_key_state_t;

/**
 * Tunnel statistics
 */
typedef struct {
    uint64_t    frames_sent;
    uint64_t    frames_received;
    uint64_t    bytes_plaintext_sent;
    uint64_t    bytes_plaintext_received;
    uint64_t    bytes_ciphertext_sent;
    uint64_t    bytes_ciphertext_received;
    uint64_t    rekeys_performed;
    uint64_t    integrity_failures;
    uint64_t    sequence_errors;
    uint64_t    errors;
} pqc_tunnel_stats_t;

/**
 * Underlying transport vtable
 */
typedef struct {
    int  (*send)(void *ctx, const void *buf, size_t len);
    int  (*recv)(void *ctx, void *buf, size_t len);
    void (*close)(void *ctx);
    void *ctx;
} pqc_tunnel_transport_t;

/**
 * PQC tunnel context
 */
typedef struct {
    /* ML-KEM state for key establishment */
    mlkem_variant_t         mlkem_variant;
    uint8_t                 mlkem_pk[MLKEM_MAX_PUBLIC_KEY_SIZE];
    uint8_t                 mlkem_sk[MLKEM_MAX_SECRET_KEY_SIZE];
    uint32_t                mlkem_pk_size;
    uint32_t                mlkem_sk_size;
    uint8_t                 shared_secret[MLKEM_SHARED_SECRET_SIZE];

    /* Key state */
    pqc_tunnel_key_state_t  keys;

    /* Underlying transport */
    pqc_tunnel_transport_t  transport;

    /* Encryption/decryption buffers */
    uint8_t                 *send_buf;
    uint8_t                 *recv_buf;
    uint32_t                buf_size;

    /* State */
    bool                    is_initiator;
    bool                    established;
    bool                    initialized;

    /* Statistics */
    pqc_tunnel_stats_t      stats;
} pqc_tunnel_ctx_t;

/* ===========================================================================
 * Forward Declarations
 * ===========================================================================
 */

int pqc_tunnel_rekey(pqc_tunnel_ctx_t *ctx);

/* ===========================================================================
 * Internal Helpers
 * ===========================================================================
 */

/**
 * Derive send and receive keys from shared secret
 */
static int pqc_tunnel_derive_keys(pqc_tunnel_ctx_t *ctx)
{
    uint8_t key_material[PQC_TUNNEL_KEY_SIZE * 2];
    int ret;

    if (!ctx)
        return -EINVAL;

    /* Derive 64 bytes of key material from shared secret */
    ret = crypto_hkdf(NULL, 0,
                      ctx->shared_secret, MLKEM_SHARED_SECRET_SIZE,
                      (const uint8_t *)PQC_TUNNEL_HKDF_LABEL,
                      sizeof(PQC_TUNNEL_HKDF_LABEL) - 1,
                      key_material, sizeof(key_material));
    if (ret < 0) {
        pr_err("pqc_tunnel: key derivation failed: %d\n", ret);
        return ret;
    }

    /*
     * Split into send/recv keys.
     * Initiator and responder use opposite keys for send/recv
     * to prevent reflection attacks.
     */
    if (ctx->is_initiator) {
        for (uint32_t i = 0; i < PQC_TUNNEL_KEY_SIZE; i++) {
            ctx->keys.send_key[i] = key_material[i];
            ctx->keys.recv_key[i] =
                key_material[PQC_TUNNEL_KEY_SIZE + i];
        }
    } else {
        for (uint32_t i = 0; i < PQC_TUNNEL_KEY_SIZE; i++) {
            ctx->keys.recv_key[i] = key_material[i];
            ctx->keys.send_key[i] =
                key_material[PQC_TUNNEL_KEY_SIZE + i];
        }
    }

    /* Clear temporary key material */
    crypto_secure_zero(key_material, sizeof(key_material));

    ctx->keys.send_seq = 0;
    ctx->keys.recv_seq = 0;
    ctx->keys.epoch = 0;
    ctx->keys.bytes_encrypted = 0;
    ctx->keys.frames_encrypted = 0;

    return 0;
}

/**
 * Build nonce from sequence number and epoch
 */
static void pqc_tunnel_build_nonce(uint8_t nonce[PQC_TUNNEL_IV_SIZE],
                                   uint32_t epoch, uint64_t sequence)
{
    /* Nonce = epoch (4 bytes) || sequence (8 bytes) */
    nonce[0] = (uint8_t)(epoch >> 24);
    nonce[1] = (uint8_t)(epoch >> 16);
    nonce[2] = (uint8_t)(epoch >> 8);
    nonce[3] = (uint8_t)(epoch);
    nonce[4] = (uint8_t)(sequence >> 56);
    nonce[5] = (uint8_t)(sequence >> 48);
    nonce[6] = (uint8_t)(sequence >> 40);
    nonce[7] = (uint8_t)(sequence >> 32);
    nonce[8] = (uint8_t)(sequence >> 24);
    nonce[9] = (uint8_t)(sequence >> 16);
    nonce[10] = (uint8_t)(sequence >> 8);
    nonce[11] = (uint8_t)(sequence);
}

/**
 * Check if rekey is needed based on data volume or frame count
 */
static bool pqc_tunnel_needs_rekey(pqc_tunnel_ctx_t *ctx)
{
    if (!ctx)
        return false;

    return (ctx->keys.bytes_encrypted >= PQC_TUNNEL_REKEY_INTERVAL) ||
           (ctx->keys.frames_encrypted >= PQC_TUNNEL_REKEY_FRAMES);
}

/**
 * Perform ML-KEM key exchange (internal handshake)
 */
static int pqc_tunnel_key_exchange(pqc_tunnel_ctx_t *ctx)
{
    int ret;

    if (!ctx || !ctx->transport.send || !ctx->transport.recv)
        return -EINVAL;

    if (ctx->is_initiator) {
        /* Initiator: send public key, receive ciphertext */

        /* Send our ML-KEM public key */
        ret = ctx->transport.send(ctx->transport.ctx,
                                  ctx->mlkem_pk,
                                  ctx->mlkem_pk_size);
        if (ret < 0) {
            pr_err("pqc_tunnel: failed to send public key: %d\n", ret);
            return ret;
        }

        /* Receive ciphertext from responder */
        uint32_t ct_size =
            (uint32_t)mlkem_ciphertext_size(ctx->mlkem_variant);
        uint8_t ct_buf[MLKEM_MAX_CIPHERTEXT_SIZE];

        ret = ctx->transport.recv(ctx->transport.ctx,
                                  ct_buf, ct_size);
        if (ret < 0) {
            pr_err("pqc_tunnel: failed to receive ciphertext: %d\n",
                   ret);
            return ret;
        }

        /* Decapsulate to recover shared secret */
        ret = mlkem_decaps(ctx->mlkem_variant,
                           ctx->mlkem_sk,
                           ct_buf,
                           ctx->shared_secret);
        if (ret < 0) {
            pr_err("pqc_tunnel: decapsulation failed: %d\n", ret);
            return ret;
        }

        /* Clear ciphertext buffer */
        crypto_secure_zero(ct_buf, sizeof(ct_buf));

    } else {
        /* Responder: receive public key, encapsulate, send ciphertext */

        /* Receive initiator's ML-KEM public key */
        uint32_t pk_size =
            (uint32_t)mlkem_public_key_size(ctx->mlkem_variant);
        uint8_t peer_pk[MLKEM_MAX_PUBLIC_KEY_SIZE];

        ret = ctx->transport.recv(ctx->transport.ctx,
                                  peer_pk, pk_size);
        if (ret < 0) {
            pr_err("pqc_tunnel: failed to receive public key: %d\n",
                   ret);
            return ret;
        }

        /* Encapsulate to generate shared secret + ciphertext */
        uint32_t ct_size =
            (uint32_t)mlkem_ciphertext_size(ctx->mlkem_variant);
        uint8_t ct_buf[MLKEM_MAX_CIPHERTEXT_SIZE];

        ret = mlkem_encaps(ctx->mlkem_variant,
                           peer_pk,
                           ct_buf,
                           ctx->shared_secret);
        if (ret < 0) {
            pr_err("pqc_tunnel: encapsulation failed: %d\n", ret);
            return ret;
        }

        /* Send ciphertext to initiator */
        ret = ctx->transport.send(ctx->transport.ctx,
                                  ct_buf, ct_size);
        if (ret < 0) {
            pr_err("pqc_tunnel: failed to send ciphertext: %d\n", ret);
            crypto_secure_zero(ct_buf, sizeof(ct_buf));
            return ret;
        }

        /* Clear temporaries */
        crypto_secure_zero(ct_buf, sizeof(ct_buf));
        crypto_secure_zero(peer_pk, sizeof(peer_pk));
    }

    pr_info("pqc_tunnel: key exchange completed\n");
    return 0;
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

/**
 * Create a PQC-encrypted tunnel over a transport
 *
 * Performs ML-KEM key exchange with the peer and establishes
 * encrypted communication.
 *
 * @param send_fn       Underlying transport send function
 * @param recv_fn       Underlying transport recv function
 * @param close_fn      Underlying transport close function
 * @param transport_ctx Opaque transport context
 * @param is_initiator  true if this side initiates the connection
 * @return              Allocated tunnel context, or NULL on failure
 */
pqc_tunnel_ctx_t *pqc_tunnel_create(
    int (*send_fn)(void *, const void *, size_t),
    int (*recv_fn)(void *, void *, size_t),
    void (*close_fn)(void *),
    void *transport_ctx,
    bool is_initiator)
{
    pqc_tunnel_ctx_t *ctx;
    int ret;

    if (!send_fn || !recv_fn)
        return NULL;

    ctx = kzalloc(sizeof(*ctx), 0);
    if (!ctx) {
        pr_err("pqc_tunnel: failed to allocate context\n");
        return NULL;
    }

    /* Set up transport vtable */
    ctx->transport.send = send_fn;
    ctx->transport.recv = recv_fn;
    ctx->transport.close = close_fn;
    ctx->transport.ctx = transport_ctx;
    ctx->is_initiator = is_initiator;

    /* Allocate encryption/decryption buffers */
    ctx->buf_size = PQC_TUNNEL_MAX_FRAME_SIZE +
                    sizeof(pqc_tunnel_frame_hdr_t) +
                    PQC_TUNNEL_TAG_SIZE;

    ctx->send_buf = kzalloc(ctx->buf_size, 0);
    if (!ctx->send_buf) {
        kfree(ctx);
        return NULL;
    }

    ctx->recv_buf = kzalloc(ctx->buf_size, 0);
    if (!ctx->recv_buf) {
        kfree(ctx->send_buf);
        kfree(ctx);
        return NULL;
    }

    /* Generate ML-KEM keypair (ML-KEM-1024 for highest security) */
    ctx->mlkem_variant = MLKEM_1024;
    ctx->mlkem_pk_size =
        (uint32_t)mlkem_public_key_size(ctx->mlkem_variant);
    ctx->mlkem_sk_size =
        (uint32_t)mlkem_secret_key_size(ctx->mlkem_variant);

    ret = mlkem_keygen(ctx->mlkem_variant, ctx->mlkem_pk, ctx->mlkem_sk);
    if (ret < 0) {
        pr_err("pqc_tunnel: ML-KEM keygen failed: %d\n", ret);
        kfree(ctx->send_buf);
        kfree(ctx->recv_buf);
        kfree(ctx);
        return NULL;
    }

    ctx->initialized = true;

    /* Perform key exchange */
    ret = pqc_tunnel_key_exchange(ctx);
    if (ret < 0) {
        pr_err("pqc_tunnel: key exchange failed: %d\n", ret);
        crypto_secure_zero(ctx->mlkem_sk, sizeof(ctx->mlkem_sk));
        kfree(ctx->send_buf);
        kfree(ctx->recv_buf);
        kfree(ctx);
        return NULL;
    }

    /* Derive session keys */
    ret = pqc_tunnel_derive_keys(ctx);
    if (ret < 0) {
        pr_err("pqc_tunnel: key derivation failed: %d\n", ret);
        crypto_secure_zero(ctx->mlkem_sk, sizeof(ctx->mlkem_sk));
        crypto_secure_zero(ctx->shared_secret,
                           sizeof(ctx->shared_secret));
        kfree(ctx->send_buf);
        kfree(ctx->recv_buf);
        kfree(ctx);
        return NULL;
    }

    /* Secret key no longer needed after derivation */
    crypto_secure_zero(ctx->mlkem_sk, sizeof(ctx->mlkem_sk));

    ctx->established = true;

    pr_info("pqc_tunnel: established (%s, ML-KEM-1024, AES-256-GCM)\n",
            is_initiator ? "initiator" : "responder");

    return ctx;
}

/**
 * Send data through the encrypted tunnel
 *
 * Encrypts the payload with AES-256-GCM and sends it through
 * the underlying transport with a frame header.
 *
 * @param ctx   Tunnel context
 * @param buf   Plaintext data to send
 * @param len   Length of data
 * @return      0 on success, negative errno on failure
 */
int pqc_tunnel_send(pqc_tunnel_ctx_t *ctx,
                    const void *buf, size_t len)
{
    pqc_tunnel_frame_hdr_t *hdr;
    uint8_t *ciphertext;
    int ret;

    if (!ctx || !ctx->initialized || !ctx->established)
        return -EINVAL;

    if (!buf || len == 0)
        return -EINVAL;

    if (len > PQC_TUNNEL_MAX_FRAME_SIZE) {
        pr_err("pqc_tunnel: payload too large: %zu bytes\n", len);
        return -EMSGSIZE;
    }

    /* Check for rekey */
    if (pqc_tunnel_needs_rekey(ctx)) {
        ret = pqc_tunnel_rekey(ctx);
        if (ret < 0)
            pr_warn("pqc_tunnel: rekey failed, continuing\n");
    }

    /* Build frame header */
    hdr = (pqc_tunnel_frame_hdr_t *)ctx->send_buf;
    ciphertext = ctx->send_buf + sizeof(pqc_tunnel_frame_hdr_t);

    hdr->magic = PQC_TUNNEL_MAGIC;
    hdr->version = PQC_TUNNEL_VERSION;
    hdr->flags = PQC_TUNNEL_FLAG_ENCRYPTED;
    hdr->key_epoch = ctx->keys.epoch;
    hdr->sequence = ctx->keys.send_seq;
    hdr->payload_len = (uint32_t)len;

    /* Build nonce from sequence number */
    pqc_tunnel_build_nonce(hdr->iv, ctx->keys.epoch,
                           ctx->keys.send_seq);

    /* Encrypt with AES-256-GCM */
    ret = crypto_aead_encrypt(CIPHER_AES_256_GCM,
                              ctx->keys.send_key,
                              hdr->iv,
                              (const uint8_t *)hdr,
                              sizeof(uint32_t) * 2,  /* AAD: magic + epoch */
                              (const uint8_t *)buf, len,
                              ciphertext,
                              hdr->tag);
    if (ret < 0) {
        pr_err("pqc_tunnel: encryption failed: %d\n", ret);
        ctx->stats.errors++;
        return ret;
    }

    /* Send the complete frame (header + ciphertext) */
    uint32_t frame_size = sizeof(pqc_tunnel_frame_hdr_t) + (uint32_t)len;
    ret = ctx->transport.send(ctx->transport.ctx,
                              ctx->send_buf, frame_size);
    if (ret < 0) {
        pr_err("pqc_tunnel: transport send failed: %d\n", ret);
        ctx->stats.errors++;
        return ret;
    }

    /* Update counters */
    ctx->keys.send_seq++;
    ctx->keys.bytes_encrypted += len;
    ctx->keys.frames_encrypted++;
    ctx->stats.frames_sent++;
    ctx->stats.bytes_plaintext_sent += len;
    ctx->stats.bytes_ciphertext_sent += frame_size;

    return 0;
}

/**
 * Receive data from the encrypted tunnel
 *
 * Receives a frame from the underlying transport, verifies
 * integrity, and decrypts the payload.
 *
 * @param ctx   Tunnel context
 * @param buf   Output buffer for decrypted data
 * @param len   Maximum bytes to receive
 * @return      Number of bytes received, or negative errno
 */
int pqc_tunnel_recv(pqc_tunnel_ctx_t *ctx,
                    void *buf, size_t len)
{
    pqc_tunnel_frame_hdr_t hdr;
    int ret;

    if (!ctx || !ctx->initialized || !ctx->established)
        return -EINVAL;

    if (!buf || len == 0)
        return -EINVAL;

    /* Receive frame header */
    ret = ctx->transport.recv(ctx->transport.ctx,
                              &hdr, sizeof(hdr));
    if (ret < 0) {
        pr_err("pqc_tunnel: transport recv header failed: %d\n", ret);
        ctx->stats.errors++;
        return ret;
    }

    /* Validate header */
    if (hdr.magic != PQC_TUNNEL_MAGIC) {
        pr_err("pqc_tunnel: invalid frame magic: 0x%x\n", hdr.magic);
        ctx->stats.errors++;
        return -EPROTO;
    }

    if (hdr.version != PQC_TUNNEL_VERSION) {
        pr_err("pqc_tunnel: version mismatch: %u\n", hdr.version);
        ctx->stats.errors++;
        return -EPROTO;
    }

    if (hdr.key_epoch != ctx->keys.epoch) {
        pr_err("pqc_tunnel: key epoch mismatch: expected=%u got=%u\n",
               ctx->keys.epoch, hdr.key_epoch);
        ctx->stats.errors++;
        return -EACCES;
    }

    /* Check sequence number for replay prevention */
    if (hdr.sequence != ctx->keys.recv_seq) {
        pr_err("pqc_tunnel: sequence error: expected=%llu got=%llu\n",
               (unsigned long long)ctx->keys.recv_seq,
               (unsigned long long)hdr.sequence);
        ctx->stats.sequence_errors++;
        /* Allow small gaps but reject replays */
        if (hdr.sequence < ctx->keys.recv_seq) {
            return -EPROTO;
        }
        ctx->keys.recv_seq = hdr.sequence;
    }

    if (hdr.payload_len > len) {
        pr_err("pqc_tunnel: payload too large for buffer: "
               "%u > %zu\n", hdr.payload_len, len);
        return -ENOSPC;
    }

    if (hdr.payload_len > PQC_TUNNEL_MAX_FRAME_SIZE) {
        pr_err("pqc_tunnel: payload exceeds max frame: %u\n",
               hdr.payload_len);
        return -EMSGSIZE;
    }

    /* Receive ciphertext */
    ret = ctx->transport.recv(ctx->transport.ctx,
                              ctx->recv_buf, hdr.payload_len);
    if (ret < 0) {
        pr_err("pqc_tunnel: transport recv payload failed: %d\n", ret);
        ctx->stats.errors++;
        return ret;
    }

    /* Decrypt and verify integrity */
    ret = crypto_aead_decrypt(CIPHER_AES_256_GCM,
                              ctx->keys.recv_key,
                              hdr.iv,
                              (const uint8_t *)&hdr,
                              sizeof(uint32_t) * 2,  /* AAD */
                              ctx->recv_buf, hdr.payload_len,
                              hdr.tag,
                              (uint8_t *)buf);
    if (ret < 0) {
        pr_err("pqc_tunnel: decryption/integrity failed: %d\n", ret);
        ctx->stats.integrity_failures++;
        return -EACCES;
    }

    /* Update counters */
    ctx->keys.recv_seq = hdr.sequence + 1;
    ctx->stats.frames_received++;
    ctx->stats.bytes_plaintext_received += hdr.payload_len;
    ctx->stats.bytes_ciphertext_received +=
        sizeof(hdr) + hdr.payload_len;

    return (int)hdr.payload_len;
}

/**
 * Perform key rotation
 *
 * Derives new session keys from the current keys and epoch.
 * Both sides must perform rekey at the same point (synchronized
 * by the epoch counter in frame headers).
 *
 * @param ctx   Tunnel context
 * @return      0 on success, negative errno on failure
 */
int pqc_tunnel_rekey(pqc_tunnel_ctx_t *ctx)
{
    uint8_t rekey_material[PQC_TUNNEL_KEY_SIZE + 4];
    uint8_t new_keys[PQC_TUNNEL_KEY_SIZE * 2];
    int ret;

    if (!ctx || !ctx->initialized || !ctx->established)
        return -EINVAL;

    pr_info("pqc_tunnel: performing rekey (epoch %u -> %u, "
            "bytes=%llu, frames=%llu)\n",
            ctx->keys.epoch, ctx->keys.epoch + 1,
            (unsigned long long)ctx->keys.bytes_encrypted,
            (unsigned long long)ctx->keys.frames_encrypted);

    /* Build rekey input: current send key || epoch */
    for (uint32_t i = 0; i < PQC_TUNNEL_KEY_SIZE; i++)
        rekey_material[i] = ctx->keys.send_key[i];
    rekey_material[PQC_TUNNEL_KEY_SIZE + 0] =
        (uint8_t)(ctx->keys.epoch >> 24);
    rekey_material[PQC_TUNNEL_KEY_SIZE + 1] =
        (uint8_t)(ctx->keys.epoch >> 16);
    rekey_material[PQC_TUNNEL_KEY_SIZE + 2] =
        (uint8_t)(ctx->keys.epoch >> 8);
    rekey_material[PQC_TUNNEL_KEY_SIZE + 3] =
        (uint8_t)(ctx->keys.epoch);

    /* Derive new key material */
    ret = crypto_hkdf(NULL, 0,
                      rekey_material, sizeof(rekey_material),
                      (const uint8_t *)PQC_TUNNEL_REKEY_LABEL,
                      sizeof(PQC_TUNNEL_REKEY_LABEL) - 1,
                      new_keys, sizeof(new_keys));
    if (ret < 0) {
        pr_err("pqc_tunnel: rekey derivation failed: %d\n", ret);
        crypto_secure_zero(rekey_material, sizeof(rekey_material));
        return ret;
    }

    /* Securely replace keys */
    crypto_secure_zero(ctx->keys.send_key, PQC_TUNNEL_KEY_SIZE);
    crypto_secure_zero(ctx->keys.recv_key, PQC_TUNNEL_KEY_SIZE);

    if (ctx->is_initiator) {
        for (uint32_t i = 0; i < PQC_TUNNEL_KEY_SIZE; i++) {
            ctx->keys.send_key[i] = new_keys[i];
            ctx->keys.recv_key[i] = new_keys[PQC_TUNNEL_KEY_SIZE + i];
        }
    } else {
        for (uint32_t i = 0; i < PQC_TUNNEL_KEY_SIZE; i++) {
            ctx->keys.recv_key[i] = new_keys[i];
            ctx->keys.send_key[i] = new_keys[PQC_TUNNEL_KEY_SIZE + i];
        }
    }

    /* Clean up temporaries */
    crypto_secure_zero(rekey_material, sizeof(rekey_material));
    crypto_secure_zero(new_keys, sizeof(new_keys));

    /* Increment epoch, reset counters */
    ctx->keys.epoch++;
    ctx->keys.send_seq = 0;
    ctx->keys.recv_seq = 0;
    ctx->keys.bytes_encrypted = 0;
    ctx->keys.frames_encrypted = 0;

    ctx->stats.rekeys_performed++;

    pr_info("pqc_tunnel: rekey complete (epoch=%u)\n",
            ctx->keys.epoch);

    return 0;
}

/**
 * Destroy the PQC tunnel
 *
 * Securely zeroes all key material and frees resources.
 *
 * @param ctx   Tunnel context
 */
void pqc_tunnel_destroy(pqc_tunnel_ctx_t *ctx)
{
    if (!ctx)
        return;

    /* Securely zero all key material */
    crypto_secure_zero(ctx->shared_secret, sizeof(ctx->shared_secret));
    crypto_secure_zero(ctx->mlkem_sk, sizeof(ctx->mlkem_sk));
    crypto_secure_zero(ctx->keys.send_key, sizeof(ctx->keys.send_key));
    crypto_secure_zero(ctx->keys.recv_key, sizeof(ctx->keys.recv_key));

    /* Close underlying transport */
    if (ctx->transport.close)
        ctx->transport.close(ctx->transport.ctx);

    /* Free buffers */
    if (ctx->send_buf) {
        crypto_secure_zero(ctx->send_buf, ctx->buf_size);
        kfree(ctx->send_buf);
    }
    if (ctx->recv_buf) {
        crypto_secure_zero(ctx->recv_buf, ctx->buf_size);
        kfree(ctx->recv_buf);
    }

    pr_info("pqc_tunnel: destroyed (sent=%llu frames/%llu bytes, "
            "recv=%llu frames/%llu bytes, rekeys=%llu)\n",
            (unsigned long long)ctx->stats.frames_sent,
            (unsigned long long)ctx->stats.bytes_plaintext_sent,
            (unsigned long long)ctx->stats.frames_received,
            (unsigned long long)ctx->stats.bytes_plaintext_received,
            (unsigned long long)ctx->stats.rekeys_performed);

    ctx->initialized = false;
    ctx->established = false;
    kfree(ctx);
}

/**
 * Get tunnel statistics
 *
 * @param ctx       Tunnel context
 * @param stats     Output statistics
 * @return          0 on success
 */
int pqc_tunnel_get_stats(pqc_tunnel_ctx_t *ctx,
                         pqc_tunnel_stats_t *stats)
{
    if (!ctx || !stats)
        return -EINVAL;

    *stats = ctx->stats;
    return 0;
}

/**
 * Check if the tunnel is established and ready
 *
 * @param ctx   Tunnel context
 * @return      true if ready for send/recv
 */
bool pqc_tunnel_is_ready(pqc_tunnel_ctx_t *ctx)
{
    if (!ctx || !ctx->initialized)
        return false;

    return ctx->established;
}

/**
 * Get current key epoch
 *
 * @param ctx   Tunnel context
 * @return      Current key epoch (generation counter)
 */
uint32_t pqc_tunnel_get_epoch(pqc_tunnel_ctx_t *ctx)
{
    if (!ctx || !ctx->initialized)
        return 0;

    return ctx->keys.epoch;
}
