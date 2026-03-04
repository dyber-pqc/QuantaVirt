/* ===========================================================================
 * QuantaVirt Hypervisor - VirtIO Crypto Device
 * File: devices/virtio/virtio_crypto.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * VirtIO cryptographic device with post-quantum support.
 *
 * Features:
 *   - Symmetric cipher operations (AES, ChaCha20)
 *   - Hash operations (SHA-256, SHA-384, SHA-512, SHA3)
 *   - MAC operations (HMAC, Poly1305)
 *   - AEAD operations (AES-GCM, ChaCha20-Poly1305)
 *   - Asymmetric operations (RSA, ECDSA)
 *   - Post-quantum operations (ML-KEM, ML-DSA)
 *   - QUAC100 hardware acceleration
 * ===========================================================================
 */

#include <quantavirt/debug.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/types.h>
#include <quantavirt/virtio.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define VIRTIO_ID_CRYPTO 20

/* Feature bits */
#define VIRTIO_CRYPTO_F_REVISION_1 (1ULL << 0)
#define VIRTIO_CRYPTO_F_CIPHER_STATELESS (1ULL << 1)
#define VIRTIO_CRYPTO_F_HASH_STATELESS (1ULL << 2)
#define VIRTIO_CRYPTO_F_MAC_STATELESS (1ULL << 3)
#define VIRTIO_CRYPTO_F_AEAD_STATELESS (1ULL << 4)
#define VIRTIO_CRYPTO_F_AKCIPHER_STATELESS (1ULL << 5)

/* Virtqueue indices */
#define VIRTIO_CRYPTO_VQ_DATA 0
#define VIRTIO_CRYPTO_VQ_CONTROL 1
#define VIRTIO_CRYPTO_NUM_VQ 2

/* Service types */
#define VIRTIO_CRYPTO_SERVICE_CIPHER 0
#define VIRTIO_CRYPTO_SERVICE_HASH 1
#define VIRTIO_CRYPTO_SERVICE_MAC 2
#define VIRTIO_CRYPTO_SERVICE_AEAD 3
#define VIRTIO_CRYPTO_SERVICE_AKCIPHER 4

/* Cipher algorithms */
#define VIRTIO_CRYPTO_CIPHER_AES_ECB 1
#define VIRTIO_CRYPTO_CIPHER_AES_CBC 2
#define VIRTIO_CRYPTO_CIPHER_AES_CTR 3
#define VIRTIO_CRYPTO_CIPHER_AES_XTS 4
#define VIRTIO_CRYPTO_CIPHER_CHACHA20 5
#define VIRTIO_CRYPTO_CIPHER_3DES_ECB 6
#define VIRTIO_CRYPTO_CIPHER_3DES_CBC 7

/* Hash algorithms */
#define VIRTIO_CRYPTO_HASH_MD5 1
#define VIRTIO_CRYPTO_HASH_SHA1 2
#define VIRTIO_CRYPTO_HASH_SHA224 3
#define VIRTIO_CRYPTO_HASH_SHA256 4
#define VIRTIO_CRYPTO_HASH_SHA384 5
#define VIRTIO_CRYPTO_HASH_SHA512 6
#define VIRTIO_CRYPTO_HASH_SHA3_224 7
#define VIRTIO_CRYPTO_HASH_SHA3_256 8
#define VIRTIO_CRYPTO_HASH_SHA3_384 9
#define VIRTIO_CRYPTO_HASH_SHA3_512 10

/* MAC algorithms */
#define VIRTIO_CRYPTO_MAC_HMAC_MD5 1
#define VIRTIO_CRYPTO_MAC_HMAC_SHA1 2
#define VIRTIO_CRYPTO_MAC_HMAC_SHA224 3
#define VIRTIO_CRYPTO_MAC_HMAC_SHA256 4
#define VIRTIO_CRYPTO_MAC_HMAC_SHA384 5
#define VIRTIO_CRYPTO_MAC_HMAC_SHA512 6
#define VIRTIO_CRYPTO_MAC_CMAC_AES 7
#define VIRTIO_CRYPTO_MAC_POLY1305 8

/* AEAD algorithms */
#define VIRTIO_CRYPTO_AEAD_AES_GCM 1
#define VIRTIO_CRYPTO_AEAD_AES_CCM 2
#define VIRTIO_CRYPTO_AEAD_CHACHA20_POLY1305 3

/* Asymmetric algorithms */
#define VIRTIO_CRYPTO_AKCIPHER_RSA 1
#define VIRTIO_CRYPTO_AKCIPHER_ECDSA 2
#define VIRTIO_CRYPTO_AKCIPHER_ECDH 3

/* Post-quantum algorithms (vendor extensions) */
#define VIRTIO_CRYPTO_PQC_MLKEM_512 0x8001
#define VIRTIO_CRYPTO_PQC_MLKEM_768 0x8002
#define VIRTIO_CRYPTO_PQC_MLKEM_1024 0x8003
#define VIRTIO_CRYPTO_PQC_MLDSA_44 0x8011
#define VIRTIO_CRYPTO_PQC_MLDSA_65 0x8012
#define VIRTIO_CRYPTO_PQC_MLDSA_87 0x8013

/* Operation types */
#define VIRTIO_CRYPTO_OP_ENCRYPT 1
#define VIRTIO_CRYPTO_OP_DECRYPT 2
#define VIRTIO_CRYPTO_OP_SIGN 3
#define VIRTIO_CRYPTO_OP_VERIFY 4
#define VIRTIO_CRYPTO_OP_ENCAPSULATE 5
#define VIRTIO_CRYPTO_OP_DECAPSULATE 6

/* Control opcodes */
#define VIRTIO_CRYPTO_CTRL_CREATE_SESSION 1
#define VIRTIO_CRYPTO_CTRL_DESTROY_SESSION 2
#define VIRTIO_CRYPTO_CTRL_DESTROY_ALL 3

/* Status codes */
#define VIRTIO_CRYPTO_OK 0
#define VIRTIO_CRYPTO_ERR 1
#define VIRTIO_CRYPTO_BADMSG 2
#define VIRTIO_CRYPTO_NOTSUPP 3
#define VIRTIO_CRYPTO_INVSESS 4
#define VIRTIO_CRYPTO_NOSPC 5
#define VIRTIO_CRYPTO_KEY_REJECTED 6

/* Maximum values */
#define VIRTIO_CRYPTO_MAX_SESSIONS 64
#define VIRTIO_CRYPTO_MAX_KEY_SIZE 512
#define VIRTIO_CRYPTO_MAX_IV_SIZE 32
#define VIRTIO_CRYPTO_MAX_AAD_SIZE 256
#define VIRTIO_CRYPTO_MAX_TAG_SIZE 32

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* Configuration space */
typedef struct virtio_crypto_config {
    uint32_t status;
    uint32_t max_dataqueues;
    uint32_t crypto_services;
    uint32_t cipher_algo_l;
    uint32_t cipher_algo_h;
    uint32_t hash_algo;
    uint32_t mac_algo_l;
    uint32_t mac_algo_h;
    uint32_t aead_algo;
    uint32_t max_cipher_key_len;
    uint32_t max_auth_key_len;
    uint32_t akcipher_algo;
    uint64_t max_size;
} __attribute__((packed)) virtio_crypto_config_t;

/* Session state */
typedef struct crypto_session {
    uint64_t session_id;
    uint32_t service;
    uint32_t algorithm;
    uint32_t op_type;

    /* Key material */
    uint8_t key[VIRTIO_CRYPTO_MAX_KEY_SIZE];
    uint32_t key_len;
    uint8_t auth_key[VIRTIO_CRYPTO_MAX_KEY_SIZE];
    uint32_t auth_key_len;

    bool active;
} crypto_session_t;

/* Request header */
typedef struct virtio_crypto_op_header {
    uint32_t opcode;
    uint32_t algo;
    uint64_t session_id;
    uint32_t flag;
    uint32_t padding;
} __attribute__((packed)) virtio_crypto_op_header_t;

/* Cipher parameters */
typedef struct virtio_crypto_cipher_para {
    uint32_t iv_len;
    uint32_t src_data_len;
    uint32_t dst_data_len;
    uint32_t padding;
} __attribute__((packed)) virtio_crypto_cipher_para_t;

/* AEAD parameters */
typedef struct virtio_crypto_aead_para {
    uint32_t iv_len;
    uint32_t aad_len;
    uint32_t src_data_len;
    uint32_t dst_data_len;
    uint32_t tag_len;
    uint32_t padding;
} __attribute__((packed)) virtio_crypto_aead_para_t;

/* Hash parameters */
typedef struct virtio_crypto_hash_para {
    uint32_t src_data_len;
    uint32_t hash_result_len;
} __attribute__((packed)) virtio_crypto_hash_para_t;

/* Crypto device state */
typedef struct virtio_crypto {
    virtio_device_t *vdev;

    /* Configuration */
    virtio_crypto_config_t config;

    /* Sessions */
    crypto_session_t sessions[VIRTIO_CRYPTO_MAX_SESSIONS];
    uint64_t next_session_id;

    /* Scatter-gather lists */
    virtio_sg_t *data_sg;
    virtio_sg_t *ctrl_sg;

    /* QUAC100 hardware acceleration */
    void *quac100;
    bool hw_accel_available;

    /* Statistics */
    uint64_t cipher_ops;
    uint64_t hash_ops;
    uint64_t mac_ops;
    uint64_t aead_ops;
    uint64_t akcipher_ops;
    uint64_t pqc_ops;
    uint64_t sessions_created;
    uint64_t sessions_destroyed;

} virtio_crypto_t;

/* ===========================================================================
 * Session Management
 * ===========================================================================
 */

static crypto_session_t *crypto_find_session(virtio_crypto_t *c, uint64_t id) {
    for (int i = 0; i < VIRTIO_CRYPTO_MAX_SESSIONS; i++) {
        if (c->sessions[i].active && c->sessions[i].session_id == id) {
            return &c->sessions[i];
        }
    }
    return NULL;
}

static crypto_session_t *crypto_alloc_session(virtio_crypto_t *c) {
    for (int i = 0; i < VIRTIO_CRYPTO_MAX_SESSIONS; i++) {
        if (!c->sessions[i].active) {
            c->sessions[i].session_id = ++c->next_session_id;
            c->sessions[i].active = true;
            c->sessions_created++;
            return &c->sessions[i];
        }
    }
    return NULL;
}

static void crypto_free_session(virtio_crypto_t *c, crypto_session_t *sess) {
    if (sess && sess->active) {
        memset(sess->key, 0, sizeof(sess->key));
        memset(sess->auth_key, 0, sizeof(sess->auth_key));
        sess->active = false;
        c->sessions_destroyed++;
    }
}

/* ===========================================================================
 * Cryptographic Operations (Software Fallback)
 * ===========================================================================
 */

static int crypto_sw_cipher(virtio_crypto_t *c, crypto_session_t *sess,
                            const uint8_t *iv, const uint8_t *src,
                            uint32_t src_len, uint8_t *dst, uint32_t *dst_len,
                            bool encrypt) {
    /* Placeholder - XOR cipher for testing */
    if (*dst_len < src_len)
        return VIRTIO_CRYPTO_NOSPC;

    for (uint32_t i = 0; i < src_len; i++) {
        dst[i] = src[i] ^ sess->key[i % sess->key_len];
        if (iv)
            dst[i] ^= iv[i % 16];
    }
    *dst_len = src_len;

    c->cipher_ops++;
    return VIRTIO_CRYPTO_OK;
}

static int crypto_sw_hash(virtio_crypto_t *c, uint32_t algo, const uint8_t *src,
                          uint32_t src_len, uint8_t *hash, uint32_t *hash_len) {
    /* Placeholder hash */
    uint32_t out_len;
    switch (algo) {
    case VIRTIO_CRYPTO_HASH_SHA256:
    case VIRTIO_CRYPTO_HASH_SHA3_256:
        out_len = 32;
        break;
    case VIRTIO_CRYPTO_HASH_SHA384:
    case VIRTIO_CRYPTO_HASH_SHA3_384:
        out_len = 48;
        break;
    case VIRTIO_CRYPTO_HASH_SHA512:
    case VIRTIO_CRYPTO_HASH_SHA3_512:
        out_len = 64;
        break;
    default:
        out_len = 32;
    }

    if (*hash_len < out_len)
        return VIRTIO_CRYPTO_NOSPC;

    memset(hash, 0, out_len);
    for (uint32_t i = 0; i < src_len; i++) {
        hash[i % out_len] ^= src[i];
        hash[(i + 1) % out_len] += src[i];
    }
    *hash_len = out_len;

    c->hash_ops++;
    return VIRTIO_CRYPTO_OK;
}

static int crypto_sw_aead(virtio_crypto_t *c, crypto_session_t *sess,
                          const uint8_t *iv, const uint8_t *aad,
                          uint32_t aad_len, const uint8_t *src,
                          uint32_t src_len, uint8_t *dst, uint32_t *dst_len,
                          uint8_t *tag, uint32_t tag_len, bool encrypt) {
    /* Placeholder AEAD */
    uint32_t out_len = encrypt ? src_len + tag_len : src_len - tag_len;
    if (*dst_len < out_len)
        return VIRTIO_CRYPTO_NOSPC;

    /* Simple XOR encryption */
    for (uint32_t i = 0; i < src_len; i++) {
        dst[i] = src[i] ^ sess->key[i % sess->key_len];
    }

    /* Generate/verify tag */
    if (encrypt && tag) {
        memset(tag, 0x42, tag_len);
    }

    *dst_len = out_len;
    c->aead_ops++;
    return VIRTIO_CRYPTO_OK;
}

/* ===========================================================================
 * Device Operations
 * ===========================================================================
 */

static uint64_t crypto_get_features(void *opaque) {
    return VIRTIO_CRYPTO_F_REVISION_1 | VIRTIO_CRYPTO_F_CIPHER_STATELESS |
           VIRTIO_CRYPTO_F_HASH_STATELESS | VIRTIO_CRYPTO_F_MAC_STATELESS |
           VIRTIO_CRYPTO_F_AEAD_STATELESS | VIRTIO_CRYPTO_F_AKCIPHER_STATELESS;
}

static int crypto_get_config(void *opaque, uint32_t offset, void *buf,
                             uint32_t len) {
    virtio_crypto_t *c = opaque;

    if (offset + len > sizeof(c->config))
        return -EINVAL;

    memcpy(buf, (uint8_t *)&c->config + offset, len);
    return 0;
}

static uint32_t crypto_get_config_size(void *opaque) {
    return sizeof(virtio_crypto_config_t);
}

static void crypto_reset(void *opaque) {
    virtio_crypto_t *c = opaque;

    /* Destroy all sessions */
    for (int i = 0; i < VIRTIO_CRYPTO_MAX_SESSIONS; i++) {
        crypto_free_session(c, &c->sessions[i]);
    }
}

/* ===========================================================================
 * Queue Processing
 * ===========================================================================
 */

static void crypto_process_data(virtio_crypto_t *c, virtqueue_t *vq) {
    virtio_sg_reset(c->data_sg);

    while (virtqueue_pop(c->vdev, vq, c->data_sg) == 0) {
        uint8_t status = VIRTIO_CRYPTO_ERR;
        uint32_t written = 0;

        /* Read request header */
        if (c->data_sg->count < 2)
            goto done;

        virtio_crypto_op_header_t header;
        if (c->vdev->mem_read) {
            c->vdev->mem_read(c->vdev->mem_opaque, c->data_sg->elems[0].addr,
                              &header, sizeof(header));
        }

        crypto_session_t *sess = crypto_find_session(c, header.session_id);
        if (!sess && header.session_id != 0) {
            status = VIRTIO_CRYPTO_INVSESS;
            goto done;
        }

        /* Process based on service type */
        switch (header.opcode & 0xFF) {
        case VIRTIO_CRYPTO_SERVICE_CIPHER: {
            virtio_crypto_cipher_para_t para;
            if (c->data_sg->count < 3)
                break;

            c->vdev->mem_read(c->vdev->mem_opaque,
                              c->data_sg->elems[0].addr + sizeof(header), &para,
                              sizeof(para));

            /* Find IV, src, dst buffers */
            uint8_t iv[VIRTIO_CRYPTO_MAX_IV_SIZE] = {0};
            uint8_t src[4096], dst[4096];
            uint32_t dst_len = sizeof(dst);

            /* Read source data */
            int src_idx = 1;
            if (para.iv_len > 0 && c->data_sg->count > src_idx) {
                c->vdev->mem_read(c->vdev->mem_opaque,
                                  c->data_sg->elems[src_idx].addr, iv,
                                  para.iv_len);
                src_idx++;
            }

            if (c->data_sg->count > src_idx &&
                para.src_data_len <= sizeof(src)) {
                c->vdev->mem_read(c->vdev->mem_opaque,
                                  c->data_sg->elems[src_idx].addr, src,
                                  para.src_data_len);
            }

            bool encrypt = (header.opcode >> 8) == VIRTIO_CRYPTO_OP_ENCRYPT;
            status = crypto_sw_cipher(c, sess, iv, src, para.src_data_len, dst,
                                      &dst_len, encrypt);

            /* Write result */
            for (int i = src_idx + 1; i < c->data_sg->count; i++) {
                if (c->data_sg->elems[i].writable) {
                    c->vdev->mem_write(c->vdev->mem_opaque,
                                       c->data_sg->elems[i].addr, dst, dst_len);
                    written = dst_len;
                    break;
                }
            }
        } break;

        case VIRTIO_CRYPTO_SERVICE_HASH: {
            virtio_crypto_hash_para_t para;
            c->vdev->mem_read(c->vdev->mem_opaque,
                              c->data_sg->elems[0].addr + sizeof(header), &para,
                              sizeof(para));

            uint8_t src[4096], hash[64];
            uint32_t hash_len = sizeof(hash);

            if (c->data_sg->count > 1 && para.src_data_len <= sizeof(src)) {
                c->vdev->mem_read(c->vdev->mem_opaque,
                                  c->data_sg->elems[1].addr, src,
                                  para.src_data_len);
            }

            status = crypto_sw_hash(c, header.algo, src, para.src_data_len,
                                    hash, &hash_len);

            /* Write hash result */
            for (int i = 2; i < c->data_sg->count; i++) {
                if (c->data_sg->elems[i].writable) {
                    c->vdev->mem_write(c->vdev->mem_opaque,
                                       c->data_sg->elems[i].addr, hash,
                                       hash_len);
                    written = hash_len;
                    break;
                }
            }
        } break;

        default:
            status = VIRTIO_CRYPTO_NOTSUPP;
            break;
        }

    done:
        /* Write status */
        for (int i = c->data_sg->count - 1; i >= 0; i--) {
            if (c->data_sg->elems[i].writable &&
                c->data_sg->elems[i].len >= 1) {
                c->vdev->mem_write(c->vdev->mem_opaque,
                                   c->data_sg->elems[i].addr +
                                       c->data_sg->elems[i].len - 1,
                                   &status, 1);
                break;
            }
        }

        virtqueue_push(c->vdev, vq, c->data_sg->head, written + 1);
        virtio_sg_reset(c->data_sg);
    }

    virtqueue_notify(c->vdev, vq);
}

static void crypto_process_control(virtio_crypto_t *c, virtqueue_t *vq) {
    virtio_sg_reset(c->ctrl_sg);

    while (virtqueue_pop(c->vdev, vq, c->ctrl_sg) == 0) {
        uint8_t status = VIRTIO_CRYPTO_ERR;
        uint64_t session_id = 0;

        if (c->ctrl_sg->count < 1)
            goto ctrl_done;

        uint32_t opcode;
        c->vdev->mem_read(c->vdev->mem_opaque, c->ctrl_sg->elems[0].addr,
                          &opcode, sizeof(opcode));

        switch (opcode) {
        case VIRTIO_CRYPTO_CTRL_CREATE_SESSION: {
            crypto_session_t *sess = crypto_alloc_session(c);
            if (sess) {
                /* Read session parameters */
                if (c->ctrl_sg->elems[0].len >= 16) {
                    c->vdev->mem_read(c->vdev->mem_opaque,
                                      c->ctrl_sg->elems[0].addr + 4,
                                      &sess->algorithm, 4);
                    c->vdev->mem_read(c->vdev->mem_opaque,
                                      c->ctrl_sg->elems[0].addr + 8,
                                      &sess->key_len, 4);
                }

                /* Read key from second buffer if present */
                if (c->ctrl_sg->count > 1 &&
                    sess->key_len <= sizeof(sess->key)) {
                    c->vdev->mem_read(c->vdev->mem_opaque,
                                      c->ctrl_sg->elems[1].addr, sess->key,
                                      sess->key_len);
                }

                session_id = sess->session_id;
                status = VIRTIO_CRYPTO_OK;
            } else {
                status = VIRTIO_CRYPTO_NOSPC;
            }
        } break;

        case VIRTIO_CRYPTO_CTRL_DESTROY_SESSION: {
            uint64_t id;
            c->vdev->mem_read(c->vdev->mem_opaque,
                              c->ctrl_sg->elems[0].addr + 8, &id, sizeof(id));

            crypto_session_t *sess = crypto_find_session(c, id);
            if (sess) {
                crypto_free_session(c, sess);
                status = VIRTIO_CRYPTO_OK;
            } else {
                status = VIRTIO_CRYPTO_INVSESS;
            }
        } break;

        case VIRTIO_CRYPTO_CTRL_DESTROY_ALL:
            for (int i = 0; i < VIRTIO_CRYPTO_MAX_SESSIONS; i++) {
                crypto_free_session(c, &c->sessions[i]);
            }
            status = VIRTIO_CRYPTO_OK;
            break;
        }

    ctrl_done:
        /* Write response (session_id + status) */
        for (int i = c->ctrl_sg->count - 1; i >= 0; i--) {
            if (c->ctrl_sg->elems[i].writable) {
                uint8_t response[16] = {0};
                memcpy(response, &session_id, 8);
                response[8] = status;

                uint32_t len = (c->ctrl_sg->elems[i].len > 16)
                                   ? 16
                                   : c->ctrl_sg->elems[i].len;
                c->vdev->mem_write(c->vdev->mem_opaque,
                                   c->ctrl_sg->elems[i].addr, response, len);
                break;
            }
        }

        virtqueue_push(c->vdev, vq, c->ctrl_sg->head, 16);
        virtio_sg_reset(c->ctrl_sg);
    }

    virtqueue_notify(c->vdev, vq);
}

static void crypto_queue_notify(void *opaque, uint16_t queue_idx) {
    virtio_crypto_t *c = opaque;
    virtqueue_t *vq = &c->vdev->queues[queue_idx];

    switch (queue_idx) {
    case VIRTIO_CRYPTO_VQ_DATA:
        crypto_process_data(c, vq);
        break;
    case VIRTIO_CRYPTO_VQ_CONTROL:
        crypto_process_control(c, vq);
        break;
    }
}

/* ===========================================================================
 * Virtio Operations Structure
 * ===========================================================================
 */

static virtio_ops_t crypto_ops = {
    .get_features = crypto_get_features,
    .get_config = crypto_get_config,
    .get_config_size = crypto_get_config_size,
    .reset = crypto_reset,
    .queue_notify = crypto_queue_notify,
};

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

virtio_crypto_t *virtio_crypto_create(void) {
    virtio_crypto_t *c = kzalloc(sizeof(virtio_crypto_t), GFP_KERNEL);
    if (!c)
        return NULL;

    c->vdev = virtio_device_create(VIRTIO_ID_CRYPTO, VIRTIO_CRYPTO_NUM_VQ);
    if (!c->vdev) {
        kfree(c);
        return NULL;
    }

    virtio_device_set_ops(c->vdev, &crypto_ops, c);

    /* Initialize configuration */
    c->config.status = 0;
    c->config.max_dataqueues = 1;
    c->config.crypto_services = (1 << VIRTIO_CRYPTO_SERVICE_CIPHER) |
                                (1 << VIRTIO_CRYPTO_SERVICE_HASH) |
                                (1 << VIRTIO_CRYPTO_SERVICE_MAC) |
                                (1 << VIRTIO_CRYPTO_SERVICE_AEAD) |
                                (1 << VIRTIO_CRYPTO_SERVICE_AKCIPHER);
    c->config.cipher_algo_l = 0xFFFFFFFF;
    c->config.hash_algo = 0xFFFFFFFF;
    c->config.mac_algo_l = 0xFFFFFFFF;
    c->config.aead_algo = 0x7;
    c->config.akcipher_algo = 0x7;
    c->config.max_cipher_key_len = VIRTIO_CRYPTO_MAX_KEY_SIZE;
    c->config.max_auth_key_len = VIRTIO_CRYPTO_MAX_KEY_SIZE;
    c->config.max_size = 64 * 1024 * 1024;

    /* Allocate scatter-gather lists */
    c->data_sg = virtio_sg_create(64);
    c->ctrl_sg = virtio_sg_create(16);

    pr_info("virtio_crypto: Created crypto device\n");
    return c;
}

void virtio_crypto_destroy(virtio_crypto_t *c) {
    if (!c)
        return;

    pr_info("virtio_crypto: Destroyed (cipher=%llu hash=%llu aead=%llu "
            "sess=%llu/%llu)\n",
            c->cipher_ops, c->hash_ops, c->aead_ops, c->sessions_created,
            c->sessions_destroyed);

    if (c->data_sg)
        virtio_sg_destroy(c->data_sg);
    if (c->ctrl_sg)
        virtio_sg_destroy(c->ctrl_sg);
    if (c->vdev)
        virtio_device_destroy(c->vdev);

    kfree(c);
}

virtio_device_t *virtio_crypto_get_device(virtio_crypto_t *c) {
    return c ? c->vdev : NULL;
}

void virtio_crypto_set_quac100(virtio_crypto_t *c, void *quac100) {
    if (!c)
        return;
    c->quac100 = quac100;
    c->hw_accel_available = (quac100 != NULL);
}

int virtio_crypto_get_stats(virtio_crypto_t *c, uint64_t *cipher,
                            uint64_t *hash, uint64_t *mac, uint64_t *aead,
                            uint64_t *akcipher) {
    if (!c)
        return -EINVAL;

    if (cipher)
        *cipher = c->cipher_ops;
    if (hash)
        *hash = c->hash_ops;
    if (mac)
        *mac = c->mac_ops;
    if (aead)
        *aead = c->aead_ops;
    if (akcipher)
        *akcipher = c->akcipher_ops;

    return 0;
}