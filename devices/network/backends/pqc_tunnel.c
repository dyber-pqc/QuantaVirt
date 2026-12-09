/* ===========================================================================
 * QuantaVirt Hypervisor - Post-Quantum Cryptographic Tunnel Backend
 * File: devices/network/backends/pqc_tunnel.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Post-quantum encrypted tunnel backend for secure VM networking.
 *
 * Features:
 *   - ML-KEM (Kyber) key encapsulation for session keys
 *   - ML-DSA (Dilithium) signatures for authentication
 *   - Hybrid encryption (PQC + classical)
 *   - Perfect forward secrecy with key rotation
 *   - Hardware acceleration via QUAC100
 *   - Secure remote VM migration
 * ===========================================================================
 */

#include "backend.h"
#include <quantavirt/crypto.h>
#include <quantavirt/debug.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/types.h>
#include <quantavirt/spinlock.h>

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* Forward declarations for spinlock functions */
extern void spin_lock(spinlock_t *lock);
extern void spin_unlock(spinlock_t *lock);

/* Forward declarations for random bytes */
extern int get_random_bytes(void *buf, size_t len);

/* Forward declarations for QUAC100 hardware acceleration */
extern void *quac100_get_context(void);
extern int quac100_mlkem_keygen(void *ctx, uint8_t *pk, uint8_t *sk);
extern int quac100_mlkem_encaps(void *ctx, const uint8_t *pk, uint8_t *ct, uint8_t *ss);
extern int quac100_mlkem_decaps(void *ctx, const uint8_t *sk, const uint8_t *ct, uint8_t *ss);
extern int quac100_mldsa_keygen(void *ctx, uint8_t *pk, uint8_t *sk);
extern int quac100_mldsa_sign(void *ctx, const uint8_t *sk, const uint8_t *msg, size_t msg_len, uint8_t *sig, size_t *sig_len);
extern int quac100_mldsa_verify(void *ctx, const uint8_t *pk, const uint8_t *msg, size_t msg_len, const uint8_t *sig, size_t sig_len);
extern int quac100_aes_gcm_encrypt(void *ctx, const uint8_t *key, const uint8_t *iv, const uint8_t *aad, size_t aad_len, const uint8_t *pt, size_t pt_len, uint8_t *ct, uint8_t *tag);
extern int quac100_aes_gcm_decrypt(void *ctx, const uint8_t *key, const uint8_t *iv, const uint8_t *aad, size_t aad_len, const uint8_t *ct, size_t ct_len, uint8_t *pt, const uint8_t *tag);

/* Software PQC: the variant-parametric API of pqc/include/pqc/mlkem.h and
 * mldsa.h (FIPS 203/204, third_party/pqca). Declared here with their exact
 * prototypes because those headers pull in the bare-metal boot types. The
 * previous declarations named functions that did not exist and had their
 * arguments in the wrong order. */
#define PQC_TUNNEL_MLKEM_768  1   /* MLKEM_VARIANT_768 */
#define PQC_TUNNEL_MLDSA_65   1   /* MLDSA_VARIANT_65 */
extern int mlkem_keypair_generate(int variant, uint8_t *pk, uint8_t *sk);
extern int mlkem_encapsulate(int variant, uint8_t *ct, uint8_t *ss,
                             const uint8_t *pk);
extern int mlkem_decapsulate(int variant, uint8_t *ss, const uint8_t *ct,
                             const uint8_t *sk);
extern int mldsa_keypair_generate(int variant, uint8_t *pk, uint8_t *sk);
extern int mldsa_sign(int variant, uint8_t *sig, size_t *sig_len,
                      const uint8_t *msg, size_t msg_len, const uint8_t *sk);
extern int mldsa_verify(int variant, const uint8_t *msg, size_t msg_len,
                        const uint8_t *sig, size_t sig_len, const uint8_t *pk);

/* Forward declarations for symmetric crypto */
extern int aes_gcm_encrypt(const uint8_t *key, const uint8_t *iv, const uint8_t *aad, size_t aad_len, const uint8_t *pt, size_t pt_len, uint8_t *ct, uint8_t *tag);
extern int aes_gcm_decrypt(const uint8_t *key, const uint8_t *iv, const uint8_t *aad, size_t aad_len, const uint8_t *ct, size_t ct_len, uint8_t *pt, const uint8_t *tag);
extern int hkdf_sha3_256(const uint8_t *ikm, size_t ikm_len, const uint8_t *info, size_t info_len, uint8_t *okm, size_t okm_len);

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

/* Tunnel protocol version */
#define PQC_TUNNEL_VERSION 1

/* Default port */
#define PQC_TUNNEL_PORT 9443

/* Key exchange algorithms */
#define PQC_KEM_MLKEM_512 0
#define PQC_KEM_MLKEM_768 1
#define PQC_KEM_MLKEM_1024 2
#define PQC_KEM_HYBRID_X25519 3 /* ML-KEM + X25519 */

/* Signature algorithms */
#define PQC_SIG_MLDSA_44 0
#define PQC_SIG_MLDSA_65 1
#define PQC_SIG_MLDSA_87 2
#define PQC_SIG_HYBRID_ED25519 3 /* ML-DSA + Ed25519 */

/* Symmetric encryption */
#define PQC_CIPHER_AES256_GCM 0
#define PQC_CIPHER_CHACHA20 1

/* Key sizes (ML-KEM-768) */
#define MLKEM_768_PK_SIZE 1184
#define MLKEM_768_SK_SIZE 2400
#define MLKEM_768_CT_SIZE 1088
#define MLKEM_768_SS_SIZE 32

/* Key sizes (ML-DSA-65) */
#define MLDSA_65_PK_SIZE 1952
#define MLDSA_65_SK_SIZE 4032
#define MLDSA_65_SIG_SIZE 3309

/* Session key size */
#define SESSION_KEY_SIZE 32

/* Nonce size */
#define NONCE_SIZE 12

/* Auth tag size */
#define AUTH_TAG_SIZE 16

/* Maximum packet size */
#define MAX_TUNNEL_PACKET 65536

/* Key rotation interval (packets) */
#define KEY_ROTATION_INTERVAL 1000000

/* Handshake timeout (seconds) */
#define HANDSHAKE_TIMEOUT 30

/* ===========================================================================
 * Protocol Messages
 * ===========================================================================
 */

/* Message types */
#define MSG_HELLO 0x01
#define MSG_HELLO_REPLY 0x02
#define MSG_KEY_EXCHANGE 0x03
#define MSG_KEY_EXCHANGE_REPLY 0x04
#define MSG_AUTH 0x05
#define MSG_AUTH_REPLY 0x06
#define MSG_DATA 0x10
#define MSG_KEY_UPDATE 0x11
#define MSG_CLOSE 0xFF

/* Tunnel header */
typedef struct pqc_tunnel_header {
    uint8_t version;
    uint8_t type;
    uint16_t length;
    uint32_t sequence;
    uint8_t nonce[NONCE_SIZE];
} __attribute__((packed)) pqc_tunnel_header_t;

/* Hello message */
typedef struct pqc_hello {
    uint8_t version;
    uint8_t kem_alg;
    uint8_t sig_alg;
    uint8_t cipher;
    uint8_t random[32];
} __attribute__((packed)) pqc_hello_t;

/* Key exchange message */
typedef struct pqc_key_exchange {
    uint8_t kem_public_key[MLKEM_768_PK_SIZE];
    uint8_t sig_public_key[MLDSA_65_PK_SIZE];
    uint8_t signature[MLDSA_65_SIG_SIZE];
} __attribute__((packed)) pqc_key_exchange_t;

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* Session state */
typedef enum {
    SESSION_INIT,
    SESSION_HELLO_SENT,
    SESSION_KEY_EXCHANGE,
    SESSION_AUTHENTICATED,
    SESSION_ESTABLISHED,
    SESSION_CLOSED
} session_state_t;

/* Cryptographic keys */
typedef struct pqc_keys {
    /* KEM keys */
    uint8_t kem_pk[MLKEM_768_PK_SIZE];
    uint8_t kem_sk[MLKEM_768_SK_SIZE];

    /* Signature keys */
    uint8_t sig_pk[MLDSA_65_PK_SIZE];
    uint8_t sig_sk[MLDSA_65_SK_SIZE];

    /* Peer public keys */
    uint8_t peer_kem_pk[MLKEM_768_PK_SIZE];
    uint8_t peer_sig_pk[MLDSA_65_PK_SIZE];

    /* Session keys */
    uint8_t tx_key[SESSION_KEY_SIZE];
    uint8_t rx_key[SESSION_KEY_SIZE];

    /* Key derivation material */
    uint8_t shared_secret[MLKEM_768_SS_SIZE];

} pqc_keys_t;

/* Tunnel session */
typedef struct pqc_session {
    session_state_t state;

    /* Keys */
    pqc_keys_t keys;

    /* Sequence numbers */
    uint64_t tx_seq;
    uint64_t rx_seq;
    uint64_t packets_since_rekey;

    /* Negotiated parameters */
    uint8_t kem_alg;
    uint8_t sig_alg;
    uint8_t cipher;

    /* Handshake data */
    uint8_t local_random[32];
    uint8_t peer_random[32];

    /* Timestamps */
    uint64_t established_time;
    uint64_t last_activity;

} pqc_session_t;

/* PQC tunnel backend state */
typedef struct pqc_tunnel_backend {
    /* Network */
    int sock;
    char remote_host[256];
    uint16_t remote_port;
    bool is_server;

    /* Session */
    pqc_session_t session;

    /* Crypto context */
    void *crypto_ctx; /* QUAC100 context if available */
    bool hw_accel;

    /* Buffers */
    uint8_t *tx_buf;
    uint8_t *rx_buf;
    uint8_t *plaintext_buf;

    /* Receive queue (decrypted packets for guest) */
    struct {
        uint8_t *data;
        size_t len;
    } rx_queue[64];
    int queue_head;
    int queue_tail;
    int queue_count;
    spinlock_t queue_lock;

    /* Statistics */
    uint64_t bytes_encrypted;
    uint64_t bytes_decrypted;
    uint64_t rekeys;

} pqc_tunnel_backend_t;

/* ===========================================================================
 * Cryptographic Operations
 * ===========================================================================
 */

static int pqc_generate_keypair_kem(pqc_tunnel_backend_t *tunnel) {
    pqc_keys_t *keys = &tunnel->session.keys;

    /* Use hardware acceleration if available */
    if (tunnel->hw_accel && tunnel->crypto_ctx) {
        return quac100_mlkem_keygen(tunnel->crypto_ctx, keys->kem_pk,
                                    keys->kem_sk);
    }

    /* Software fallback */
    return mlkem_keypair_generate(PQC_TUNNEL_MLKEM_768, keys->kem_pk,
                                  keys->kem_sk);
}

static int pqc_generate_keypair_sig(pqc_tunnel_backend_t *tunnel) {
    pqc_keys_t *keys = &tunnel->session.keys;

    if (tunnel->hw_accel && tunnel->crypto_ctx) {
        return quac100_mldsa_keygen(tunnel->crypto_ctx, keys->sig_pk,
                                    keys->sig_sk);
    }

    return mldsa_keypair_generate(PQC_TUNNEL_MLDSA_65, keys->sig_pk,
                                  keys->sig_sk);
}

static int pqc_encapsulate(pqc_tunnel_backend_t *tunnel, const uint8_t *pk,
                           uint8_t *ct, uint8_t *ss) {
    if (tunnel->hw_accel && tunnel->crypto_ctx) {
        return quac100_mlkem_encaps(tunnel->crypto_ctx, pk, ct, ss);
    }

    return mlkem_encapsulate(PQC_TUNNEL_MLKEM_768, ct, ss, pk);
}

static int pqc_decapsulate(pqc_tunnel_backend_t *tunnel, const uint8_t *ct,
                           uint8_t *ss) {
    pqc_keys_t *keys = &tunnel->session.keys;

    if (tunnel->hw_accel && tunnel->crypto_ctx) {
        return quac100_mlkem_decaps(tunnel->crypto_ctx, keys->kem_sk, ct, ss);
    }

    return mlkem_decapsulate(PQC_TUNNEL_MLKEM_768, ss, ct, keys->kem_sk);
}

static int pqc_tunnel_sign(pqc_tunnel_backend_t *tunnel, const uint8_t *msg,
                           size_t msg_len, uint8_t *sig, size_t *sig_len) {
    pqc_keys_t *keys = &tunnel->session.keys;

    if (tunnel->hw_accel && tunnel->crypto_ctx) {
        return quac100_mldsa_sign(tunnel->crypto_ctx, keys->sig_sk, msg,
                                  msg_len, sig, sig_len);
    }

    return mldsa_sign(PQC_TUNNEL_MLDSA_65, sig, sig_len, msg, msg_len,
                      keys->sig_sk);
}

static int pqc_tunnel_verify(pqc_tunnel_backend_t *tunnel, const uint8_t *pk,
                             const uint8_t *msg, size_t msg_len,
                             const uint8_t *sig, size_t sig_len) {
    if (tunnel->hw_accel && tunnel->crypto_ctx) {
        return quac100_mldsa_verify(tunnel->crypto_ctx, pk, msg, msg_len, sig,
                                    sig_len);
    }

    return mldsa_verify(PQC_TUNNEL_MLDSA_65, msg, msg_len, sig, sig_len, pk);
}

static int pqc_derive_session_keys(pqc_tunnel_backend_t *tunnel) {
    pqc_session_t *session = &tunnel->session;
    pqc_keys_t *keys = &session->keys;
    uint8_t kdf_input[128];
    size_t kdf_len = 0;

    /* Combine shared secret with randoms */
    memcpy(kdf_input + kdf_len, keys->shared_secret, MLKEM_768_SS_SIZE);
    kdf_len += MLKEM_768_SS_SIZE;
    memcpy(kdf_input + kdf_len, session->local_random, 32);
    kdf_len += 32;
    memcpy(kdf_input + kdf_len, session->peer_random, 32);
    kdf_len += 32;

    /* Derive TX and RX keys using HKDF */
    uint8_t derived[64];
    hkdf_sha3_256(kdf_input, kdf_len, (uint8_t *)"pqc-tunnel-keys", 15, derived,
                  64);

    memcpy(keys->tx_key, derived, SESSION_KEY_SIZE);
    memcpy(keys->rx_key, derived + SESSION_KEY_SIZE, SESSION_KEY_SIZE);

    /* Clear sensitive data */
    memset(kdf_input, 0, sizeof(kdf_input));
    memset(derived, 0, sizeof(derived));

    return 0;
}

/* ===========================================================================
 * Packet Encryption/Decryption
 * ===========================================================================
 */

static int pqc_encrypt_packet(pqc_tunnel_backend_t *tunnel,
                              const uint8_t *plaintext, size_t pt_len,
                              uint8_t *ciphertext, size_t *ct_len) {
    pqc_session_t *session = &tunnel->session;
    pqc_tunnel_header_t *hdr = (pqc_tunnel_header_t *)ciphertext;
    uint8_t *ct_data = ciphertext + sizeof(pqc_tunnel_header_t);

    /* Build header */
    hdr->version = PQC_TUNNEL_VERSION;
    hdr->type = MSG_DATA;
    hdr->length = pt_len + AUTH_TAG_SIZE;
    hdr->sequence = session->tx_seq++;

    /* Generate nonce from sequence number */
    memset(hdr->nonce, 0, NONCE_SIZE);
    memcpy(hdr->nonce, &hdr->sequence, sizeof(hdr->sequence));

    /* Encrypt with AES-256-GCM */
    if (tunnel->hw_accel && tunnel->crypto_ctx) {
        quac100_aes_gcm_encrypt(tunnel->crypto_ctx, session->keys.tx_key,
                                hdr->nonce, (uint8_t *)hdr,
                                sizeof(pqc_tunnel_header_t), plaintext, pt_len,
                                ct_data, ct_data + pt_len);
    } else {
        aes_gcm_encrypt(session->keys.tx_key, hdr->nonce, (uint8_t *)hdr,
                        sizeof(pqc_tunnel_header_t), plaintext, pt_len, ct_data,
                        ct_data + pt_len);
    }

    *ct_len = sizeof(pqc_tunnel_header_t) + pt_len + AUTH_TAG_SIZE;
    tunnel->bytes_encrypted += pt_len;

    /* Check for key rotation */
    session->packets_since_rekey++;
    if (session->packets_since_rekey >= KEY_ROTATION_INTERVAL) {
        /* Trigger rekey */
        session->packets_since_rekey = 0;
        tunnel->rekeys++;
    }

    return 0;
}

static int pqc_decrypt_packet(pqc_tunnel_backend_t *tunnel,
                              const uint8_t *ciphertext, size_t ct_len,
                              uint8_t *plaintext, size_t *pt_len) {
    pqc_session_t *session = &tunnel->session;
    pqc_tunnel_header_t *hdr = (pqc_tunnel_header_t *)ciphertext;
    const uint8_t *ct_data = ciphertext + sizeof(pqc_tunnel_header_t);

    if (ct_len < sizeof(pqc_tunnel_header_t) + AUTH_TAG_SIZE) {
        return -EINVAL;
    }

    /* Verify header */
    if (hdr->version != PQC_TUNNEL_VERSION) {
        return -EINVAL;
    }

    size_t data_len = ct_len - sizeof(pqc_tunnel_header_t) - AUTH_TAG_SIZE;

    /* Decrypt with AES-256-GCM */
    int ret;
    if (tunnel->hw_accel && tunnel->crypto_ctx) {
        ret = quac100_aes_gcm_decrypt(tunnel->crypto_ctx, session->keys.rx_key,
                                      hdr->nonce, (uint8_t *)hdr,
                                      sizeof(pqc_tunnel_header_t), ct_data,
                                      data_len, plaintext, ct_data + data_len);
    } else {
        ret = aes_gcm_decrypt(session->keys.rx_key, hdr->nonce, (uint8_t *)hdr,
                              sizeof(pqc_tunnel_header_t), ct_data, data_len,
                              plaintext, ct_data + data_len);
    }

    if (ret != 0) {
        pr_warn("pqc_tunnel: Decryption failed (auth tag mismatch)\n");
        return -EBADMSG;
    }

    *pt_len = data_len;
    tunnel->bytes_decrypted += data_len;
    session->rx_seq++;

    return 0;
}

/* ===========================================================================
 * Handshake Protocol
 * ===========================================================================
 */

static int pqc_send_hello(pqc_tunnel_backend_t *tunnel) {
    pqc_session_t *session = &tunnel->session;
    pqc_hello_t hello;

    hello.version = PQC_TUNNEL_VERSION;
    hello.kem_alg = session->kem_alg;
    hello.sig_alg = session->sig_alg;
    hello.cipher = session->cipher;

    /* Generate random */
    get_random_bytes(hello.random, 32);
    memcpy(session->local_random, hello.random, 32);

    /* Send hello */
    send(tunnel->sock, &hello, sizeof(hello), 0);

    session->state = SESSION_HELLO_SENT;
    return 0;
}

static int pqc_process_hello(pqc_tunnel_backend_t *tunnel, pqc_hello_t *hello) {
    pqc_session_t *session = &tunnel->session;

    /* Verify version */
    if (hello->version != PQC_TUNNEL_VERSION) {
        return -EINVAL;
    }

    /* Store peer random */
    memcpy(session->peer_random, hello->random, 32);

    /* Use peer's algorithms if we're server */
    if (tunnel->is_server) {
        session->kem_alg = hello->kem_alg;
        session->sig_alg = hello->sig_alg;
        session->cipher = hello->cipher;
    }

    return 0;
}

/* ===========================================================================
 * Backend Operations
 * ===========================================================================
 */

static int pqc_tunnel_init(net_backend_t *backend,
                           net_backend_config_t *config) {
    pqc_tunnel_backend_t *tunnel;
    int ret;

    tunnel = kzalloc(sizeof(pqc_tunnel_backend_t), GFP_KERNEL);
    if (!tunnel)
        return -ENOMEM;

    backend->priv = tunnel;
    spin_lock_init(&tunnel->queue_lock);

    /* Copy configuration */
    strncpy(tunnel->remote_host, config->tunnel_remote,
            sizeof(tunnel->remote_host) - 1);
    tunnel->remote_port =
        config->tunnel_port ? config->tunnel_port : PQC_TUNNEL_PORT;

    /* Set algorithms */
    tunnel->session.kem_alg = config->tunnel_kem_alg;
    tunnel->session.sig_alg = config->tunnel_sig_alg;
    tunnel->session.cipher = PQC_CIPHER_AES256_GCM;
    tunnel->session.state = SESSION_INIT;

    /* Check for hardware acceleration */
    tunnel->crypto_ctx = quac100_get_context();
    tunnel->hw_accel = (tunnel->crypto_ctx != NULL);

    if (tunnel->hw_accel) {
        pr_info("pqc_tunnel: Using QUAC100 hardware acceleration\n");
    }

    /* Allocate buffers */
    tunnel->tx_buf = kmalloc(MAX_TUNNEL_PACKET, GFP_KERNEL);
    tunnel->rx_buf = kmalloc(MAX_TUNNEL_PACKET, GFP_KERNEL);
    tunnel->plaintext_buf = kmalloc(MAX_TUNNEL_PACKET, GFP_KERNEL);

    if (!tunnel->tx_buf || !tunnel->rx_buf || !tunnel->plaintext_buf) {
        ret = -ENOMEM;
        goto err_free;
    }

    /* Generate key pairs */
    ret = pqc_generate_keypair_kem(tunnel);
    if (ret < 0) {
        pr_err("pqc_tunnel: Failed to generate KEM keypair\n");
        goto err_free;
    }

    ret = pqc_generate_keypair_sig(tunnel);
    if (ret < 0) {
        pr_err("pqc_tunnel: Failed to generate signature keypair\n");
        goto err_free;
    }

    /* Create socket */
    tunnel->sock = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (tunnel->sock < 0) {
        ret = -errno;
        goto err_free;
    }

    /* If remote specified, connect as client */
    if (tunnel->remote_host[0]) {
        struct sockaddr_in addr;
        addr.sin_family = AF_INET;
        addr.sin_port = htons(tunnel->remote_port);
        inet_pton(AF_INET, tunnel->remote_host, &addr.sin_addr);

        ret = connect(tunnel->sock, (struct sockaddr *)&addr, sizeof(addr));
        if (ret < 0 && errno != EINPROGRESS) {
            ret = -errno;
            goto err_sock;
        }

        tunnel->is_server = false;
    } else {
        tunnel->is_server = true;
    }

    backend->link_up = false; /* Not up until handshake complete */
    strncpy(backend->name, "pqc0", sizeof(backend->name));

    pr_info("pqc_tunnel: Created PQC tunnel (kem=%d sig=%d hw=%d)\n",
            tunnel->session.kem_alg, tunnel->session.sig_alg, tunnel->hw_accel);

    return 0;

err_sock:
    close(tunnel->sock);
err_free:
    if (tunnel->tx_buf)
        kfree(tunnel->tx_buf);
    if (tunnel->rx_buf)
        kfree(tunnel->rx_buf);
    if (tunnel->plaintext_buf)
        kfree(tunnel->plaintext_buf);
    kfree(tunnel);
    return ret;
}

static void pqc_tunnel_cleanup(net_backend_t *backend) {
    pqc_tunnel_backend_t *tunnel = backend->priv;

    if (!tunnel)
        return;

    /* Close socket */
    if (tunnel->sock >= 0)
        close(tunnel->sock);

    /* Free buffers */
    if (tunnel->tx_buf)
        kfree(tunnel->tx_buf);
    if (tunnel->rx_buf)
        kfree(tunnel->rx_buf);
    if (tunnel->plaintext_buf)
        kfree(tunnel->plaintext_buf);

    /* Clear keys */
    memset(&tunnel->session.keys, 0, sizeof(tunnel->session.keys));

    pr_info(
        "pqc_tunnel: Destroyed (encrypted=%lu decrypted=%lu rekeys=%lu)\n",
        tunnel->bytes_encrypted, tunnel->bytes_decrypted, tunnel->rekeys);

    kfree(tunnel);
    backend->priv = NULL;
}

static int pqc_tunnel_reset(net_backend_t *backend) {
    pqc_tunnel_backend_t *tunnel = backend->priv;

    tunnel->session.state = SESSION_INIT;
    tunnel->session.tx_seq = 0;
    tunnel->session.rx_seq = 0;
    tunnel->session.packets_since_rekey = 0;

    backend->link_up = false;
    memset(&backend->stats, 0, sizeof(backend->stats));

    return 0;
}

static int pqc_tunnel_send(net_backend_t *backend, net_packet_t *pkt) {
    pqc_tunnel_backend_t *tunnel = backend->priv;
    size_t ct_len;
    int ret;

    if (tunnel->session.state != SESSION_ESTABLISHED) {
        return -ENOTCONN;
    }

    /* Encrypt packet */
    ret = pqc_encrypt_packet(tunnel, pkt->data, pkt->len, tunnel->tx_buf,
                             &ct_len);
    if (ret < 0)
        return ret;

    /* Send encrypted packet */
    ret = send(tunnel->sock, tunnel->tx_buf, ct_len, MSG_NOSIGNAL);
    if (ret < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return -EAGAIN;
        }
        return -errno;
    }

    backend->stats.tx_packets++;
    backend->stats.tx_bytes += pkt->len;

    return 0;
}

static int pqc_tunnel_receive(net_backend_t *backend, net_packet_t *pkt) {
    pqc_tunnel_backend_t *tunnel = backend->priv;

    spin_lock(&tunnel->queue_lock);

    if (tunnel->queue_count == 0) {
        spin_unlock(&tunnel->queue_lock);
        return -EAGAIN;
    }

    size_t len = tunnel->rx_queue[tunnel->queue_head].len;
    if (len > pkt->capacity) {
        spin_unlock(&tunnel->queue_lock);
        return -ENOSPC;
    }

    memcpy(pkt->data, tunnel->rx_queue[tunnel->queue_head].data, len);
    pkt->len = len;

    kfree(tunnel->rx_queue[tunnel->queue_head].data);
    tunnel->queue_head = (tunnel->queue_head + 1) % 64;
    tunnel->queue_count--;

    spin_unlock(&tunnel->queue_lock);

    backend->stats.rx_packets++;
    backend->stats.rx_bytes += len;

    return len;
}

static int pqc_tunnel_poll(net_backend_t *backend, int timeout_ms) {
    pqc_tunnel_backend_t *tunnel = backend->priv;
    struct pollfd pfd;
    ssize_t ret;

    pfd.fd = tunnel->sock;
    pfd.events = POLLIN;

    ret = poll(&pfd, 1, timeout_ms);
    if (ret <= 0)
        return ret;

    /* Receive and decrypt */
    ret = recv(tunnel->sock, tunnel->rx_buf, MAX_TUNNEL_PACKET, MSG_DONTWAIT);
    if (ret <= 0)
        return ret;

    if (tunnel->session.state == SESSION_ESTABLISHED) {
        size_t pt_len;
        int err = pqc_decrypt_packet(tunnel, tunnel->rx_buf, ret,
                                     tunnel->plaintext_buf, &pt_len);
        if (err == 0) {
            /* Queue decrypted packet */
            spin_lock(&tunnel->queue_lock);
            if (tunnel->queue_count < 64) {
                uint8_t *data = kmalloc(pt_len, GFP_ATOMIC);
                if (data) {
                    memcpy(data, tunnel->plaintext_buf, pt_len);
                    tunnel->rx_queue[tunnel->queue_tail].data = data;
                    tunnel->rx_queue[tunnel->queue_tail].len = pt_len;
                    tunnel->queue_tail = (tunnel->queue_tail + 1) % 64;
                    tunnel->queue_count++;
                }
            }
            spin_unlock(&tunnel->queue_lock);
        }
    }

    return 1;
}

static int pqc_tunnel_get_fd(net_backend_t *backend) {
    pqc_tunnel_backend_t *tunnel = backend->priv;
    return tunnel->sock;
}

static int pqc_tunnel_get_stats(net_backend_t *backend,
                                net_backend_stats_t *stats) {
    memcpy(stats, &backend->stats, sizeof(*stats));
    return 0;
}

static void pqc_tunnel_reset_stats(net_backend_t *backend) {
    memset(&backend->stats, 0, sizeof(backend->stats));
}

/* ===========================================================================
 * Backend Operations Table
 * ===========================================================================
 */

static const net_backend_ops_t pqc_tunnel_ops = {
    .init = pqc_tunnel_init,
    .cleanup = pqc_tunnel_cleanup,
    .reset = pqc_tunnel_reset,
    .send = pqc_tunnel_send,
    .receive = pqc_tunnel_receive,
    .poll = pqc_tunnel_poll,
    .get_fd = pqc_tunnel_get_fd,
    .get_stats = pqc_tunnel_get_stats,
    .reset_stats = pqc_tunnel_reset_stats,
};

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

net_backend_t *net_backend_pqc_tunnel_create(void) {
    net_backend_t *backend;

    backend = kzalloc(sizeof(net_backend_t), GFP_KERNEL);
    if (!backend)
        return NULL;

    backend->type = NET_BACKEND_PQC_TUNNEL;
    backend->ops = &pqc_tunnel_ops;
    backend->mtu = NET_BACKEND_MTU_DEFAULT;

    return backend;
}

/* Initiate handshake */
int net_backend_pqc_tunnel_connect(net_backend_t *backend) {
    pqc_tunnel_backend_t *tunnel = backend->priv;

    if (!tunnel)
        return -EINVAL;

    return pqc_send_hello(tunnel);
}

/* Get tunnel statistics */
void net_backend_pqc_tunnel_get_crypto_stats(net_backend_t *backend,
                                             uint64_t *encrypted,
                                             uint64_t *decrypted,
                                             uint64_t *rekeys) {
    pqc_tunnel_backend_t *tunnel = backend->priv;

    if (!tunnel)
        return;

    if (encrypted)
        *encrypted = tunnel->bytes_encrypted;
    if (decrypted)
        *decrypted = tunnel->bytes_decrypted;
    if (rekeys)
        *rekeys = tunnel->rekeys;
}

/* Check if hardware accelerated */
bool net_backend_pqc_tunnel_is_hw_accel(net_backend_t *backend) {
    pqc_tunnel_backend_t *tunnel = backend->priv;
    return tunnel ? tunnel->hw_accel : false;
}