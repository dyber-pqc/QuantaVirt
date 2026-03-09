/* ===========================================================================
 * QuantaVirt Hypervisor - PQC Tunnel API
 * File: migration/transport/pqc_tunnel.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Public interface for the PQC-encrypted migration tunnel.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_MIGRATION_PQC_TUNNEL_H
#define QUANTAVIRT_MIGRATION_PQC_TUNNEL_H

#include <quantavirt/types.h>
#include <pqc/mlkem.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define PQC_TUNNEL_KEY_SIZE             32
#define PQC_TUNNEL_IV_SIZE              12
#define PQC_TUNNEL_TAG_SIZE             16
#define PQC_TUNNEL_MAX_FRAME_SIZE       (4 * 1024 * 1024)
#define PQC_TUNNEL_MAGIC                0x50514354  /* "PQCT" */
#define PQC_TUNNEL_VERSION              1

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

typedef struct {
    uint32_t    magic;
    uint16_t    version;
    uint16_t    flags;
    uint32_t    key_epoch;
    uint64_t    sequence;
    uint32_t    payload_len;
    uint8_t     iv[PQC_TUNNEL_IV_SIZE];
    uint8_t     tag[PQC_TUNNEL_TAG_SIZE];
} __attribute__((packed)) pqc_tunnel_frame_hdr_t;

typedef enum {
    PQC_TUNNEL_FLAG_ENCRYPTED   = (1 << 0),
    PQC_TUNNEL_FLAG_REKEY       = (1 << 1),
    PQC_TUNNEL_FLAG_KEEPALIVE   = (1 << 2)
} pqc_tunnel_flags_t;

typedef struct {
    uint8_t     send_key[PQC_TUNNEL_KEY_SIZE];
    uint8_t     recv_key[PQC_TUNNEL_KEY_SIZE];
    uint64_t    send_seq;
    uint64_t    recv_seq;
    uint32_t    epoch;
    uint64_t    bytes_encrypted;
    uint64_t    frames_encrypted;
} pqc_tunnel_key_state_t;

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

typedef struct {
    int  (*send)(void *ctx, const void *buf, size_t len);
    int  (*recv)(void *ctx, void *buf, size_t len);
    void (*close)(void *ctx);
    void *ctx;
} pqc_tunnel_transport_t;

typedef struct {
    mlkem_variant_t         mlkem_variant;
    uint8_t                 mlkem_pk[MLKEM_MAX_PUBLIC_KEY_SIZE];
    uint8_t                 mlkem_sk[MLKEM_MAX_SECRET_KEY_SIZE];
    uint32_t                mlkem_pk_size;
    uint32_t                mlkem_sk_size;
    uint8_t                 shared_secret[MLKEM_SHARED_SECRET_SIZE];
    pqc_tunnel_key_state_t  keys;
    pqc_tunnel_transport_t  transport;
    uint8_t                 *send_buf;
    uint8_t                 *recv_buf;
    uint32_t                buf_size;
    bool                    is_initiator;
    bool                    established;
    bool                    initialized;
    pqc_tunnel_stats_t      stats;
} pqc_tunnel_ctx_t;

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

pqc_tunnel_ctx_t *pqc_tunnel_create(
    int (*send_fn)(void *, const void *, size_t),
    int (*recv_fn)(void *, void *, size_t),
    void (*close_fn)(void *),
    void *transport_ctx,
    bool is_initiator);

int pqc_tunnel_send(pqc_tunnel_ctx_t *ctx, const void *buf, size_t len);
int pqc_tunnel_recv(pqc_tunnel_ctx_t *ctx, void *buf, size_t len);
int pqc_tunnel_rekey(pqc_tunnel_ctx_t *ctx);
void pqc_tunnel_destroy(pqc_tunnel_ctx_t *ctx);
int pqc_tunnel_get_stats(pqc_tunnel_ctx_t *ctx, pqc_tunnel_stats_t *stats);
bool pqc_tunnel_is_ready(pqc_tunnel_ctx_t *ctx);
uint32_t pqc_tunnel_get_epoch(pqc_tunnel_ctx_t *ctx);

#endif /* QUANTAVIRT_MIGRATION_PQC_TUNNEL_H */
