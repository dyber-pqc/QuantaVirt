/* ===========================================================================
 * QuantaVirt Hypervisor - Measured Boot Implementation
 * File: firmware/quantavirt-fw/measured_boot.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Measured boot and attestation support using TPM 2.0.
 *
 * Features:
 *   - TPM 2.0 interface (TIS and CRB)
 *   - PCR extension for boot measurements
 *   - Event log management
 *   - SHA-256 and SHA-384 support
 *   - Post-quantum attestation preparation
 * ===========================================================================
 */

#include <stddef.h>
#include <stdint.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

/* TPM TIS base address */
#define TPM_TIS_BASE 0xFED40000

/* TIS register offsets */
#define TPM_ACCESS 0x0000
#define TPM_INT_ENABLE 0x0008
#define TPM_INT_VECTOR 0x000C
#define TPM_INT_STATUS 0x0010
#define TPM_INTF_CAPABILITY 0x0014
#define TPM_STS 0x0018
#define TPM_DATA_FIFO 0x0024
#define TPM_INTERFACE_ID 0x0030
#define TPM_XDATA_FIFO 0x0080
#define TPM_DID_VID 0x0F00
#define TPM_RID 0x0F04

/* TPM CRB base address */
#define TPM_CRB_BASE 0xFED40000

/* CRB register offsets */
#define CRB_LOC_STATE 0x0000
#define CRB_LOC_CTRL 0x0008
#define CRB_LOC_STS 0x000C
#define CRB_INTF_ID 0x0030
#define CRB_CTRL_EXT 0x0038
#define CRB_CTRL_REQ 0x0040
#define CRB_CTRL_STS 0x0044
#define CRB_CTRL_CANCEL 0x0048
#define CRB_CTRL_START 0x004C
#define CRB_INT_ENABLE 0x0050
#define CRB_INT_STS 0x0054
#define CRB_CTRL_CMD_SIZE 0x0058
#define CRB_CTRL_CMD_LADDR 0x005C
#define CRB_CTRL_CMD_HADDR 0x0060
#define CRB_CTRL_RSP_SIZE 0x0064
#define CRB_CTRL_RSP_ADDR 0x0068
#define CRB_DATA_BUFFER 0x0080

/* TPM Access register bits */
#define TPM_ACCESS_VALID (1 << 7)
#define TPM_ACCESS_ACTIVE (1 << 5)
#define TPM_ACCESS_BEEN_SEIZED (1 << 4)
#define TPM_ACCESS_SEIZE (1 << 3)
#define TPM_ACCESS_PENDING (1 << 2)
#define TPM_ACCESS_REQUEST (1 << 1)
#define TPM_ACCESS_ESTABLISH (1 << 0)

/* TPM Status register bits */
#define TPM_STS_VALID (1 << 7)
#define TPM_STS_CMD_READY (1 << 6)
#define TPM_STS_GO (1 << 5)
#define TPM_STS_DATA_AVAIL (1 << 4)
#define TPM_STS_DATA_EXPECT (1 << 3)
#define TPM_STS_SELF_TEST_DONE (1 << 2)
#define TPM_STS_RESPONSE_RETRY (1 << 1)

/* TPM 2.0 command codes */
#define TPM2_CC_STARTUP 0x00000144
#define TPM2_CC_SHUTDOWN 0x00000145
#define TPM2_CC_SELF_TEST 0x00000143
#define TPM2_CC_PCR_EXTEND 0x00000182
#define TPM2_CC_PCR_READ 0x0000017E
#define TPM2_CC_GET_CAPABILITY 0x0000017A
#define TPM2_CC_HASH 0x0000017D

/* TPM 2.0 startup types */
#define TPM2_SU_CLEAR 0x0000
#define TPM2_SU_STATE 0x0001

/* Hash algorithms */
#define TPM2_ALG_SHA1 0x0004
#define TPM2_ALG_SHA256 0x000B
#define TPM2_ALG_SHA384 0x000C
#define TPM2_ALG_SHA512 0x000D
#define TPM2_ALG_SHA3_256 0x0027
#define TPM2_ALG_SHA3_384 0x0028

/* PCR indices */
#define PCR_FIRMWARE 0
#define PCR_FIRMWARE_CONFIG 1
#define PCR_OPTION_ROMS 2
#define PCR_BOOT_LOADER 4
#define PCR_BOOT_CONFIG 5
#define PCR_HYPERVISOR 8
#define PCR_HYPERVISOR_CONFIG 9
#define PCR_PQC_STATE 14
#define PCR_DEBUG 16

/* Event log types */
#define EV_NO_ACTION 0x00000003
#define EV_SEPARATOR 0x00000004
#define EV_ACTION 0x00000005
#define EV_EFI_PLATFORM_FIRMWARE 0x80000010
#define EV_EFI_BOOT_SERVICES_APP 0x80000003
#define EV_EFI_VARIABLE 0x80000001
#define EV_POST_CODE 0x00000001
#define EV_UNUSED 0x00000002

/* Buffer sizes */
#define TPM_CMD_BUF_SIZE 4096
#define TPM_RSP_BUF_SIZE 4096
#define EVENT_LOG_SIZE 65536
#define SHA256_DIGEST_SIZE 32
#define SHA384_DIGEST_SIZE 48

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* TPM command header */
typedef struct __attribute__((packed)) {
    uint16_t tag;
    uint32_t size;
    uint32_t code;
} tpm_cmd_header_t;

/* TPM response header */
typedef struct __attribute__((packed)) {
    uint16_t tag;
    uint32_t size;
    uint32_t code;
} tpm_rsp_header_t;

/* PCR extend command */
typedef struct __attribute__((packed)) {
    tpm_cmd_header_t header;
    uint32_t pcr_handle;
    uint32_t auth_size;
    uint32_t auth_handle;
    uint16_t nonce_size;
    uint8_t attributes;
    uint16_t auth_size2;
    uint32_t digest_count;
    uint16_t hash_alg;
    uint8_t digest[SHA256_DIGEST_SIZE];
} tpm_pcr_extend_cmd_t;

/* TCG Event Log entry header */
typedef struct __attribute__((packed)) {
    uint32_t pcr_index;
    uint32_t event_type;
    uint8_t digest[20]; /* SHA-1 for compatibility */
    uint32_t event_size;
    /* Event data follows */
} tcg_event_t;

/* TCG Event Log 2.0 header */
typedef struct __attribute__((packed)) {
    uint32_t pcr_index;
    uint32_t event_type;
    uint32_t digest_count;
    /* TPMT_HA entries follow */
    /* uint32_t event_size; */
    /* Event data follows */
} tcg_event2_t;

/* SHA-256 context */
typedef struct {
    uint32_t state[8];
    uint64_t count;
    uint8_t buffer[64];
} sha256_ctx_t;

/* Measured boot state */
typedef struct {
    uint8_t tpm_present;
    uint8_t tpm_version;    /* 1 or 2 */
    uint8_t interface_type; /* 0=TIS, 1=CRB */
    uint8_t locality;

    uint8_t *event_log;
    uint32_t event_log_size;
    uint32_t event_log_used;

    uint8_t cmd_buf[TPM_CMD_BUF_SIZE];
    uint8_t rsp_buf[TPM_RSP_BUF_SIZE];

    /* Current PCR values (cached) */
    uint8_t pcr_sha256[24][SHA256_DIGEST_SIZE];
} measured_boot_state_t;

static measured_boot_state_t mb_state;

/* Event log storage */
static uint8_t event_log_buffer[EVENT_LOG_SIZE];

/* ===========================================================================
 * Low-Level I/O
 * ===========================================================================
 */

static inline void mmio_write8(uint64_t addr, uint8_t val) {
    *(volatile uint8_t *)addr = val;
}

static inline uint8_t mmio_read8(uint64_t addr) {
    return *(volatile uint8_t *)addr;
}

static inline void mmio_write32(uint64_t addr, uint32_t val) {
    *(volatile uint32_t *)addr = val;
}

static inline uint32_t mmio_read32(uint64_t addr) {
    return *(volatile uint32_t *)addr;
}

/* ===========================================================================
 * SHA-256 Implementation (simplified)
 * ===========================================================================
 */

static const uint32_t sha256_k[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

#define ROTR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#define CH(x, y, z) (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define EP0(x) (ROTR(x, 2) ^ ROTR(x, 13) ^ ROTR(x, 22))
#define EP1(x) (ROTR(x, 6) ^ ROTR(x, 11) ^ ROTR(x, 25))
#define SIG0(x) (ROTR(x, 7) ^ ROTR(x, 18) ^ ((x) >> 3))
#define SIG1(x) (ROTR(x, 17) ^ ROTR(x, 19) ^ ((x) >> 10))

static void sha256_transform(sha256_ctx_t *ctx, const uint8_t *data) {
    uint32_t a, b, c, d, e, f, g, h, t1, t2, w[64];
    int i;

    for (i = 0; i < 16; i++) {
        w[i] = ((uint32_t)data[i * 4] << 24) |
               ((uint32_t)data[i * 4 + 1] << 16) |
               ((uint32_t)data[i * 4 + 2] << 8) | ((uint32_t)data[i * 4 + 3]);
    }

    for (i = 16; i < 64; i++) {
        w[i] = SIG1(w[i - 2]) + w[i - 7] + SIG0(w[i - 15]) + w[i - 16];
    }

    a = ctx->state[0];
    b = ctx->state[1];
    c = ctx->state[2];
    d = ctx->state[3];
    e = ctx->state[4];
    f = ctx->state[5];
    g = ctx->state[6];
    h = ctx->state[7];

    for (i = 0; i < 64; i++) {
        t1 = h + EP1(e) + CH(e, f, g) + sha256_k[i] + w[i];
        t2 = EP0(a) + MAJ(a, b, c);
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

static void sha256_init(sha256_ctx_t *ctx) {
    ctx->state[0] = 0x6a09e667;
    ctx->state[1] = 0xbb67ae85;
    ctx->state[2] = 0x3c6ef372;
    ctx->state[3] = 0xa54ff53a;
    ctx->state[4] = 0x510e527f;
    ctx->state[5] = 0x9b05688c;
    ctx->state[6] = 0x1f83d9ab;
    ctx->state[7] = 0x5be0cd19;
    ctx->count = 0;
}

static void sha256_update(sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    size_t i = 0;
    size_t idx = ctx->count % 64;

    ctx->count += len;

    if (idx) {
        size_t left = 64 - idx;
        if (len < left) {
            for (i = 0; i < len; i++) {
                ctx->buffer[idx + i] = data[i];
            }
            return;
        }
        for (i = 0; i < left; i++) {
            ctx->buffer[idx + i] = data[i];
        }
        sha256_transform(ctx, ctx->buffer);
        data += left;
        len -= left;
    }

    while (len >= 64) {
        sha256_transform(ctx, data);
        data += 64;
        len -= 64;
    }

    for (i = 0; i < len; i++) {
        ctx->buffer[i] = data[i];
    }
}

static void sha256_final(sha256_ctx_t *ctx, uint8_t *digest) {
    uint64_t bits = ctx->count * 8;
    size_t idx = ctx->count % 64;
    size_t pad_len = (idx < 56) ? (56 - idx) : (120 - idx);

    uint8_t pad[128] = {0x80};
    sha256_update(ctx, pad, pad_len);

    uint8_t len_bytes[8];
    for (int i = 0; i < 8; i++) {
        len_bytes[i] = (bits >> (56 - i * 8)) & 0xFF;
    }
    sha256_update(ctx, len_bytes, 8);

    for (int i = 0; i < 8; i++) {
        digest[i * 4] = (ctx->state[i] >> 24) & 0xFF;
        digest[i * 4 + 1] = (ctx->state[i] >> 16) & 0xFF;
        digest[i * 4 + 2] = (ctx->state[i] >> 8) & 0xFF;
        digest[i * 4 + 3] = ctx->state[i] & 0xFF;
    }
}

static void sha256_hash(const uint8_t *data, size_t len, uint8_t *digest) {
    sha256_ctx_t ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, data, len);
    sha256_final(&ctx, digest);
}

/* ===========================================================================
 * TPM TIS Interface
 * ===========================================================================
 */

static int tpm_tis_request_locality(int locality) {
    uint64_t base = TPM_TIS_BASE + locality * 0x1000;

    mmio_write8(base + TPM_ACCESS, TPM_ACCESS_REQUEST);

    /* Wait for locality to be granted */
    for (int i = 0; i < 100000; i++) {
        uint8_t access = mmio_read8(base + TPM_ACCESS);
        if (access & TPM_ACCESS_ACTIVE) {
            return 0;
        }
    }

    return -1;
}

static void tpm_tis_release_locality(int locality) {
    uint64_t base = TPM_TIS_BASE + locality * 0x1000;
    mmio_write8(base + TPM_ACCESS, TPM_ACCESS_ACTIVE);
}

static int tpm_tis_wait_status(int locality, uint8_t mask, uint8_t value) {
    uint64_t base = TPM_TIS_BASE + locality * 0x1000;

    for (int i = 0; i < 1000000; i++) {
        uint8_t status = mmio_read8(base + TPM_STS);
        if ((status & mask) == value) {
            return 0;
        }
    }

    return -1;
}

static int tpm_tis_send(int locality, const uint8_t *buf, size_t len) {
    uint64_t base = TPM_TIS_BASE + locality * 0x1000;

    /* Request command ready */
    mmio_write8(base + TPM_STS, TPM_STS_CMD_READY);

    if (tpm_tis_wait_status(locality, TPM_STS_CMD_READY, TPM_STS_CMD_READY) <
        0) {
        return -1;
    }

    /* Write data */
    for (size_t i = 0; i < len; i++) {
        mmio_write8(base + TPM_DATA_FIFO, buf[i]);
    }

    /* Check data was accepted */
    if (tpm_tis_wait_status(locality, TPM_STS_VALID, TPM_STS_VALID) < 0) {
        return -1;
    }

    /* Execute command */
    mmio_write8(base + TPM_STS, TPM_STS_GO);

    return 0;
}

static int tpm_tis_recv(int locality, uint8_t *buf, size_t max_len) {
    uint64_t base = TPM_TIS_BASE + locality * 0x1000;

    /* Wait for data */
    if (tpm_tis_wait_status(locality, TPM_STS_DATA_AVAIL, TPM_STS_DATA_AVAIL) <
        0) {
        return -1;
    }

    /* Read data */
    size_t len = 0;
    while (len < max_len) {
        uint8_t status = mmio_read8(base + TPM_STS);
        if (!(status & TPM_STS_DATA_AVAIL)) {
            break;
        }
        buf[len++] = mmio_read8(base + TPM_DATA_FIFO);
    }

    /* Command ready for next command */
    mmio_write8(base + TPM_STS, TPM_STS_CMD_READY);

    return len;
}

/* ===========================================================================
 * TPM Commands
 * ===========================================================================
 */

static uint16_t bswap16(uint16_t val) { return (val >> 8) | (val << 8); }

static uint32_t bswap32(uint32_t val) {
    return ((val >> 24) & 0xFF) | ((val >> 8) & 0xFF00) |
           ((val << 8) & 0xFF0000) | ((val << 24) & 0xFF000000);
}

static int tpm2_startup(uint16_t startup_type) {
    uint8_t cmd[12];

    /* Build command */
    tpm_cmd_header_t *hdr = (tpm_cmd_header_t *)cmd;
    hdr->tag = bswap16(0x8001); /* TPM_ST_NO_SESSIONS */
    hdr->size = bswap32(12);
    hdr->code = bswap32(TPM2_CC_STARTUP);

    *(uint16_t *)(cmd + 10) = bswap16(startup_type);

    /* Send command */
    if (tpm_tis_send(mb_state.locality, cmd, 12) < 0) {
        return -1;
    }

    /* Receive response */
    int len =
        tpm_tis_recv(mb_state.locality, mb_state.rsp_buf, TPM_RSP_BUF_SIZE);
    if (len < 10) {
        return -1;
    }

    tpm_rsp_header_t *rsp = (tpm_rsp_header_t *)mb_state.rsp_buf;
    return (bswap32(rsp->code) == 0) ? 0 : -1;
}

static int tpm2_pcr_extend(uint32_t pcr_index, uint16_t hash_alg,
                           const uint8_t *digest, size_t digest_size) {
    /* Build PCR_Extend command */
    uint8_t *cmd = mb_state.cmd_buf;
    size_t cmd_len = 0;

    /* Header */
    tpm_cmd_header_t *hdr = (tpm_cmd_header_t *)cmd;
    hdr->tag = bswap16(0x8002); /* TPM_ST_SESSIONS */
    cmd_len = sizeof(tpm_cmd_header_t);

    /* PCR handle */
    *(uint32_t *)(cmd + cmd_len) = bswap32(pcr_index);
    cmd_len += 4;

    /* Auth session (simple password) */
    *(uint32_t *)(cmd + cmd_len) = bswap32(9); /* Auth size */
    cmd_len += 4;
    *(uint32_t *)(cmd + cmd_len) = bswap32(0x40000009); /* TPM_RS_PW */
    cmd_len += 4;
    *(uint16_t *)(cmd + cmd_len) = 0; /* Nonce size */
    cmd_len += 2;
    cmd[cmd_len++] = 0;               /* Session attributes */
    *(uint16_t *)(cmd + cmd_len) = 0; /* Auth size */
    cmd_len += 2;

    /* Digest count */
    *(uint32_t *)(cmd + cmd_len) = bswap32(1);
    cmd_len += 4;

    /* Hash algorithm */
    *(uint16_t *)(cmd + cmd_len) = bswap16(hash_alg);
    cmd_len += 2;

    /* Digest */
    for (size_t i = 0; i < digest_size; i++) {
        cmd[cmd_len++] = digest[i];
    }

    /* Update header */
    hdr->size = bswap32(cmd_len);
    hdr->code = bswap32(TPM2_CC_PCR_EXTEND);

    /* Send command */
    if (tpm_tis_send(mb_state.locality, cmd, cmd_len) < 0) {
        return -1;
    }

    /* Receive response */
    int len =
        tpm_tis_recv(mb_state.locality, mb_state.rsp_buf, TPM_RSP_BUF_SIZE);
    if (len < 10) {
        return -1;
    }

    tpm_rsp_header_t *rsp = (tpm_rsp_header_t *)mb_state.rsp_buf;
    return (bswap32(rsp->code) == 0) ? 0 : -1;
}

/* ===========================================================================
 * Event Log Management
 * ===========================================================================
 */

static int event_log_add(uint32_t pcr_index, uint32_t event_type,
                         const uint8_t *digest, size_t digest_size,
                         const void *event_data, uint32_t event_size) {
    /* Check space */
    size_t entry_size = sizeof(tcg_event2_t) + 2 + digest_size + 4 + event_size;
    if (mb_state.event_log_used + entry_size > mb_state.event_log_size) {
        return -1;
    }

    uint8_t *ptr = mb_state.event_log + mb_state.event_log_used;

    /* Write event header */
    tcg_event2_t *event = (tcg_event2_t *)ptr;
    event->pcr_index = pcr_index;
    event->event_type = event_type;
    event->digest_count = 1;
    ptr += sizeof(tcg_event2_t);

    /* Write digest */
    *(uint16_t *)ptr = TPM2_ALG_SHA256;
    ptr += 2;
    for (size_t i = 0; i < digest_size; i++) {
        *ptr++ = digest[i];
    }

    /* Write event size and data */
    *(uint32_t *)ptr = event_size;
    ptr += 4;
    for (uint32_t i = 0; i < event_size; i++) {
        *ptr++ = ((const uint8_t *)event_data)[i];
    }

    mb_state.event_log_used = ptr - mb_state.event_log;

    return 0;
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

/* Forward declaration for firmware context */
typedef struct fw_context fw_context_t;

int measured_boot_init(fw_context_t *ctx) {
    /* Initialize state */
    mb_state.event_log = event_log_buffer;
    mb_state.event_log_size = EVENT_LOG_SIZE;
    mb_state.event_log_used = 0;
    mb_state.locality = 0;

    /* Check for TPM presence */
    uint32_t did_vid = mmio_read32(TPM_TIS_BASE + TPM_DID_VID);
    if (did_vid == 0xFFFFFFFF || did_vid == 0) {
        return -1; /* No TPM present */
    }

    mb_state.tpm_present = 1;

    /* Check TPM version via interface ID */
    uint32_t intf_id = mmio_read32(TPM_TIS_BASE + TPM_INTERFACE_ID);
    if ((intf_id & 0xF) == 0xF) {
        mb_state.tpm_version = 1;
    } else {
        mb_state.tpm_version = 2;
    }

    /* Determine interface type */
    if ((intf_id >> 4) & 0xF) {
        mb_state.interface_type = 1; /* CRB */
    } else {
        mb_state.interface_type = 0; /* TIS */
    }

    /* Request locality */
    if (tpm_tis_request_locality(mb_state.locality) < 0) {
        return -1;
    }

    /* Startup TPM */
    if (mb_state.tpm_version == 2) {
        if (tpm2_startup(TPM2_SU_CLEAR) < 0) {
            /* May already be started, continue */
        }
    }

    /* Log initial event */
    const char *msg = "QuantaVirt Measured Boot";
    uint8_t digest[SHA256_DIGEST_SIZE];
    sha256_hash((const uint8_t *)msg, 24, digest);

    event_log_add(PCR_FIRMWARE, EV_NO_ACTION, digest, SHA256_DIGEST_SIZE, msg,
                  24);

    return 0;
}

int measured_boot_extend(uint32_t pcr_index, const void *data, size_t size,
                         const char *description) {
    if (!mb_state.tpm_present) {
        return -1;
    }

    /* Calculate digest */
    uint8_t digest[SHA256_DIGEST_SIZE];
    sha256_hash(data, size, digest);

    /* Extend PCR */
    if (tpm2_pcr_extend(pcr_index, TPM2_ALG_SHA256, digest,
                        SHA256_DIGEST_SIZE) < 0) {
        return -1;
    }

    /* Update cached PCR value */
    sha256_ctx_t ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, mb_state.pcr_sha256[pcr_index], SHA256_DIGEST_SIZE);
    sha256_update(&ctx, digest, SHA256_DIGEST_SIZE);
    sha256_final(&ctx, mb_state.pcr_sha256[pcr_index]);

    /* Add to event log */
    event_log_add(pcr_index, EV_POST_CODE, digest, SHA256_DIGEST_SIZE,
                  description, description ? 32 : 0);

    return 0;
}

int measured_boot_get_pcr(uint32_t pcr_index, uint8_t *digest) {
    if (pcr_index >= 24 || !digest) {
        return -1;
    }

    for (int i = 0; i < SHA256_DIGEST_SIZE; i++) {
        digest[i] = mb_state.pcr_sha256[pcr_index][i];
    }

    return 0;
}

void *measured_boot_get_event_log(size_t *size) {
    if (size) {
        *size = mb_state.event_log_used;
    }
    return mb_state.event_log;
}

void measured_boot_shutdown(void) {
    if (mb_state.tpm_present) {
        tpm_tis_release_locality(mb_state.locality);
    }
}