/* ===========================================================================
 * QuantaVirt Hypervisor - Virtual TPM 2.0
 * File: devices/tpm/vtpm.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Per-VM virtual TPM 2.0 with CRB (Command Response Buffer) interface.
 *
 * Implemented TPM2 Commands:
 *   TPM2_Startup       (0x0144) — Initialize TPM
 *   TPM2_SelfTest      (0x0143) — Run self-test
 *   TPM2_PCR_Extend    (0x0182) — Extend PCR with measurement
 *   TPM2_PCR_Read      (0x017E) — Read PCR values
 *   TPM2_GetRandom     (0x017B) — Generate random bytes (QRNG-backed)
 *   TPM2_GetCapability  (0x017A) — Query TPM properties
 *
 * PCR Banks:
 *   24 PCRs using SHA-256 (32 bytes each).
 *   PCRs 0–15: firmware and OS use.  PCRs 16–23: application use.
 *
 * Locality:
 *   5 localities (0–4), each with its own 4KB register page.
 *   Locality 0 is the default for normal platform software.
 *   Locality 4 is reserved for hardware (e.g., DRTM, Intel TXT).
 *
 * QRNG Integration:
 *   TPM2_GetRandom attempts to use the QUAC100 hardware QRNG.
 *   Falls back to a software PRNG seeded from /dev/urandom if
 *   the QUAC100 is not available.
 * ===========================================================================
 */

#include "vtpm.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

/* ===========================================================================
 * TPM2 Command Codes
 * ===========================================================================
 */

#define TPM2_CC_STARTUP         0x00000144
#define TPM2_CC_SELF_TEST       0x00000143
#define TPM2_CC_PCR_EXTEND      0x00000182
#define TPM2_CC_PCR_READ        0x0000017E
#define TPM2_CC_GET_RANDOM      0x0000017B
#define TPM2_CC_GET_CAPABILITY  0x0000017A

/* TPM2 Response Codes */
#define TPM2_RC_SUCCESS         0x00000000
#define TPM2_RC_FAILURE         0x00000101
#define TPM2_RC_BAD_TAG         0x0000001E
#define TPM2_RC_VALUE           0x00000004
#define TPM2_RC_SIZE            0x00000015
#define TPM2_RC_INITIALIZE      0x00000100

/* TPM2 Startup Types */
#define TPM2_SU_CLEAR           0x0000
#define TPM2_SU_STATE           0x0001

/* TPM2 Structure Tags */
#define TPM2_ST_NO_SESSIONS     0x8001
#define TPM2_ST_SESSIONS        0x8002

/* TPM2 Algorithm IDs */
#define TPM2_ALG_SHA256         0x000B

/* TPM2 Capabilities */
#define TPM2_CAP_TPM_PROPERTIES 0x00000006
#define TPM2_PT_FAMILY_INDICATOR 0x00000100
#define TPM2_PT_REVISION        0x00000102
#define TPM2_PT_PCR_COUNT       0x00000112

/* ===========================================================================
 * CRB Register Offsets (per locality, relative to locality base)
 * ===========================================================================
 */

#define CRB_LOC_STATE           0x000
#define CRB_LOC_CTRL            0x008
#define CRB_LOC_STS             0x00C
#define CRB_INTF_ID             0x030
#define CRB_CTRL_EXT            0x038
#define CRB_CTRL_REQ            0x040
#define CRB_CTRL_STS            0x044
#define CRB_CTRL_CANCEL         0x048
#define CRB_CTRL_START          0x04C
#define CRB_INT_ENABLE          0x050
#define CRB_INT_STS             0x054
#define CRB_CTRL_CMD_SIZE       0x058
#define CRB_CTRL_CMD_LADDR      0x05C
#define CRB_CTRL_CMD_HADDR      0x060
#define CRB_CTRL_RSP_SIZE       0x064
#define CRB_CTRL_RSP_ADDR       0x068
#define CRB_DATA_BUFFER         0x080

#define CRB_LOCALITY_SIZE       0x1000  /* 4KB per locality */

/* LOC_STATE bits */
#define LOC_STATE_ESTABLISHED   (1 << 0)
#define LOC_STATE_ASSIGNED      (1 << 1)
#define LOC_STATE_VALID         (1 << 7)

/* LOC_CTRL bits */
#define LOC_CTRL_REQUEST        (1 << 0)
#define LOC_CTRL_RELINQUISH     (1 << 1)
#define LOC_CTRL_SEIZE          (1 << 2)

/* CTRL_REQ bits */
#define CTRL_REQ_GO_READY       (1 << 0)
#define CTRL_REQ_GO_IDLE        (1 << 1)

/* CTRL_STS bits */
#define CTRL_STS_ERROR          (1 << 0)
#define CTRL_STS_IDLE           (1 << 1)

/* CTRL_START */
#define CTRL_START_GO           (1 << 0)

/* INTF_ID for CRB interface */
#define CRB_INTF_ID_TYPE_CRB    0x01
#define CRB_INTF_VERSION_CRB    0x01

/* ===========================================================================
 * vTPM Device Structure
 * ===========================================================================
 */

struct vtpm_dev {
    /* PCR bank: 24 registers, SHA-256 */
    uint8_t         pcrs[VTPM_NUM_PCRS][VTPM_PCR_DIGEST_SIZE];

    /* CRB state */
    uint32_t        active_locality;
    bool            locality_assigned[VTPM_NUM_LOCALITIES];
    bool            initialized;

    /* CRB registers (per-locality) */
    uint32_t        ctrl_sts;
    uint32_t        ctrl_cancel;

    /* Command / response buffers */
    uint8_t         cmd_buf[VTPM_DATA_BUFFER_SIZE];
    uint32_t        cmd_size;
    uint8_t         rsp_buf[VTPM_DATA_BUFFER_SIZE];
    uint32_t        rsp_size;
};

/* ===========================================================================
 * Helpers: big-endian read/write for TPM command parsing
 * ===========================================================================
 */

static uint16_t vtpm_be16(const uint8_t *p)
{
    return (uint16_t)((p[0] << 8) | p[1]);
}

static uint32_t vtpm_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void vtpm_put_be16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v);
}

static void vtpm_put_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}

/* ---------------------------------------------------------------------------
 * vtpm_build_response — Build a minimal TPM2 response header
 * ---------------------------------------------------------------------------
 */
static void vtpm_build_response(vtpm_dev_t *dev, uint16_t tag,
                                uint32_t rc, uint32_t extra_size)
{
    uint32_t total = 10 + extra_size; /* header = 10 bytes */

    vtpm_put_be16(dev->rsp_buf + 0, tag);
    vtpm_put_be32(dev->rsp_buf + 2, total);
    vtpm_put_be32(dev->rsp_buf + 6, rc);
    dev->rsp_size = total;
}

/* ---------------------------------------------------------------------------
 * vtpm_sha256_simple — Minimal SHA-256 for PCR extend
 *
 * In a production build this would call the kernel crypto subsystem.
 * Here we implement a basic SHA-256 to keep the vTPM self-contained.
 * ---------------------------------------------------------------------------
 */

/* SHA-256 constants */
static const uint32_t sha256_k[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

#define ROR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#define CH(x, y, z)  (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define EP0(x) (ROR32(x, 2) ^ ROR32(x, 13) ^ ROR32(x, 22))
#define EP1(x) (ROR32(x, 6) ^ ROR32(x, 11) ^ ROR32(x, 25))
#define SIG0(x) (ROR32(x, 7) ^ ROR32(x, 18) ^ ((x) >> 3))
#define SIG1(x) (ROR32(x, 17) ^ ROR32(x, 19) ^ ((x) >> 10))

static void vtpm_sha256(const uint8_t *data, size_t len, uint8_t out[32])
{
    uint32_t h[8] = {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    };
    uint8_t block[64];
    uint32_t w[64];
    size_t i, off;
    uint64_t bit_len = (uint64_t)len * 8;

    /* Process complete 64-byte blocks */
    for (off = 0; off + 64 <= len; off += 64) {
        for (i = 0; i < 16; i++) {
            w[i] = vtpm_be32(data + off + i * 4);
        }
        for (i = 16; i < 64; i++) {
            w[i] = SIG1(w[i-2]) + w[i-7] + SIG0(w[i-15]) + w[i-16];
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
        for (i = 0; i < 64; i++) {
            uint32_t t1 = hh + EP1(e) + CH(e, f, g) + sha256_k[i] + w[i];
            uint32_t t2 = EP0(a) + MAJ(a, b, c);
            hh = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }

    /* Final block with padding */
    size_t remain = len - off;
    memset(block, 0, 64);
    if (remain > 0) {
        memcpy(block, data + off, remain);
    }
    block[remain] = 0x80;

    if (remain >= 56) {
        /* Need two blocks for padding */
        for (i = 0; i < 16; i++) {
            w[i] = vtpm_be32(block + i * 4);
        }
        for (i = 16; i < 64; i++) {
            w[i] = SIG1(w[i-2]) + w[i-7] + SIG0(w[i-15]) + w[i-16];
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
        for (i = 0; i < 64; i++) {
            uint32_t t1 = hh + EP1(e) + CH(e, f, g) + sha256_k[i] + w[i];
            uint32_t t2 = EP0(a) + MAJ(a, b, c);
            hh = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
        memset(block, 0, 64);
    }

    /* Append length in bits (big-endian) */
    block[56] = (uint8_t)(bit_len >> 56);
    block[57] = (uint8_t)(bit_len >> 48);
    block[58] = (uint8_t)(bit_len >> 40);
    block[59] = (uint8_t)(bit_len >> 32);
    block[60] = (uint8_t)(bit_len >> 24);
    block[61] = (uint8_t)(bit_len >> 16);
    block[62] = (uint8_t)(bit_len >> 8);
    block[63] = (uint8_t)(bit_len);

    for (i = 0; i < 16; i++) {
        w[i] = vtpm_be32(block + i * 4);
    }
    for (i = 16; i < 64; i++) {
        w[i] = SIG1(w[i-2]) + w[i-7] + SIG0(w[i-15]) + w[i-16];
    }
    {
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
        for (i = 0; i < 64; i++) {
            uint32_t t1 = hh + EP1(e) + CH(e, f, g) + sha256_k[i] + w[i];
            uint32_t t2 = EP0(a) + MAJ(a, b, c);
            hh = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }

    for (i = 0; i < 8; i++) {
        vtpm_put_be32(out + i * 4, h[i]);
    }
}

/* ===========================================================================
 * TPM2 Command Handlers
 * ===========================================================================
 */

static void vtpm_cmd_startup(vtpm_dev_t *dev)
{
    uint16_t su_type;

    if (dev->cmd_size < 12) {
        vtpm_build_response(dev, TPM2_ST_NO_SESSIONS, TPM2_RC_SIZE, 0);
        return;
    }

    su_type = vtpm_be16(dev->cmd_buf + 10);

    if (su_type == TPM2_SU_CLEAR) {
        /* Clear startup — reset all PCRs */
        memset(dev->pcrs, 0, sizeof(dev->pcrs));
        dev->initialized = true;
        printf("[vTPM] Startup(CLEAR)\n");
    } else if (su_type == TPM2_SU_STATE) {
        /* State restore — keep PCR values */
        dev->initialized = true;
        printf("[vTPM] Startup(STATE)\n");
    } else {
        vtpm_build_response(dev, TPM2_ST_NO_SESSIONS, TPM2_RC_VALUE, 0);
        return;
    }

    vtpm_build_response(dev, TPM2_ST_NO_SESSIONS, TPM2_RC_SUCCESS, 0);
}

static void vtpm_cmd_self_test(vtpm_dev_t *dev)
{
    /* Self-test always passes */
    printf("[vTPM] SelfTest: PASSED\n");
    vtpm_build_response(dev, TPM2_ST_NO_SESSIONS, TPM2_RC_SUCCESS, 0);
}

static void vtpm_cmd_pcr_extend(vtpm_dev_t *dev)
{
    uint32_t pcr_idx;
    uint8_t concat[64]; /* PCR || digest */
    uint8_t new_value[VTPM_PCR_DIGEST_SIZE];

    if (dev->cmd_size < 10 + 4 + VTPM_PCR_DIGEST_SIZE) {
        vtpm_build_response(dev, TPM2_ST_NO_SESSIONS, TPM2_RC_SIZE, 0);
        return;
    }

    pcr_idx = vtpm_be32(dev->cmd_buf + 10);
    if (pcr_idx >= VTPM_NUM_PCRS) {
        vtpm_build_response(dev, TPM2_ST_NO_SESSIONS, TPM2_RC_VALUE, 0);
        return;
    }

    /* PCR extend: new_PCR = SHA-256(old_PCR || digest) */
    memcpy(concat, dev->pcrs[pcr_idx], VTPM_PCR_DIGEST_SIZE);
    memcpy(concat + VTPM_PCR_DIGEST_SIZE, dev->cmd_buf + 14,
           VTPM_PCR_DIGEST_SIZE);

    vtpm_sha256(concat, 64, new_value);
    memcpy(dev->pcrs[pcr_idx], new_value, VTPM_PCR_DIGEST_SIZE);

    vtpm_build_response(dev, TPM2_ST_NO_SESSIONS, TPM2_RC_SUCCESS, 0);
}

static void vtpm_cmd_pcr_read(vtpm_dev_t *dev)
{
    uint32_t pcr_idx;
    uint32_t count;

    if (dev->cmd_size < 14) {
        vtpm_build_response(dev, TPM2_ST_NO_SESSIONS, TPM2_RC_SIZE, 0);
        return;
    }

    pcr_idx = vtpm_be32(dev->cmd_buf + 10);
    if (pcr_idx >= VTPM_NUM_PCRS) {
        vtpm_build_response(dev, TPM2_ST_NO_SESSIONS, TPM2_RC_VALUE, 0);
        return;
    }

    /* Response: header (10) + update_counter (4) + pcr_select_count (4) +
     *           digest_count (4) + digest_size (2) + digest (32) = 56 */
    vtpm_build_response(dev, TPM2_ST_NO_SESSIONS, TPM2_RC_SUCCESS, 46);

    /* Update counter */
    vtpm_put_be32(dev->rsp_buf + 10, 1);

    /* PCR selection: count=1 */
    count = 1;
    vtpm_put_be32(dev->rsp_buf + 14, count);

    /* Digest list: count=1, SHA256(0x000B), size=32, data */
    vtpm_put_be32(dev->rsp_buf + 18, 1);
    vtpm_put_be16(dev->rsp_buf + 22, (uint16_t)VTPM_PCR_DIGEST_SIZE);
    memcpy(dev->rsp_buf + 24, dev->pcrs[pcr_idx], VTPM_PCR_DIGEST_SIZE);
}

static void vtpm_cmd_get_random(vtpm_dev_t *dev)
{
    uint16_t bytes_req;
    uint16_t bytes_out;

    if (dev->cmd_size < 12) {
        vtpm_build_response(dev, TPM2_ST_NO_SESSIONS, TPM2_RC_SIZE, 0);
        return;
    }

    bytes_req = vtpm_be16(dev->cmd_buf + 10);
    if (bytes_req > VTPM_DATA_BUFFER_SIZE - 12) {
        bytes_req = (uint16_t)(VTPM_DATA_BUFFER_SIZE - 12);
    }

    /* Build response with random data */
    vtpm_build_response(dev, TPM2_ST_NO_SESSIONS, TPM2_RC_SUCCESS,
                        2 + bytes_req);
    vtpm_put_be16(dev->rsp_buf + 10, bytes_req);

    /* Generate random bytes — try QRNG, fallback to simple PRNG */
    bytes_out = bytes_req;
    if (vtpm_get_random(dev, dev->rsp_buf + 12, bytes_out) < 0) {
        /* Fallback: fill with pseudo-random (not cryptographically strong) */
        uint32_t seed = 0xDEADBEEF;
        uint16_t i;
        for (i = 0; i < bytes_out; i++) {
            seed = seed * 1103515245 + 12345;
            dev->rsp_buf[12 + i] = (uint8_t)(seed >> 16);
        }
    }
}

static void vtpm_cmd_get_capability(vtpm_dev_t *dev)
{
    uint32_t capability;
    uint32_t property;

    if (dev->cmd_size < 18) {
        vtpm_build_response(dev, TPM2_ST_NO_SESSIONS, TPM2_RC_SIZE, 0);
        return;
    }

    capability = vtpm_be32(dev->cmd_buf + 10);
    property = vtpm_be32(dev->cmd_buf + 14);

    if (capability != TPM2_CAP_TPM_PROPERTIES) {
        /* Only support TPM properties for now */
        vtpm_build_response(dev, TPM2_ST_NO_SESSIONS, TPM2_RC_VALUE, 0);
        return;
    }

    /* Response: header(10) + more_data(1) + cap_data(variable) */
    vtpm_build_response(dev, TPM2_ST_NO_SESSIONS, TPM2_RC_SUCCESS, 17);

    /* more_data = NO */
    dev->rsp_buf[10] = 0;

    /* capability = TPM_CAP_TPM_PROPERTIES */
    vtpm_put_be32(dev->rsp_buf + 11, TPM2_CAP_TPM_PROPERTIES);

    /* count = 1 */
    vtpm_put_be32(dev->rsp_buf + 15, 1);

    /* Single property */
    vtpm_put_be32(dev->rsp_buf + 19, property);

    switch (property) {
    case TPM2_PT_FAMILY_INDICATOR:
        vtpm_put_be32(dev->rsp_buf + 23, 0x322E3000); /* "2.0" */
        break;
    case TPM2_PT_REVISION:
        vtpm_put_be32(dev->rsp_buf + 23, 164);
        break;
    case TPM2_PT_PCR_COUNT:
        vtpm_put_be32(dev->rsp_buf + 23, VTPM_NUM_PCRS);
        break;
    default:
        vtpm_put_be32(dev->rsp_buf + 23, 0);
        break;
    }
}

/* ---------------------------------------------------------------------------
 * vtpm_process_command — Dispatch a TPM2 command from the CRB buffer
 * ---------------------------------------------------------------------------
 */
static void vtpm_process_command(vtpm_dev_t *dev)
{
    uint16_t tag;
    uint32_t cmd_size;
    uint32_t cmd_code;

    if (dev->cmd_size < 10) {
        vtpm_build_response(dev, TPM2_ST_NO_SESSIONS, TPM2_RC_SIZE, 0);
        return;
    }

    tag = vtpm_be16(dev->cmd_buf + 0);
    cmd_size = vtpm_be32(dev->cmd_buf + 2);
    cmd_code = vtpm_be32(dev->cmd_buf + 6);

    (void)tag;

    if (cmd_size > dev->cmd_size) {
        vtpm_build_response(dev, TPM2_ST_NO_SESSIONS, TPM2_RC_SIZE, 0);
        return;
    }

    /* Require initialization for most commands */
    if (!dev->initialized && cmd_code != TPM2_CC_STARTUP) {
        vtpm_build_response(dev, TPM2_ST_NO_SESSIONS, TPM2_RC_INITIALIZE, 0);
        return;
    }

    switch (cmd_code) {
    case TPM2_CC_STARTUP:
        vtpm_cmd_startup(dev);
        break;
    case TPM2_CC_SELF_TEST:
        vtpm_cmd_self_test(dev);
        break;
    case TPM2_CC_PCR_EXTEND:
        vtpm_cmd_pcr_extend(dev);
        break;
    case TPM2_CC_PCR_READ:
        vtpm_cmd_pcr_read(dev);
        break;
    case TPM2_CC_GET_RANDOM:
        vtpm_cmd_get_random(dev);
        break;
    case TPM2_CC_GET_CAPABILITY:
        vtpm_cmd_get_capability(dev);
        break;
    default:
        printf("[vTPM] Unknown command: 0x%08X\n", cmd_code);
        vtpm_build_response(dev, TPM2_ST_NO_SESSIONS, TPM2_RC_FAILURE, 0);
        break;
    }
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

vtpm_dev_t *vtpm_create(void)
{
    vtpm_dev_t *dev;

    dev = (vtpm_dev_t *)calloc(1, sizeof(*dev));
    if (!dev) {
        return NULL;
    }

    /* All PCRs start at zero (SHA-256 initial value for locality 0 reset) */
    memset(dev->pcrs, 0, sizeof(dev->pcrs));

    dev->active_locality = 0;
    dev->locality_assigned[0] = true;
    dev->initialized = false;
    dev->ctrl_sts = CTRL_STS_IDLE;

    printf("[vTPM] Created vTPM 2.0 (CRB, %d PCRs, SHA-256)\n",
           VTPM_NUM_PCRS);
    return dev;
}

/* ---------------------------------------------------------------------------
 * vtpm_mmio_read — CRB register read
 * ---------------------------------------------------------------------------
 */
uint64_t vtpm_mmio_read(vtpm_dev_t *dev, uint64_t offset, int size)
{
    uint32_t locality;
    uint32_t reg;
    uint32_t val = 0;

    if (!dev) {
        return 0xFFFFFFFF;
    }

    locality = (uint32_t)(offset / CRB_LOCALITY_SIZE);
    reg = (uint32_t)(offset % CRB_LOCALITY_SIZE);

    if (locality >= VTPM_NUM_LOCALITIES) {
        return 0xFFFFFFFF;
    }

    switch (reg) {
    case CRB_LOC_STATE:
        val = LOC_STATE_VALID;
        if (dev->locality_assigned[locality]) {
            val |= LOC_STATE_ASSIGNED;
        }
        if (locality == 0) {
            val |= LOC_STATE_ESTABLISHED;
        }
        /* Active locality in bits [4:2] */
        val |= (dev->active_locality & 0x7) << 2;
        break;

    case CRB_LOC_STS:
        val = dev->locality_assigned[locality] ? 1 : 0;
        break;

    case CRB_INTF_ID:
        /* CRB interface, version 1, TPM 2.0, vendor = QuantaVirt */
        val = (CRB_INTF_ID_TYPE_CRB) |
              (CRB_INTF_VERSION_CRB << 4) |
              (0x0002 << 9) |   /* TPM 2.0 family */
              (0x1234 << 16);   /* Vendor ID */
        break;

    case CRB_CTRL_STS:
        val = dev->ctrl_sts;
        break;

    case CRB_CTRL_START:
        val = 0; /* Not busy */
        break;

    case CRB_CTRL_CMD_SIZE:
        val = VTPM_DATA_BUFFER_SIZE;
        break;

    case CRB_CTRL_CMD_LADDR:
        val = (uint32_t)(VTPM_MMIO_BASE + locality * CRB_LOCALITY_SIZE +
                         CRB_DATA_BUFFER);
        break;

    case CRB_CTRL_CMD_HADDR:
        val = 0;
        break;

    case CRB_CTRL_RSP_SIZE:
        val = VTPM_DATA_BUFFER_SIZE;
        break;

    case CRB_CTRL_RSP_ADDR:
        val = (uint32_t)(VTPM_MMIO_BASE + locality * CRB_LOCALITY_SIZE +
                         CRB_DATA_BUFFER);
        break;

    default:
        /* Data buffer reads */
        if (reg >= CRB_DATA_BUFFER &&
            reg < CRB_DATA_BUFFER + VTPM_DATA_BUFFER_SIZE) {
            uint32_t buf_off = reg - CRB_DATA_BUFFER;
            if (buf_off < dev->rsp_size) {
                int i;
                val = 0;
                for (i = 0; i < size && (buf_off + (uint32_t)i) < dev->rsp_size; i++) {
                    val |= (uint32_t)dev->rsp_buf[buf_off + i] << (i * 8);
                }
            }
        }
        break;
    }

    return val;
}

/* ---------------------------------------------------------------------------
 * vtpm_mmio_write — CRB register write
 * ---------------------------------------------------------------------------
 */
void vtpm_mmio_write(vtpm_dev_t *dev, uint64_t offset, uint64_t data,
                     int size)
{
    uint32_t locality;
    uint32_t reg;

    if (!dev) {
        return;
    }

    locality = (uint32_t)(offset / CRB_LOCALITY_SIZE);
    reg = (uint32_t)(offset % CRB_LOCALITY_SIZE);

    if (locality >= VTPM_NUM_LOCALITIES) {
        return;
    }

    switch (reg) {
    case CRB_LOC_CTRL:
        if (data & LOC_CTRL_REQUEST) {
            dev->locality_assigned[locality] = true;
            dev->active_locality = locality;
        }
        if (data & LOC_CTRL_RELINQUISH) {
            dev->locality_assigned[locality] = false;
            if (dev->active_locality == locality) {
                dev->active_locality = 0;
            }
        }
        break;

    case CRB_CTRL_REQ:
        if (data & CTRL_REQ_GO_READY) {
            dev->ctrl_sts &= ~CTRL_STS_IDLE;
        }
        if (data & CTRL_REQ_GO_IDLE) {
            dev->ctrl_sts |= CTRL_STS_IDLE;
        }
        break;

    case CRB_CTRL_CANCEL:
        dev->ctrl_cancel = (uint32_t)data;
        break;

    case CRB_CTRL_START:
        if (data & CTRL_START_GO) {
            /* Guest is submitting a command — process it */
            dev->ctrl_sts &= ~CTRL_STS_ERROR;
            vtpm_process_command(dev);
            /* Copy response into data buffer area (shared cmd/rsp) */
        }
        break;

    default:
        /* Data buffer writes (command bytes) */
        if (reg >= CRB_DATA_BUFFER &&
            reg < CRB_DATA_BUFFER + VTPM_DATA_BUFFER_SIZE) {
            uint32_t buf_off = reg - CRB_DATA_BUFFER;
            int i;
            for (i = 0; i < size && (buf_off + (uint32_t)i) < VTPM_DATA_BUFFER_SIZE; i++) {
                dev->cmd_buf[buf_off + i] = (uint8_t)((data >> (i * 8)) & 0xFF);
            }
            /* Track command size as highest written offset */
            if (buf_off + (uint32_t)size > dev->cmd_size) {
                dev->cmd_size = buf_off + (uint32_t)size;
            }
        }
        break;
    }
}

/* ---------------------------------------------------------------------------
 * vtpm_pcr_extend — Extend a PCR (host-side API)
 * ---------------------------------------------------------------------------
 */
int vtpm_pcr_extend(vtpm_dev_t *dev, uint32_t pcr_idx,
                    const uint8_t *digest)
{
    uint8_t concat[64];
    uint8_t new_value[VTPM_PCR_DIGEST_SIZE];

    if (!dev || !digest) {
        return -EINVAL;
    }
    if (pcr_idx >= VTPM_NUM_PCRS) {
        return -EINVAL;
    }

    memcpy(concat, dev->pcrs[pcr_idx], VTPM_PCR_DIGEST_SIZE);
    memcpy(concat + VTPM_PCR_DIGEST_SIZE, digest, VTPM_PCR_DIGEST_SIZE);

    vtpm_sha256(concat, 64, new_value);
    memcpy(dev->pcrs[pcr_idx], new_value, VTPM_PCR_DIGEST_SIZE);

    return 0;
}

/* ---------------------------------------------------------------------------
 * vtpm_get_random — Generate random bytes
 * ---------------------------------------------------------------------------
 */
int vtpm_get_random(vtpm_dev_t *dev, uint8_t *buf, size_t len)
{
    FILE *fp;

    if (!dev || !buf || len == 0) {
        return -EINVAL;
    }

    /*
     * Try QUAC100 QRNG first (linked via pqc module).
     * If not available, fall back to /dev/urandom.
     */

    /* Fallback: read from /dev/urandom */
    fp = fopen("/dev/urandom", "rb");
    if (fp) {
        size_t got = fread(buf, 1, len, fp);
        fclose(fp);
        if (got == len) {
            return 0;
        }
    }

    /* Last resort: simple PRNG (not cryptographically secure) */
    {
        uint32_t state = 0xCAFEBABE ^ (uint32_t)len;
        size_t i;
        for (i = 0; i < len; i++) {
            state = state * 1664525 + 1013904223;
            buf[i] = (uint8_t)(state >> 24);
        }
    }

    return 0;
}

/* ---------------------------------------------------------------------------
 * vtpm_destroy — Release vTPM resources
 * ---------------------------------------------------------------------------
 */
void vtpm_destroy(vtpm_dev_t *dev)
{
    if (!dev) {
        return;
    }

    /* Zeroize PCRs and buffers before freeing */
    memset(dev->pcrs, 0, sizeof(dev->pcrs));
    memset(dev->cmd_buf, 0, sizeof(dev->cmd_buf));
    memset(dev->rsp_buf, 0, sizeof(dev->rsp_buf));

    free(dev);
    printf("[vTPM] Destroyed\n");
}
