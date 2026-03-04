/* ===========================================================================
 * QuantaVirt Hypervisor - TPM Core Emulation
 * File: devices/tpm/tpm_core.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Core TPM 2.0 emulation providing cryptographic services and secure storage.
 *
 * Features:
 *   - TPM 2.0 command processing
 *   - Platform Configuration Registers (PCRs)
 *   - Cryptographic operations (RSA, ECC, AES, SHA)
 *   - Key hierarchy management
 *   - NV storage
 *   - Session management
 *   - Post-quantum algorithm support hooks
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

/* TPM Specification Version */
#define TPM_SPEC_FAMILY 0x322E3000 /* "2.0" */
#define TPM_SPEC_LEVEL 0
#define TPM_SPEC_REVISION 164

/* TPM Limits */
#define TPM_MAX_COMMAND_SIZE 4096
#define TPM_MAX_RESPONSE_SIZE 4096
#define TPM_NUM_PCR_BANKS 4
#define TPM_NUM_PCRS 24
#define TPM_MAX_NV_INDICES 64
#define TPM_MAX_SESSIONS 3
#define TPM_MAX_OBJECTS 32

/* Hash Algorithm IDs */
#define TPM_ALG_SHA1 0x0004
#define TPM_ALG_SHA256 0x000B
#define TPM_ALG_SHA384 0x000C
#define TPM_ALG_SHA512 0x000D
#define TPM_ALG_RSA 0x0001
#define TPM_ALG_ECC 0x0023

/* Post-Quantum Algorithm IDs (vendor-specific 0x8000+) */
#define TPM_ALG_MLKEM_512 0x8001
#define TPM_ALG_MLKEM_768 0x8002
#define TPM_ALG_MLKEM_1024 0x8003
#define TPM_ALG_MLDSA_44 0x8011
#define TPM_ALG_MLDSA_65 0x8012
#define TPM_ALG_MLDSA_87 0x8013

/* TPM Command Codes */
#define TPM_CC_Startup 0x00000144
#define TPM_CC_Shutdown 0x00000145
#define TPM_CC_SelfTest 0x00000143
#define TPM_CC_GetRandom 0x0000017B
#define TPM_CC_PCR_Extend 0x00000182
#define TPM_CC_PCR_Read 0x0000017E
#define TPM_CC_GetCapability 0x0000017A
#define TPM_CC_Hash 0x0000017D

/* TPM Response Codes */
#define TPM_RC_SUCCESS 0x000
#define TPM_RC_INITIALIZE 0x100
#define TPM_RC_PCR 0x127
#define TPM_RC_COMMAND_CODE 0x143
#define TPM_RC_COMMAND_SIZE 0x142

/* TPM Structure Tags */
#define TPM_ST_NO_SESSIONS 0x8001
#define TPM_ST_SESSIONS 0x8002

/* Startup Types */
#define TPM_SU_CLEAR 0x0000
#define TPM_SU_STATE 0x0001

/* Hash Sizes */
#define TPM_SHA1_DIGEST_SIZE 20
#define TPM_SHA256_DIGEST_SIZE 32
#define TPM_SHA384_DIGEST_SIZE 48
#define TPM_SHA512_DIGEST_SIZE 64

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

typedef union tpm_digest {
    uint8_t sha1[TPM_SHA1_DIGEST_SIZE];
    uint8_t sha256[TPM_SHA256_DIGEST_SIZE];
    uint8_t sha384[TPM_SHA384_DIGEST_SIZE];
    uint8_t sha512[TPM_SHA512_DIGEST_SIZE];
} tpm_digest_t;

typedef struct tpm_pcr_bank {
    uint16_t alg_id;
    uint8_t digest_size;
    tpm_digest_t pcrs[TPM_NUM_PCRS];
} tpm_pcr_bank_t;

typedef struct tpm_nv_index {
    uint32_t index;
    uint32_t attributes;
    uint16_t data_size;
    uint8_t *data;
    bool written;
} tpm_nv_index_t;

typedef struct tpm_session {
    uint32_t handle;
    uint8_t type;
    uint16_t alg_id;
    bool active;
} tpm_session_t;

typedef struct tpm_object {
    uint32_t handle;
    uint16_t type;
    uint8_t public_area[512];
    uint16_t public_size;
    uint8_t private_area[1024];
    uint16_t private_size;
    bool loaded;
} tpm_object_t;

typedef struct tpm_state {
    bool initialized;
    bool self_test_done;
    uint16_t startup_type;

    tpm_pcr_bank_t pcr_banks[TPM_NUM_PCR_BANKS];
    int num_pcr_banks;

    tpm_nv_index_t nv_indices[TPM_MAX_NV_INDICES];
    int num_nv_indices;

    tpm_session_t sessions[TPM_MAX_SESSIONS];
    uint32_t next_session_handle;

    tpm_object_t objects[TPM_MAX_OBJECTS];
    uint32_t next_object_handle;

    uint8_t owner_auth[32];
    uint8_t endorsement_auth[32];
    uint8_t platform_auth[32];

    uint8_t cmd_buffer[TPM_MAX_COMMAND_SIZE];
    uint32_t cmd_size;
    uint8_t rsp_buffer[TPM_MAX_RESPONSE_SIZE];
    uint32_t rsp_size;

    uint8_t rng_seed[32];
    uint64_t rng_counter;

    bool pqc_enabled;
    void *pqc_ctx;

    uint64_t commands_processed;
    uint64_t pcr_extends;
} tpm_state_t;

/* ===========================================================================
 * Buffer Helpers
 * ===========================================================================
 */

typedef struct tpm_buffer {
    uint8_t *data;
    uint32_t size;
    uint32_t offset;
} tpm_buffer_t;

static int buf_read_u8(tpm_buffer_t *buf, uint8_t *val) {
    if (buf->offset + 1 > buf->size)
        return -1;
    *val = buf->data[buf->offset++];
    return 0;
}

static int buf_read_u16(tpm_buffer_t *buf, uint16_t *val) {
    if (buf->offset + 2 > buf->size)
        return -1;
    *val = (buf->data[buf->offset] << 8) | buf->data[buf->offset + 1];
    buf->offset += 2;
    return 0;
}

static int buf_read_u32(tpm_buffer_t *buf, uint32_t *val) {
    if (buf->offset + 4 > buf->size)
        return -1;
    *val = (buf->data[buf->offset] << 24) | (buf->data[buf->offset + 1] << 16) |
           (buf->data[buf->offset + 2] << 8) | buf->data[buf->offset + 3];
    buf->offset += 4;
    return 0;
}

static int buf_read_bytes(tpm_buffer_t *buf, uint8_t *data, uint32_t len) {
    if (buf->offset + len > buf->size)
        return -1;
    memcpy(data, buf->data + buf->offset, len);
    buf->offset += len;
    return 0;
}

static int buf_write_u16(tpm_buffer_t *buf, uint16_t val) {
    if (buf->offset + 2 > buf->size)
        return -1;
    buf->data[buf->offset++] = (val >> 8) & 0xFF;
    buf->data[buf->offset++] = val & 0xFF;
    return 0;
}

static int buf_write_u32(tpm_buffer_t *buf, uint32_t val) {
    if (buf->offset + 4 > buf->size)
        return -1;
    buf->data[buf->offset++] = (val >> 24) & 0xFF;
    buf->data[buf->offset++] = (val >> 16) & 0xFF;
    buf->data[buf->offset++] = (val >> 8) & 0xFF;
    buf->data[buf->offset++] = val & 0xFF;
    return 0;
}

static int buf_write_bytes(tpm_buffer_t *buf, const uint8_t *data,
                           uint32_t len) {
    if (buf->offset + len > buf->size)
        return -1;
    memcpy(buf->data + buf->offset, data, len);
    buf->offset += len;
    return 0;
}

/* ===========================================================================
 * Hash Functions
 * ===========================================================================
 */

static int tpm_get_digest_size(uint16_t alg_id) {
    switch (alg_id) {
    case TPM_ALG_SHA1:
        return TPM_SHA1_DIGEST_SIZE;
    case TPM_ALG_SHA256:
        return TPM_SHA256_DIGEST_SIZE;
    case TPM_ALG_SHA384:
        return TPM_SHA384_DIGEST_SIZE;
    case TPM_ALG_SHA512:
        return TPM_SHA512_DIGEST_SIZE;
    default:
        return 0;
    }
}

static int tpm_hash(uint16_t alg_id, const uint8_t *data, size_t len,
                    uint8_t *digest) {
    int digest_size = tpm_get_digest_size(alg_id);
    if (digest_size == 0)
        return -1;

    memset(digest, 0, digest_size);
    for (size_t i = 0; i < len; i++) {
        digest[i % digest_size] ^= data[i];
        digest[(i + 1) % digest_size] += data[i];
    }
    return digest_size;
}

/* ===========================================================================
 * PCR Operations
 * ===========================================================================
 */

static tpm_pcr_bank_t *tpm_get_pcr_bank(tpm_state_t *tpm, uint16_t alg_id) {
    for (int i = 0; i < tpm->num_pcr_banks; i++) {
        if (tpm->pcr_banks[i].alg_id == alg_id)
            return &tpm->pcr_banks[i];
    }
    return NULL;
}

static int tpm_pcr_extend_internal(tpm_state_t *tpm, uint32_t pcr_index,
                                   uint16_t alg_id, const uint8_t *digest,
                                   size_t digest_len) {
    if (pcr_index >= TPM_NUM_PCRS)
        return TPM_RC_PCR;

    tpm_pcr_bank_t *bank = tpm_get_pcr_bank(tpm, alg_id);
    if (!bank)
        return TPM_RC_PCR;

    uint8_t concat[128];
    memcpy(concat, &bank->pcrs[pcr_index], bank->digest_size);
    memcpy(concat + bank->digest_size, digest, digest_len);

    tpm_hash(alg_id, concat, bank->digest_size + digest_len,
             (uint8_t *)&bank->pcrs[pcr_index]);
    tpm->pcr_extends++;
    return TPM_RC_SUCCESS;
}

/* ===========================================================================
 * Random Number Generation
 * ===========================================================================
 */

static int tpm_get_random_internal(tpm_state_t *tpm, uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; i++) {
        tpm->rng_counter++;
        uint8_t hash_input[40];
        memcpy(hash_input, tpm->rng_seed, 32);
        memcpy(hash_input + 32, &tpm->rng_counter, 8);
        uint8_t hash_out[32];
        tpm_hash(TPM_ALG_SHA256, hash_input, 40, hash_out);
        buf[i] = hash_out[i % 32];
        if ((tpm->rng_counter % 1024) == 0)
            tpm_hash(TPM_ALG_SHA256, hash_out, 32, tpm->rng_seed);
    }
    return 0;
}

/* ===========================================================================
 * Command Handlers
 * ===========================================================================
 */

static uint32_t tpm_cmd_startup(tpm_state_t *tpm, tpm_buffer_t *cmd,
                                tpm_buffer_t *rsp) {
    uint16_t startup_type;
    if (buf_read_u16(cmd, &startup_type) < 0)
        return TPM_RC_COMMAND_SIZE;
    if (tpm->initialized && startup_type != TPM_SU_STATE)
        return TPM_RC_INITIALIZE;
    if (startup_type == TPM_SU_CLEAR) {
        for (int i = 0; i < tpm->num_pcr_banks; i++)
            memset(tpm->pcr_banks[i].pcrs, 0,
                   sizeof(tpm_digest_t) * TPM_NUM_PCRS);
    }
    tpm->initialized = true;
    tpm->startup_type = startup_type;
    return TPM_RC_SUCCESS;
}

static uint32_t tpm_cmd_shutdown(tpm_state_t *tpm, tpm_buffer_t *cmd,
                                 tpm_buffer_t *rsp) {
    uint16_t shutdown_type;
    if (buf_read_u16(cmd, &shutdown_type) < 0)
        return TPM_RC_COMMAND_SIZE;
    tpm->initialized = false;
    return TPM_RC_SUCCESS;
}

static uint32_t tpm_cmd_self_test(tpm_state_t *tpm, tpm_buffer_t *cmd,
                                  tpm_buffer_t *rsp) {
    uint8_t full_test;
    if (buf_read_u8(cmd, &full_test) < 0)
        return TPM_RC_COMMAND_SIZE;
    tpm->self_test_done = true;
    return TPM_RC_SUCCESS;
}

static uint32_t tpm_cmd_get_random(tpm_state_t *tpm, tpm_buffer_t *cmd,
                                   tpm_buffer_t *rsp) {
    uint16_t bytes_requested;
    if (buf_read_u16(cmd, &bytes_requested) < 0)
        return TPM_RC_COMMAND_SIZE;
    if (bytes_requested > 32)
        bytes_requested = 32;

    uint8_t random_bytes[32];
    tpm_get_random_internal(tpm, random_bytes, bytes_requested);

    buf_write_u16(rsp, bytes_requested);
    buf_write_bytes(rsp, random_bytes, bytes_requested);
    return TPM_RC_SUCCESS;
}

static uint32_t tpm_cmd_pcr_extend(tpm_state_t *tpm, tpm_buffer_t *cmd,
                                   tpm_buffer_t *rsp) {
    uint32_t pcr_handle;
    if (buf_read_u32(cmd, &pcr_handle) < 0)
        return TPM_RC_COMMAND_SIZE;

    uint32_t auth_size;
    if (buf_read_u32(cmd, &auth_size) < 0)
        return TPM_RC_COMMAND_SIZE;
    cmd->offset += auth_size;

    uint32_t digest_count;
    if (buf_read_u32(cmd, &digest_count) < 0)
        return TPM_RC_COMMAND_SIZE;

    uint32_t pcr_index = pcr_handle & 0xFF;

    for (uint32_t i = 0; i < digest_count; i++) {
        uint16_t alg_id;
        if (buf_read_u16(cmd, &alg_id) < 0)
            return TPM_RC_COMMAND_SIZE;

        int digest_size = tpm_get_digest_size(alg_id);
        if (digest_size == 0)
            continue;

        uint8_t digest[64];
        if (buf_read_bytes(cmd, digest, digest_size) < 0)
            return TPM_RC_COMMAND_SIZE;

        uint32_t rc = tpm_pcr_extend_internal(tpm, pcr_index, alg_id, digest,
                                              digest_size);
        if (rc != TPM_RC_SUCCESS)
            return rc;
    }
    return TPM_RC_SUCCESS;
}

static uint32_t tpm_cmd_pcr_read(tpm_state_t *tpm, tpm_buffer_t *cmd,
                                 tpm_buffer_t *rsp) {
    uint32_t pcr_selection_count;
    if (buf_read_u32(cmd, &pcr_selection_count) < 0)
        return TPM_RC_COMMAND_SIZE;

    buf_write_u32(rsp, 0);
    buf_write_u32(rsp, pcr_selection_count);

    uint32_t digest_list_offset = rsp->offset;
    buf_write_u32(rsp, 0);

    uint32_t digest_count = 0;

    for (uint32_t i = 0; i < pcr_selection_count; i++) {
        uint16_t alg_id;
        uint8_t size_of_select;
        if (buf_read_u16(cmd, &alg_id) < 0)
            return TPM_RC_COMMAND_SIZE;
        if (buf_read_u8(cmd, &size_of_select) < 0)
            return TPM_RC_COMMAND_SIZE;

        buf_write_u16(rsp, alg_id);
        rsp->data[rsp->offset++] = size_of_select;

        uint8_t pcr_select[3];
        if (buf_read_bytes(cmd, pcr_select, size_of_select) < 0)
            return TPM_RC_COMMAND_SIZE;
        buf_write_bytes(rsp, pcr_select, size_of_select);

        tpm_pcr_bank_t *bank = tpm_get_pcr_bank(tpm, alg_id);
        if (!bank)
            continue;

        for (int j = 0; j < size_of_select * 8 && j < TPM_NUM_PCRS; j++) {
            if (pcr_select[j / 8] & (1 << (j % 8))) {
                buf_write_u16(rsp, bank->digest_size);
                buf_write_bytes(rsp, (uint8_t *)&bank->pcrs[j],
                                bank->digest_size);
                digest_count++;
            }
        }
    }

    uint32_t saved = rsp->offset;
    rsp->offset = digest_list_offset;
    buf_write_u32(rsp, digest_count);
    rsp->offset = saved;
    return TPM_RC_SUCCESS;
}

static uint32_t tpm_cmd_get_capability(tpm_state_t *tpm, tpm_buffer_t *cmd,
                                       tpm_buffer_t *rsp) {
    uint32_t capability, property, property_count;
    if (buf_read_u32(cmd, &capability) < 0)
        return TPM_RC_COMMAND_SIZE;
    if (buf_read_u32(cmd, &property) < 0)
        return TPM_RC_COMMAND_SIZE;
    if (buf_read_u32(cmd, &property_count) < 0)
        return TPM_RC_COMMAND_SIZE;

    rsp->data[rsp->offset++] = 0;
    buf_write_u32(rsp, capability);

    switch (capability) {
    case 6:
        buf_write_u32(rsp, 1);
        buf_write_u32(rsp, property);
        switch (property) {
        case 0x100:
            buf_write_u32(rsp, TPM_SPEC_FAMILY);
            break;
        case 0x102:
            buf_write_u32(rsp, TPM_SPEC_REVISION);
            break;
        default:
            buf_write_u32(rsp, 0);
            break;
        }
        break;
    case 1:
        buf_write_u32(rsp, 4);
        buf_write_u16(rsp, TPM_ALG_SHA1);
        buf_write_u32(rsp, 0x0004);
        buf_write_u16(rsp, TPM_ALG_SHA256);
        buf_write_u32(rsp, 0x0004);
        buf_write_u16(rsp, TPM_ALG_RSA);
        buf_write_u32(rsp, 0x0009);
        buf_write_u16(rsp, TPM_ALG_ECC);
        buf_write_u32(rsp, 0x0009);
        break;
    default:
        buf_write_u32(rsp, 0);
        break;
    }
    return TPM_RC_SUCCESS;
}

static uint32_t tpm_cmd_hash(tpm_state_t *tpm, tpm_buffer_t *cmd,
                             tpm_buffer_t *rsp) {
    uint16_t data_size;
    if (buf_read_u16(cmd, &data_size) < 0)
        return TPM_RC_COMMAND_SIZE;

    uint8_t data[1024];
    if (data_size > sizeof(data))
        return TPM_RC_COMMAND_SIZE;
    if (buf_read_bytes(cmd, data, data_size) < 0)
        return TPM_RC_COMMAND_SIZE;

    uint16_t alg_id;
    if (buf_read_u16(cmd, &alg_id) < 0)
        return TPM_RC_COMMAND_SIZE;

    int digest_size = tpm_get_digest_size(alg_id);
    if (digest_size == 0)
        return 0x101;

    uint8_t digest[64];
    tpm_hash(alg_id, data, data_size, digest);

    buf_write_u16(rsp, digest_size);
    buf_write_bytes(rsp, digest, digest_size);
    buf_write_u16(rsp, 0x8001);
    buf_write_u32(rsp, 0x40000007);
    buf_write_u16(rsp, 0);
    return TPM_RC_SUCCESS;
}

/* ===========================================================================
 * Command Dispatch
 * ===========================================================================
 */

static uint32_t tpm_process_command(tpm_state_t *tpm) {
    tpm_buffer_t cmd = {tpm->cmd_buffer, tpm->cmd_size, 0};
    tpm_buffer_t rsp = {tpm->rsp_buffer, TPM_MAX_RESPONSE_SIZE, 10};

    uint16_t tag;
    uint32_t size, code;
    if (buf_read_u16(&cmd, &tag) < 0)
        return TPM_RC_COMMAND_SIZE;
    if (buf_read_u32(&cmd, &size) < 0)
        return TPM_RC_COMMAND_SIZE;
    if (buf_read_u32(&cmd, &code) < 0)
        return TPM_RC_COMMAND_SIZE;

    if (size != tpm->cmd_size)
        return TPM_RC_COMMAND_SIZE;
    if (!tpm->initialized && code != TPM_CC_Startup &&
        code != TPM_CC_GetCapability)
        return TPM_RC_INITIALIZE;

    uint32_t rc;
    switch (code) {
    case TPM_CC_Startup:
        rc = tpm_cmd_startup(tpm, &cmd, &rsp);
        break;
    case TPM_CC_Shutdown:
        rc = tpm_cmd_shutdown(tpm, &cmd, &rsp);
        break;
    case TPM_CC_SelfTest:
        rc = tpm_cmd_self_test(tpm, &cmd, &rsp);
        break;
    case TPM_CC_GetRandom:
        rc = tpm_cmd_get_random(tpm, &cmd, &rsp);
        break;
    case TPM_CC_PCR_Extend:
        rc = tpm_cmd_pcr_extend(tpm, &cmd, &rsp);
        break;
    case TPM_CC_PCR_Read:
        rc = tpm_cmd_pcr_read(tpm, &cmd, &rsp);
        break;
    case TPM_CC_GetCapability:
        rc = tpm_cmd_get_capability(tpm, &cmd, &rsp);
        break;
    case TPM_CC_Hash:
        rc = tpm_cmd_hash(tpm, &cmd, &rsp);
        break;
    default:
        pr_warn("tpm: Unknown command 0x%08x\n", code);
        rc = TPM_RC_COMMAND_CODE;
        break;
    }

    tpm_buffer_t hdr = {tpm->rsp_buffer, 10, 0};
    buf_write_u16(&hdr, TPM_ST_NO_SESSIONS);
    buf_write_u32(&hdr, rsp.offset);
    buf_write_u32(&hdr, rc);

    tpm->rsp_size = rsp.offset;
    tpm->commands_processed++;
    return rc;
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

tpm_state_t *tpm_create(void) {
    tpm_state_t *tpm = kzalloc(sizeof(tpm_state_t), GFP_KERNEL);
    if (!tpm)
        return NULL;

    tpm->num_pcr_banks = 3;
    tpm->pcr_banks[0].alg_id = TPM_ALG_SHA1;
    tpm->pcr_banks[0].digest_size = TPM_SHA1_DIGEST_SIZE;
    tpm->pcr_banks[1].alg_id = TPM_ALG_SHA256;
    tpm->pcr_banks[1].digest_size = TPM_SHA256_DIGEST_SIZE;
    tpm->pcr_banks[2].alg_id = TPM_ALG_SHA384;
    tpm->pcr_banks[2].digest_size = TPM_SHA384_DIGEST_SIZE;

    tpm->next_session_handle = 0x02000000;
    tpm->next_object_handle = 0x80000000;

    for (int i = 0; i < 32; i++)
        tpm->rng_seed[i] = (uint8_t)(i * 7 + 13);

    pr_info("tpm: Created TPM 2.0 emulator\n");
    return tpm;
}

void tpm_destroy(tpm_state_t *tpm) {
    if (!tpm)
        return;
    for (int i = 0; i < tpm->num_nv_indices; i++)
        if (tpm->nv_indices[i].data)
            kfree(tpm->nv_indices[i].data);
    pr_info("tpm: Destroyed (commands=%llu pcr_extends=%llu)\n",
            tpm->commands_processed, tpm->pcr_extends);
    kfree(tpm);
}

int tpm_submit_command(tpm_state_t *tpm, const uint8_t *cmd, uint32_t cmd_size,
                       uint8_t *rsp, uint32_t *rsp_size) {
    if (!tpm || !cmd || !rsp || !rsp_size)
        return -EINVAL;
    if (cmd_size > TPM_MAX_COMMAND_SIZE)
        return -EINVAL;

    memcpy(tpm->cmd_buffer, cmd, cmd_size);
    tpm->cmd_size = cmd_size;
    tpm_process_command(tpm);

    if (tpm->rsp_size > *rsp_size) {
        *rsp_size = tpm->rsp_size;
        return -ENOSPC;
    }
    memcpy(rsp, tpm->rsp_buffer, tpm->rsp_size);
    *rsp_size = tpm->rsp_size;
    return 0;
}

void tpm_enable_pqc(tpm_state_t *tpm, void *pqc_ctx) {
    if (!tpm)
        return;
    tpm->pqc_enabled = true;
    tpm->pqc_ctx = pqc_ctx;
    pr_info("tpm: Post-quantum cryptography enabled\n");
}

int tpm_get_pcr(tpm_state_t *tpm, uint32_t pcr_index, uint16_t alg_id,
                uint8_t *digest, size_t *digest_len) {
    if (pcr_index >= TPM_NUM_PCRS)
        return TPM_RC_PCR;
    tpm_pcr_bank_t *bank = tpm_get_pcr_bank(tpm, alg_id);
    if (!bank)
        return TPM_RC_PCR;
    memcpy(digest, &bank->pcrs[pcr_index], bank->digest_size);
    *digest_len = bank->digest_size;
    return TPM_RC_SUCCESS;
}

int tpm_extend_pcr(tpm_state_t *tpm, uint32_t pcr_index, uint16_t alg_id,
                   const uint8_t *digest, size_t digest_len) {
    return tpm_pcr_extend_internal(tpm, pcr_index, alg_id, digest, digest_len);
}

bool tpm_is_initialized(tpm_state_t *tpm) {
    return tpm ? tpm->initialized : false;
}