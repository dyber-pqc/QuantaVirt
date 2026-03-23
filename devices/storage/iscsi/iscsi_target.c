/* ===========================================================================
 * QuantaVirt Hypervisor - iSCSI Target Implementation
 * File: devices/storage/iscsi/iscsi_target.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * iSCSI target that serves block backends to remote initiators over TCP.
 *
 * Protocol flow:
 *   1. TCP accept on port 3260
 *   2. Login phase: negotiate parameters (MaxBurstLength, InitialR2T, etc.)
 *   3. Full Feature phase: SCSI command processing
 *   4. Logout / connection teardown
 *
 * Supported SCSI commands:
 *   INQUIRY, READ_CAPACITY_10/16, READ_10/16, WRITE_10/16,
 *   TEST_UNIT_READY, MODE_SENSE, REPORT_LUNS
 *
 * Task management: ABORT_TASK, LUN_RESET
 * ===========================================================================
 */

#include "iscsi_target.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define ISCSI_VERSION           0x00  /* RFC 7143 version */
#define ISCSI_MAX_DATA_SEGMENT  (256 * 1024)
#define ISCSI_CDB_SIZE          16
#define ISCSI_SENSE_BUFFER_SIZE 96

/* SCSI status codes */
#define SCSI_STATUS_GOOD              0x00
#define SCSI_STATUS_CHECK_CONDITION   0x02
#define SCSI_STATUS_BUSY              0x08

/* iSCSI login flags */
#define ISCSI_LOGIN_TRANSIT     0x80   /* T bit: transition to next stage */
#define ISCSI_LOGIN_CONTINUE    0x40   /* C bit: continuation */
#define ISCSI_LOGIN_CSG_MASK    0x0C   /* Current Stage */
#define ISCSI_LOGIN_CSG_SHIFT   2
#define ISCSI_LOGIN_NSG_MASK    0x03   /* Next Stage */

/* Data-In flags */
#define ISCSI_DATAIN_F_BIT      0x80   /* Final */
#define ISCSI_DATAIN_A_BIT      0x40   /* Acknowledge */
#define ISCSI_DATAIN_S_BIT      0x01   /* Status included */

/* SCSI Command flags */
#define ISCSI_CMD_F_BIT         0x80   /* Final PDU */
#define ISCSI_CMD_R_BIT         0x40   /* Read */
#define ISCSI_CMD_W_BIT         0x20   /* Write */

/* ===========================================================================
 * Internal Data Structures
 * ===========================================================================
 */

/* LUN entry */
typedef struct iscsi_lun {
    uint32_t       lun_id;
    blk_backend_t *backend;
    bool           active;
} iscsi_lun_t;

/* Per-connection session state */
typedef struct iscsi_session {
    uint8_t  isid[6];           /* Initiator session identifier */
    uint16_t tsih;              /* Target Session Identifying Handle */
    uint32_t cmd_sn;            /* Expected command sequence number */
    uint32_t exp_cmd_sn;
    uint32_t max_cmd_sn;
    uint32_t stat_sn;           /* Status sequence number */

    /* Negotiated parameters */
    uint32_t max_burst_length;
    uint32_t first_burst_length;
    uint32_t max_recv_segment;
    bool     initial_r2t;
    bool     immediate_data;

    /* Connection state */
    int      conn_fd;           /* TCP socket fd */
    bool     active;
    bool     full_feature;      /* Past login phase */

    /* Initiator info */
    char     initiator_name[ISCSI_MAX_IQN_LEN];
} iscsi_session_t;

/* iSCSI target instance */
struct iscsi_target {
    /* Configuration */
    char     listen_addr[64];
    uint16_t port;
    char     iqn[ISCSI_MAX_IQN_LEN];

    /* Listener */
    int      listen_fd;
    bool     running;

    /* LUNs */
    iscsi_lun_t luns[ISCSI_MAX_LUNS];
    uint32_t    lun_count;

    /* Sessions */
    iscsi_session_t sessions[ISCSI_MAX_SESSIONS];
    uint16_t        next_tsih;

    /* Statistics */
    iscsi_target_stats_t stats;
};

/* ===========================================================================
 * CRC32C (iSCSI header/data digest)
 * ===========================================================================
 */

/* CRC32C lookup table (Castagnoli polynomial 0x1EDC6F41) */
static uint32_t crc32c_table[256];
static bool crc32c_table_init = false;

static void iscsi_crc32c_init_table(void)
{
    uint32_t poly = 0x82F63B78; /* Reversed Castagnoli */
    for (int i = 0; i < 256; i++) {
        uint32_t crc = (uint32_t)i;
        for (int j = 0; j < 8; j++) {
            if (crc & 1)
                crc = (crc >> 1) ^ poly;
            else
                crc >>= 1;
        }
        crc32c_table[i] = crc;
    }
    crc32c_table_init = true;
}

uint32_t iscsi_crc32c(const void *data, size_t len)
{
    if (!crc32c_table_init)
        iscsi_crc32c_init_table();

    const uint8_t *p = (const uint8_t *)data;
    uint32_t crc = 0xFFFFFFFF;
    for (size_t i = 0; i < len; i++)
        crc = crc32c_table[(crc ^ p[i]) & 0xFF] ^ (crc >> 8);
    return crc ^ 0xFFFFFFFF;
}

/* ===========================================================================
 * Helper: encode 24-bit data segment length
 * ===========================================================================
 */

static void iscsi_set_data_seg_len(uint8_t dst[3], uint32_t len)
{
    dst[0] = (uint8_t)((len >> 16) & 0xFF);
    dst[1] = (uint8_t)((len >> 8) & 0xFF);
    dst[2] = (uint8_t)(len & 0xFF);
}

static uint32_t iscsi_get_data_seg_len(const uint8_t src[3])
{
    return ((uint32_t)src[0] << 16) | ((uint32_t)src[1] << 8) | src[2];
}

/* ===========================================================================
 * Helper: 8-byte LUN encoding (SAM-5 peripheral device addressing)
 * ===========================================================================
 */

static uint32_t iscsi_decode_lun(const uint8_t lun[8])
{
    /* Single-level LUN: bus identifier in byte 0, LUN in byte 1 */
    return (uint32_t)lun[1];
}

static void iscsi_encode_lun(uint8_t dst[8], uint32_t lun_id)
{
    memset(dst, 0, 8);
    dst[1] = (uint8_t)(lun_id & 0xFF);
}

/* ===========================================================================
 * Helper: find session by connection fd
 * ===========================================================================
 */

static iscsi_session_t *iscsi_find_session_by_fd(iscsi_target_t *target,
                                                  int fd)
{
    for (int i = 0; i < ISCSI_MAX_SESSIONS; i++) {
        if (target->sessions[i].active && target->sessions[i].conn_fd == fd)
            return &target->sessions[i];
    }
    return NULL;
}

/* ===========================================================================
 * Helper: allocate a new session slot
 * ===========================================================================
 */

static iscsi_session_t *iscsi_alloc_session(iscsi_target_t *target)
{
    for (int i = 0; i < ISCSI_MAX_SESSIONS; i++) {
        if (!target->sessions[i].active) {
            iscsi_session_t *sess = &target->sessions[i];
            memset(sess, 0, sizeof(*sess));
            sess->active = true;
            sess->tsih = ++target->next_tsih;
            sess->max_burst_length  = ISCSI_MAX_BURST_LENGTH;
            sess->first_burst_length = ISCSI_FIRST_BURST_LENGTH;
            sess->max_recv_segment  = ISCSI_MAX_RECV_SEGMENT;
            sess->initial_r2t       = true;
            sess->immediate_data    = true;
            sess->stat_sn           = 1;
            sess->exp_cmd_sn        = 1;
            sess->max_cmd_sn        = 32;
            return sess;
        }
    }
    return NULL;
}

/* ===========================================================================
 * Helper: close a session
 * ===========================================================================
 */

static void iscsi_close_session(iscsi_target_t *target,
                                iscsi_session_t *sess)
{
    (void)target;
    if (!sess || !sess->active)
        return;
    /* Socket would be closed by the caller */
    sess->active = false;
    sess->full_feature = false;
    sess->conn_fd = -1;
}

/* ===========================================================================
 * Login Phase Processing
 * ===========================================================================
 */

static int iscsi_process_login(iscsi_target_t *target,
                               iscsi_session_t *sess,
                               const iscsi_login_req_t *req,
                               uint8_t *rsp_buf, size_t rsp_buf_size,
                               size_t *rsp_len)
{
    if (!target || !sess || !req || !rsp_buf)
        return -EINVAL;

    iscsi_login_rsp_t *rsp = (iscsi_login_rsp_t *)rsp_buf;
    memset(rsp, 0, sizeof(*rsp));

    rsp->opcode       = ISCSI_OP_LOGIN_RSP;
    rsp->version_max  = ISCSI_VERSION;
    rsp->version_active = ISCSI_VERSION;
    memcpy(rsp->isid, req->isid, 6);
    rsp->tsih          = sess->tsih;
    rsp->init_task_tag = req->init_task_tag;
    rsp->stat_sn       = sess->stat_sn++;
    rsp->exp_cmd_sn    = sess->exp_cmd_sn;
    rsp->max_cmd_sn    = sess->max_cmd_sn;

    /* Copy ISID into session */
    memcpy(sess->isid, req->isid, 6);

    /* Determine current and next stage */
    uint8_t csg = (req->flags & ISCSI_LOGIN_CSG_MASK) >> ISCSI_LOGIN_CSG_SHIFT;
    uint8_t nsg = req->flags & ISCSI_LOGIN_NSG_MASK;
    bool transit = (req->flags & ISCSI_LOGIN_TRANSIT) != 0;

    /* Build negotiation response as key=value pairs */
    char negotiate[1024];
    int nlen = 0;

    if (csg == ISCSI_STAGE_SECURITY) {
        /* Accept any initiator — no CHAP in this version */
        nlen = snprintf(negotiate, sizeof(negotiate),
            "AuthMethod=None%c", '\0');
    }

    if (csg == ISCSI_STAGE_OPERATIONAL || nsg == ISCSI_STAGE_OPERATIONAL) {
        nlen += snprintf(negotiate + nlen, sizeof(negotiate) - nlen,
            "MaxBurstLength=%u%c"
            "FirstBurstLength=%u%c"
            "MaxRecvDataSegmentLength=%u%c"
            "InitialR2T=Yes%c"
            "ImmediateData=Yes%c"
            "MaxConnections=1%c"
            "TargetPortalGroupTag=1%c",
            sess->max_burst_length, '\0',
            sess->first_burst_length, '\0',
            sess->max_recv_segment, '\0',
            '\0', '\0', '\0', '\0');
    }

    /* Set data segment length */
    if (nlen > 0) {
        iscsi_set_data_seg_len(rsp->data_segment_length, (uint32_t)nlen);
    }

    /* Transition to full feature phase if requested */
    if (transit && nsg == ISCSI_STAGE_FULL_FEATURE) {
        rsp->flags = ISCSI_LOGIN_TRANSIT |
                     (ISCSI_STAGE_FULL_FEATURE << ISCSI_LOGIN_CSG_SHIFT) |
                     ISCSI_STAGE_FULL_FEATURE;
        sess->full_feature = true;
    } else {
        rsp->flags = req->flags; /* Echo stage info */
    }

    rsp->status_class  = 0; /* Success */
    rsp->status_detail = 0;

    /* Total response = header + data (4-byte aligned) */
    uint32_t data_pad = (4 - (nlen % 4)) % 4;
    *rsp_len = sizeof(iscsi_login_rsp_t) + nlen + data_pad;

    /* Copy negotiate data after header */
    if (nlen > 0 && *rsp_len <= rsp_buf_size) {
        memcpy(rsp_buf + sizeof(iscsi_login_rsp_t), negotiate, nlen);
        if (data_pad > 0) {
            memset(rsp_buf + sizeof(iscsi_login_rsp_t) + nlen, 0, data_pad);
        }
    }

    printf("[iSCSI] Login from initiator, TSIH=%u, stage %u->%u\n",
           sess->tsih, csg, nsg);

    return 0;
}

/* ===========================================================================
 * SCSI Command Handlers
 * ===========================================================================
 */

static int iscsi_handle_inquiry(iscsi_target_t *target,
                                uint32_t lun_id,
                                uint8_t *data, size_t *data_len)
{
    (void)target;
    /* Standard INQUIRY response — 36 bytes minimum */
    uint8_t inq[36];
    memset(inq, 0, sizeof(inq));

    inq[0] = 0x00;  /* Peripheral qualifier + device type (disk) */
    inq[1] = 0x00;  /* Not removable */
    inq[2] = 0x05;  /* SPC-3 */
    inq[3] = 0x02;  /* Response data format */
    inq[4] = 31;    /* Additional length */

    /* Vendor/Product/Revision (T10) */
    memcpy(&inq[8],  "DYBER   ", 8);        /* Vendor (8 bytes) */
    memcpy(&inq[16], "QuantaVirt LUN  ", 16); /* Product (16 bytes) */
    memcpy(&inq[32], "1.0 ", 4);            /* Revision (4 bytes) */

    size_t len = sizeof(inq);
    if (len > *data_len)
        len = *data_len;

    memcpy(data, inq, len);
    *data_len = len;

    printf("[iSCSI] INQUIRY LUN %u: DYBER QuantaVirt LUN\n", lun_id);
    return SCSI_STATUS_GOOD;
}

static int iscsi_handle_read_capacity_10(iscsi_target_t *target,
                                         uint32_t lun_id,
                                         uint8_t *data, size_t *data_len)
{
    if (lun_id >= ISCSI_MAX_LUNS || !target->luns[lun_id].active)
        return SCSI_STATUS_CHECK_CONDITION;

    blk_backend_t *be = target->luns[lun_id].backend;
    uint64_t size = be->size;
    uint32_t sector_size = be->sector_size ? be->sector_size : BLK_SECTOR_SIZE;
    uint64_t total_sectors = size / sector_size;

    /* Cap at 0xFFFFFFFF for READ CAPACITY (10) */
    uint32_t last_lba = (total_sectors > 0xFFFFFFFF)
                        ? 0xFFFFFFFF
                        : (uint32_t)(total_sectors - 1);

    uint8_t cap[8];
    cap[0] = (uint8_t)(last_lba >> 24);
    cap[1] = (uint8_t)(last_lba >> 16);
    cap[2] = (uint8_t)(last_lba >> 8);
    cap[3] = (uint8_t)(last_lba);
    cap[4] = (uint8_t)(sector_size >> 24);
    cap[5] = (uint8_t)(sector_size >> 16);
    cap[6] = (uint8_t)(sector_size >> 8);
    cap[7] = (uint8_t)(sector_size);

    size_t len = sizeof(cap);
    if (len > *data_len)
        len = *data_len;
    memcpy(data, cap, len);
    *data_len = len;

    printf("[iSCSI] READ_CAPACITY_10 LUN %u: %u sectors, %u bytes/sec\n",
           lun_id, last_lba + 1, sector_size);
    return SCSI_STATUS_GOOD;
}

static int iscsi_handle_read_capacity_16(iscsi_target_t *target,
                                         uint32_t lun_id,
                                         uint8_t *data, size_t *data_len)
{
    if (lun_id >= ISCSI_MAX_LUNS || !target->luns[lun_id].active)
        return SCSI_STATUS_CHECK_CONDITION;

    blk_backend_t *be = target->luns[lun_id].backend;
    uint64_t size = be->size;
    uint32_t sector_size = be->sector_size ? be->sector_size : BLK_SECTOR_SIZE;
    uint64_t last_lba = (size / sector_size) - 1;

    uint8_t cap[32];
    memset(cap, 0, sizeof(cap));

    /* Last LBA (8 bytes) */
    cap[0] = (uint8_t)(last_lba >> 56);
    cap[1] = (uint8_t)(last_lba >> 48);
    cap[2] = (uint8_t)(last_lba >> 40);
    cap[3] = (uint8_t)(last_lba >> 32);
    cap[4] = (uint8_t)(last_lba >> 24);
    cap[5] = (uint8_t)(last_lba >> 16);
    cap[6] = (uint8_t)(last_lba >> 8);
    cap[7] = (uint8_t)(last_lba);

    /* Logical block length (4 bytes) */
    cap[8]  = (uint8_t)(sector_size >> 24);
    cap[9]  = (uint8_t)(sector_size >> 16);
    cap[10] = (uint8_t)(sector_size >> 8);
    cap[11] = (uint8_t)(sector_size);

    size_t len = sizeof(cap);
    if (len > *data_len)
        len = *data_len;
    memcpy(data, cap, len);
    *data_len = len;

    return SCSI_STATUS_GOOD;
}

static int iscsi_handle_mode_sense(uint8_t *data, size_t *data_len)
{
    /* Minimal MODE SENSE(6) response — no mode pages */
    uint8_t ms[4];
    memset(ms, 0, sizeof(ms));
    ms[0] = 3; /* Mode data length (excluding byte 0) */

    size_t len = sizeof(ms);
    if (len > *data_len)
        len = *data_len;
    memcpy(data, ms, len);
    *data_len = len;
    return SCSI_STATUS_GOOD;
}

static int iscsi_handle_report_luns(iscsi_target_t *target,
                                    uint8_t *data, size_t *data_len)
{
    /* Count active LUNs */
    uint32_t count = 0;
    for (uint32_t i = 0; i < ISCSI_MAX_LUNS; i++) {
        if (target->luns[i].active)
            count++;
    }

    /* LUN list: 8-byte header + 8 bytes per LUN */
    size_t need = 8 + count * 8;
    if (need > *data_len)
        need = *data_len;

    memset(data, 0, need);

    /* LUN list length (4 bytes, big-endian) */
    uint32_t list_len = count * 8;
    data[0] = (uint8_t)(list_len >> 24);
    data[1] = (uint8_t)(list_len >> 16);
    data[2] = (uint8_t)(list_len >> 8);
    data[3] = (uint8_t)(list_len);

    /* LUN entries */
    uint32_t idx = 0;
    for (uint32_t i = 0; i < ISCSI_MAX_LUNS && (8 + (idx + 1) * 8) <= need; i++) {
        if (target->luns[i].active) {
            uint8_t lun_bytes[8];
            iscsi_encode_lun(lun_bytes, i);
            memcpy(&data[8 + idx * 8], lun_bytes, 8);
            idx++;
        }
    }

    *data_len = need;
    return SCSI_STATUS_GOOD;
}

static int iscsi_handle_read(iscsi_target_t *target, uint32_t lun_id,
                             uint64_t lba, uint32_t transfer_len,
                             uint8_t *data, size_t *data_len)
{
    if (lun_id >= ISCSI_MAX_LUNS || !target->luns[lun_id].active)
        return SCSI_STATUS_CHECK_CONDITION;

    blk_backend_t *be = target->luns[lun_id].backend;
    uint32_t sector_size = be->sector_size ? be->sector_size : BLK_SECTOR_SIZE;
    uint64_t offset = lba * sector_size;
    size_t byte_len = (size_t)transfer_len * sector_size;

    if (byte_len > *data_len)
        byte_len = *data_len;

    ssize_t ret = -EIO;
    if (be->ops && be->ops->read)
        ret = be->ops->read(be, offset, data, byte_len);

    if (ret < 0) {
        printf("[iSCSI] READ error LUN %u LBA %lu: %zd\n",
               lun_id, (unsigned long)lba, ret);
        return SCSI_STATUS_CHECK_CONDITION;
    }

    *data_len = (size_t)ret;
    target->stats.bytes_read += (uint64_t)ret;
    return SCSI_STATUS_GOOD;
}

static int iscsi_handle_write(iscsi_target_t *target, uint32_t lun_id,
                              uint64_t lba, uint32_t transfer_len,
                              const uint8_t *data, size_t data_len)
{
    if (lun_id >= ISCSI_MAX_LUNS || !target->luns[lun_id].active)
        return SCSI_STATUS_CHECK_CONDITION;

    blk_backend_t *be = target->luns[lun_id].backend;
    uint32_t sector_size = be->sector_size ? be->sector_size : BLK_SECTOR_SIZE;
    uint64_t offset = lba * sector_size;
    size_t byte_len = (size_t)transfer_len * sector_size;

    if (byte_len > data_len)
        byte_len = data_len;

    ssize_t ret = -EIO;
    if (be->ops && be->ops->write)
        ret = be->ops->write(be, offset, data, byte_len);

    if (ret < 0) {
        printf("[iSCSI] WRITE error LUN %u LBA %lu: %zd\n",
               lun_id, (unsigned long)lba, ret);
        return SCSI_STATUS_CHECK_CONDITION;
    }

    target->stats.bytes_written += (uint64_t)ret;
    return SCSI_STATUS_GOOD;
}

/* ===========================================================================
 * SCSI Command Dispatch
 * ===========================================================================
 */

static int iscsi_process_scsi_cmd(iscsi_target_t *target,
                                  iscsi_session_t *sess,
                                  const iscsi_scsi_cmd_t *cmd,
                                  const uint8_t *write_data,
                                  size_t write_data_len,
                                  uint8_t *rsp_buf, size_t rsp_buf_size,
                                  size_t *rsp_len)
{
    if (!target || !sess || !cmd || !rsp_buf)
        return -EINVAL;

    uint32_t lun_id = iscsi_decode_lun(cmd->lun);
    uint8_t scsi_op = cmd->cdb[0];

    /* Prepare response data buffer */
    size_t max_data = rsp_buf_size - sizeof(iscsi_data_in_t);
    uint8_t *data_out = rsp_buf + sizeof(iscsi_data_in_t);
    size_t data_out_len = max_data;

    int scsi_status = SCSI_STATUS_GOOD;
    bool has_data = false;

    switch (scsi_op) {
    case SCSI_OP_TEST_UNIT_READY:
        if (lun_id >= ISCSI_MAX_LUNS || !target->luns[lun_id].active)
            scsi_status = SCSI_STATUS_CHECK_CONDITION;
        break;

    case SCSI_OP_INQUIRY:
        scsi_status = iscsi_handle_inquiry(target, lun_id,
                                           data_out, &data_out_len);
        has_data = (scsi_status == SCSI_STATUS_GOOD);
        break;

    case SCSI_OP_READ_CAPACITY_10:
        scsi_status = iscsi_handle_read_capacity_10(target, lun_id,
                                                    data_out, &data_out_len);
        has_data = (scsi_status == SCSI_STATUS_GOOD);
        break;

    case SCSI_OP_READ_CAPACITY_16:
        scsi_status = iscsi_handle_read_capacity_16(target, lun_id,
                                                    data_out, &data_out_len);
        has_data = (scsi_status == SCSI_STATUS_GOOD);
        break;

    case SCSI_OP_MODE_SENSE_6:
        scsi_status = iscsi_handle_mode_sense(data_out, &data_out_len);
        has_data = (scsi_status == SCSI_STATUS_GOOD);
        break;

    case SCSI_OP_REPORT_LUNS:
        scsi_status = iscsi_handle_report_luns(target, data_out, &data_out_len);
        has_data = (scsi_status == SCSI_STATUS_GOOD);
        break;

    case SCSI_OP_READ_10: {
        uint32_t lba = ((uint32_t)cmd->cdb[2] << 24) |
                       ((uint32_t)cmd->cdb[3] << 16) |
                       ((uint32_t)cmd->cdb[4] << 8)  |
                       ((uint32_t)cmd->cdb[5]);
        uint16_t xfer = ((uint16_t)cmd->cdb[7] << 8) | cmd->cdb[8];
        scsi_status = iscsi_handle_read(target, lun_id, lba, xfer,
                                        data_out, &data_out_len);
        has_data = (scsi_status == SCSI_STATUS_GOOD);
        break;
    }

    case SCSI_OP_READ_16: {
        uint64_t lba = ((uint64_t)cmd->cdb[2] << 56) |
                       ((uint64_t)cmd->cdb[3] << 48) |
                       ((uint64_t)cmd->cdb[4] << 40) |
                       ((uint64_t)cmd->cdb[5] << 32) |
                       ((uint64_t)cmd->cdb[6] << 24) |
                       ((uint64_t)cmd->cdb[7] << 16) |
                       ((uint64_t)cmd->cdb[8] << 8)  |
                       ((uint64_t)cmd->cdb[9]);
        uint32_t xfer = ((uint32_t)cmd->cdb[10] << 24) |
                        ((uint32_t)cmd->cdb[11] << 16) |
                        ((uint32_t)cmd->cdb[12] << 8)  |
                        ((uint32_t)cmd->cdb[13]);
        scsi_status = iscsi_handle_read(target, lun_id, lba, xfer,
                                        data_out, &data_out_len);
        has_data = (scsi_status == SCSI_STATUS_GOOD);
        break;
    }

    case SCSI_OP_WRITE_10: {
        uint32_t lba = ((uint32_t)cmd->cdb[2] << 24) |
                       ((uint32_t)cmd->cdb[3] << 16) |
                       ((uint32_t)cmd->cdb[4] << 8)  |
                       ((uint32_t)cmd->cdb[5]);
        uint16_t xfer = ((uint16_t)cmd->cdb[7] << 8) | cmd->cdb[8];
        scsi_status = iscsi_handle_write(target, lun_id, lba, xfer,
                                         write_data, write_data_len);
        break;
    }

    case SCSI_OP_WRITE_16: {
        uint64_t lba = ((uint64_t)cmd->cdb[2] << 56) |
                       ((uint64_t)cmd->cdb[3] << 48) |
                       ((uint64_t)cmd->cdb[4] << 40) |
                       ((uint64_t)cmd->cdb[5] << 32) |
                       ((uint64_t)cmd->cdb[6] << 24) |
                       ((uint64_t)cmd->cdb[7] << 16) |
                       ((uint64_t)cmd->cdb[8] << 8)  |
                       ((uint64_t)cmd->cdb[9]);
        uint32_t xfer = ((uint32_t)cmd->cdb[10] << 24) |
                        ((uint32_t)cmd->cdb[11] << 16) |
                        ((uint32_t)cmd->cdb[12] << 8)  |
                        ((uint32_t)cmd->cdb[13]);
        scsi_status = iscsi_handle_write(target, lun_id, lba, xfer,
                                         write_data, write_data_len);
        break;
    }

    default:
        printf("[iSCSI] Unsupported SCSI opcode 0x%02x on LUN %u\n",
               scsi_op, lun_id);
        scsi_status = SCSI_STATUS_CHECK_CONDITION;
        break;
    }

    target->stats.cmds_executed++;

    /* Build response: either Data-In + status, or SCSI Response */
    if (has_data && data_out_len > 0) {
        /* Data-In PDU with status piggy-backed */
        iscsi_data_in_t *din = (iscsi_data_in_t *)rsp_buf;
        memset(din, 0, sizeof(*din));
        din->opcode = ISCSI_OP_DATA_IN;
        din->flags = ISCSI_DATAIN_F_BIT | ISCSI_DATAIN_S_BIT;
        din->status = (uint8_t)scsi_status;
        iscsi_set_data_seg_len(din->data_segment_length, (uint32_t)data_out_len);
        memcpy(din->lun, cmd->lun, 8);
        din->init_task_tag = cmd->init_task_tag;
        din->stat_sn = sess->stat_sn++;
        din->exp_cmd_sn = sess->exp_cmd_sn;
        din->max_cmd_sn = sess->max_cmd_sn;
        din->data_sn = 0;
        din->buffer_offset = 0;

        uint32_t pad = (4 - (data_out_len % 4)) % 4;
        if (pad > 0)
            memset(data_out + data_out_len, 0, pad);
        *rsp_len = sizeof(iscsi_data_in_t) + data_out_len + pad;
    } else {
        /* SCSI Response PDU (no data) */
        iscsi_scsi_rsp_t *rsp = (iscsi_scsi_rsp_t *)rsp_buf;
        memset(rsp, 0, sizeof(*rsp));
        rsp->opcode = ISCSI_OP_SCSI_RSP;
        rsp->flags = 0x80; /* F bit */
        rsp->response = 0x00; /* Command completed at target */
        rsp->status = (uint8_t)scsi_status;
        rsp->init_task_tag = cmd->init_task_tag;
        rsp->stat_sn = sess->stat_sn++;
        rsp->exp_cmd_sn = sess->exp_cmd_sn;
        rsp->max_cmd_sn = sess->max_cmd_sn;
        *rsp_len = sizeof(iscsi_scsi_rsp_t);
    }

    return 0;
}

/* ===========================================================================
 * Task Management
 * ===========================================================================
 */

static int iscsi_process_task_mgmt(iscsi_target_t *target,
                                   iscsi_session_t *sess,
                                   const iscsi_bhs_t *req,
                                   uint8_t *rsp_buf, size_t *rsp_len)
{
    if (!target || !sess || !req || !rsp_buf)
        return -EINVAL;

    uint8_t function = req->flags & 0x7F;
    uint8_t response = 0; /* Function complete */

    switch (function) {
    case ISCSI_TM_ABORT_TASK:
        printf("[iSCSI] ABORT_TASK for ITT 0x%08x\n", req->init_task_tag);
        break;
    case ISCSI_TM_LUN_RESET: {
        uint32_t lun_id = iscsi_decode_lun(req->lun);
        printf("[iSCSI] LUN_RESET for LUN %u\n", lun_id);
        if (lun_id < ISCSI_MAX_LUNS && target->luns[lun_id].active) {
            blk_backend_t *be = target->luns[lun_id].backend;
            if (be->ops && be->ops->flush)
                be->ops->flush(be);
        }
        break;
    }
    default:
        printf("[iSCSI] Unsupported TMF %u\n", function);
        response = 5; /* Function not supported */
        break;
    }

    target->stats.task_mgmt_ops++;

    /* Build Task Management Response */
    iscsi_bhs_t *rsp = (iscsi_bhs_t *)rsp_buf;
    memset(rsp, 0, sizeof(*rsp));
    rsp->opcode = ISCSI_OP_TASK_MGT_RSP;
    rsp->flags = 0x80 | response;
    rsp->init_task_tag = req->init_task_tag;
    /* stat_sn, exp_cmd_sn, max_cmd_sn in opcode_specific */
    rsp->opcode_specific[0] = sess->stat_sn++;
    rsp->opcode_specific[1] = sess->exp_cmd_sn;
    rsp->opcode_specific[2] = sess->max_cmd_sn;

    *rsp_len = sizeof(iscsi_bhs_t);
    return 0;
}

/* ===========================================================================
 * NOP-In (keepalive response)
 * ===========================================================================
 */

static int iscsi_process_nop_out(iscsi_session_t *sess,
                                 const iscsi_nop_t *req,
                                 uint8_t *rsp_buf, size_t *rsp_len)
{
    if (!sess || !req || !rsp_buf)
        return -EINVAL;

    iscsi_nop_t *rsp = (iscsi_nop_t *)rsp_buf;
    memset(rsp, 0, sizeof(*rsp));
    rsp->opcode = ISCSI_OP_NOP_IN;
    rsp->flags = 0x80;
    rsp->init_task_tag = req->init_task_tag;
    rsp->target_transfer_tag = 0xFFFFFFFF;
    rsp->stat_or_cmd_sn = sess->stat_sn++;
    rsp->exp_sn = sess->exp_cmd_sn;
    rsp->max_sn = sess->max_cmd_sn;

    *rsp_len = sizeof(iscsi_nop_t);
    return 0;
}

/* ===========================================================================
 * Logout
 * ===========================================================================
 */

static int iscsi_process_logout(iscsi_session_t *sess,
                                const iscsi_bhs_t *req,
                                uint8_t *rsp_buf, size_t *rsp_len)
{
    if (!sess || !req || !rsp_buf)
        return -EINVAL;

    printf("[iSCSI] Logout request TSIH=%u\n", sess->tsih);

    iscsi_bhs_t *rsp = (iscsi_bhs_t *)rsp_buf;
    memset(rsp, 0, sizeof(*rsp));
    rsp->opcode = ISCSI_OP_LOGOUT_RSP;
    rsp->flags = 0x80;
    rsp->init_task_tag = req->init_task_tag;
    rsp->opcode_specific[0] = sess->stat_sn++;
    rsp->opcode_specific[1] = sess->exp_cmd_sn;
    rsp->opcode_specific[2] = sess->max_cmd_sn;

    *rsp_len = sizeof(iscsi_bhs_t);
    return 0;
}

/* ===========================================================================
 * PDU Dispatch
 * ===========================================================================
 */

/**
 * Process a received iSCSI PDU.
 * @param target     Target instance
 * @param sess       Session for this connection
 * @param pdu        Incoming PDU (header + data)
 * @param pdu_len    Length of incoming PDU
 * @param rsp_buf    Buffer for response PDU
 * @param rsp_buf_sz Size of response buffer
 * @param rsp_len    Output: actual response length
 * @return 0 on success, -errno on error, 1 on logout
 */
int iscsi_target_process_pdu(iscsi_target_t *target,
                             iscsi_session_t *sess,
                             const uint8_t *pdu, size_t pdu_len,
                             uint8_t *rsp_buf, size_t rsp_buf_sz,
                             size_t *rsp_len)
{
    if (!target || !sess || !pdu || pdu_len < ISCSI_HEADER_LEN)
        return -EINVAL;

    uint8_t opcode = pdu[0] & 0x3F; /* Mask immediate + opcode bits */

    switch (opcode) {
    case ISCSI_OP_LOGIN_REQ:
        return iscsi_process_login(target, sess,
                                   (const iscsi_login_req_t *)pdu,
                                   rsp_buf, rsp_buf_sz, rsp_len);

    case ISCSI_OP_SCSI_CMD: {
        const iscsi_scsi_cmd_t *cmd = (const iscsi_scsi_cmd_t *)pdu;
        uint32_t data_seg = iscsi_get_data_seg_len(cmd->data_segment_length);
        const uint8_t *write_data = NULL;
        size_t write_len = 0;
        if (data_seg > 0 && pdu_len > sizeof(iscsi_scsi_cmd_t)) {
            write_data = pdu + sizeof(iscsi_scsi_cmd_t);
            write_len = data_seg;
        }
        sess->exp_cmd_sn++;
        return iscsi_process_scsi_cmd(target, sess, cmd,
                                      write_data, write_len,
                                      rsp_buf, rsp_buf_sz, rsp_len);
    }

    case ISCSI_OP_TASK_MGT_REQ:
        return iscsi_process_task_mgmt(target, sess,
                                       (const iscsi_bhs_t *)pdu,
                                       rsp_buf, rsp_len);

    case ISCSI_OP_NOP_OUT:
        return iscsi_process_nop_out(sess, (const iscsi_nop_t *)pdu,
                                     rsp_buf, rsp_len);

    case ISCSI_OP_LOGOUT_REQ: {
        int ret = iscsi_process_logout(sess, (const iscsi_bhs_t *)pdu,
                                       rsp_buf, rsp_len);
        if (ret == 0)
            return 1; /* Signal logout to caller */
        return ret;
    }

    case ISCSI_OP_DATA_OUT:
        /* Data-Out for solicited writes — handled inline with SCSI_CMD */
        printf("[iSCSI] Received standalone DATA_OUT (not yet queued)\n");
        *rsp_len = 0;
        return 0;

    default:
        printf("[iSCSI] Unknown opcode 0x%02x\n", opcode);
        return -ENOTSUP;
    }
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

iscsi_target_t *iscsi_target_create(const char *listen_addr, uint16_t port,
                                    const char *iqn)
{
    if (!iqn || strlen(iqn) >= ISCSI_MAX_IQN_LEN)
        return NULL;

    iscsi_target_t *target = calloc(1, sizeof(iscsi_target_t));
    if (!target)
        return NULL;

    if (listen_addr)
        snprintf(target->listen_addr, sizeof(target->listen_addr),
                 "%s", listen_addr);
    else
        snprintf(target->listen_addr, sizeof(target->listen_addr),
                 "0.0.0.0");

    target->port = (port != 0) ? port : ISCSI_DEFAULT_PORT;
    snprintf(target->iqn, sizeof(target->iqn), "%s", iqn);
    target->listen_fd = -1;
    target->next_tsih = 0;

    printf("[iSCSI] Target created: %s on %s:%u\n",
           target->iqn, target->listen_addr, target->port);
    return target;
}

int iscsi_target_add_lun(iscsi_target_t *target, uint32_t lun_id,
                         blk_backend_t *backend)
{
    if (!target || !backend)
        return -EINVAL;
    if (lun_id >= ISCSI_MAX_LUNS)
        return -EINVAL;
    if (target->luns[lun_id].active)
        return -EEXIST;

    target->luns[lun_id].lun_id  = lun_id;
    target->luns[lun_id].backend = backend;
    target->luns[lun_id].active  = true;
    target->lun_count++;

    blk_backend_ref(backend);

    printf("[iSCSI] LUN %u added: size=%lu bytes\n",
           lun_id, (unsigned long)backend->size);
    return 0;
}

int iscsi_target_remove_lun(iscsi_target_t *target, uint32_t lun_id)
{
    if (!target)
        return -EINVAL;
    if (lun_id >= ISCSI_MAX_LUNS)
        return -EINVAL;
    if (!target->luns[lun_id].active)
        return -ENOENT;

    blk_backend_unref(target->luns[lun_id].backend);
    target->luns[lun_id].backend = NULL;
    target->luns[lun_id].active  = false;
    target->lun_count--;

    printf("[iSCSI] LUN %u removed\n", lun_id);
    return 0;
}

int iscsi_target_start(iscsi_target_t *target)
{
    if (!target)
        return -EINVAL;
    if (target->running)
        return -EALREADY;

    /*
     * In a full implementation this would:
     *   1. Create a TCP socket
     *   2. Bind to listen_addr:port
     *   3. Listen for connections
     *   4. Spawn accept loop (epoll / event-driven)
     *
     * For now we just mark the target as running.
     * The actual TCP accept/read/write is handled by the host
     * networking layer which calls iscsi_target_process_pdu().
     */
    target->running = true;
    printf("[iSCSI] Target started: %s on %s:%u (%u LUNs)\n",
           target->iqn, target->listen_addr, target->port,
           target->lun_count);
    return 0;
}

int iscsi_target_stop(iscsi_target_t *target)
{
    if (!target)
        return -EINVAL;
    if (!target->running)
        return -EALREADY;

    /* Close all active sessions */
    for (int i = 0; i < ISCSI_MAX_SESSIONS; i++) {
        if (target->sessions[i].active)
            iscsi_close_session(target, &target->sessions[i]);
    }

    target->running = false;
    printf("[iSCSI] Target stopped: %s\n", target->iqn);
    return 0;
}

void iscsi_target_destroy(iscsi_target_t *target)
{
    if (!target)
        return;

    if (target->running)
        iscsi_target_stop(target);

    /* Release all LUN backends */
    for (uint32_t i = 0; i < ISCSI_MAX_LUNS; i++) {
        if (target->luns[i].active) {
            blk_backend_unref(target->luns[i].backend);
            target->luns[i].active = false;
        }
    }

    printf("[iSCSI] Target destroyed: %s\n", target->iqn);
    free(target);
}

int iscsi_target_stats(iscsi_target_t *target, iscsi_target_stats_t *stats)
{
    if (!target || !stats)
        return -EINVAL;

    /* Count active connections/sessions */
    uint32_t active_conn = 0;
    uint32_t active_sess = 0;
    for (int i = 0; i < ISCSI_MAX_SESSIONS; i++) {
        if (target->sessions[i].active) {
            active_sess++;
            if (target->sessions[i].conn_fd >= 0)
                active_conn++;
        }
    }

    *stats = target->stats;
    stats->connections_active = active_conn;
    stats->sessions_active   = active_sess;
    return 0;
}
