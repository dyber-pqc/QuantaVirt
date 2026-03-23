/* ===========================================================================
 * QuantaVirt Hypervisor - iSCSI Protocol Definitions
 * File: devices/storage/iscsi/iscsi_proto.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * iSCSI protocol structures and constants per RFC 7143.
 * Used by the iSCSI target to serve block storage to remote initiators.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_ISCSI_PROTO_H
#define QUANTAVIRT_ISCSI_PROTO_H

#include <quantavirt/types.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define ISCSI_DEFAULT_PORT       3260
#define ISCSI_MAX_BURST_LENGTH   (16 * 1024 * 1024)  /* 16 MB */
#define ISCSI_MAX_RECV_SEGMENT   (256 * 1024)         /* 256 KB */
#define ISCSI_FIRST_BURST_LENGTH (64 * 1024)          /* 64 KB */
#define ISCSI_MAX_CONNECTIONS    64
#define ISCSI_MAX_IQN_LEN       224
#define ISCSI_HEADER_LEN        48
#define ISCSI_DIGEST_LEN        4                     /* CRC32C */

/* PDU Opcodes — Initiator (I-bit = 0x00) */
#define ISCSI_OP_NOP_OUT         0x00
#define ISCSI_OP_SCSI_CMD        0x01
#define ISCSI_OP_TASK_MGT_REQ    0x02
#define ISCSI_OP_LOGIN_REQ       0x03
#define ISCSI_OP_TEXT_REQ        0x04
#define ISCSI_OP_DATA_OUT        0x05
#define ISCSI_OP_LOGOUT_REQ      0x06

/* PDU Opcodes — Target (I-bit = 0x20) */
#define ISCSI_OP_NOP_IN          0x20
#define ISCSI_OP_SCSI_RSP        0x21
#define ISCSI_OP_TASK_MGT_RSP    0x22
#define ISCSI_OP_LOGIN_RSP       0x23
#define ISCSI_OP_TEXT_RSP        0x24
#define ISCSI_OP_DATA_IN         0x25
#define ISCSI_OP_LOGOUT_RSP      0x26
#define ISCSI_OP_R2T             0x31
#define ISCSI_OP_ASYNC           0x32
#define ISCSI_OP_REJECT          0x3F

/* Login stage codes */
#define ISCSI_STAGE_SECURITY     0
#define ISCSI_STAGE_OPERATIONAL  1
#define ISCSI_STAGE_FULL_FEATURE 3

/* Task management function codes */
#define ISCSI_TM_ABORT_TASK      1
#define ISCSI_TM_ABORT_TASK_SET  2
#define ISCSI_TM_CLEAR_ACA       3
#define ISCSI_TM_CLEAR_TASK_SET  4
#define ISCSI_TM_LUN_RESET       5
#define ISCSI_TM_TARGET_WARM_RST 6
#define ISCSI_TM_TARGET_COLD_RST 7

/* SCSI opcodes used by iSCSI */
#define SCSI_OP_TEST_UNIT_READY  0x00
#define SCSI_OP_INQUIRY          0x12
#define SCSI_OP_MODE_SENSE_6     0x1A
#define SCSI_OP_READ_CAPACITY_10 0x25
#define SCSI_OP_READ_10          0x28
#define SCSI_OP_WRITE_10         0x2A
#define SCSI_OP_READ_16          0x88
#define SCSI_OP_WRITE_16         0x8A
#define SCSI_OP_READ_CAPACITY_16 0x9E
#define SCSI_OP_REPORT_LUNS      0xA0

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* Basic Header Segment (BHS) — 48 bytes per RFC 7143 */
typedef struct iscsi_bhs {
    uint8_t  opcode;           /* Opcode with I/F bits */
    uint8_t  flags;            /* Opcode-specific flags */
    uint8_t  rsvd1[2];        /* Reserved / opcode-specific */
    uint8_t  ahs_length;       /* Total AHS length (x4 bytes) */
    uint8_t  data_segment_length[3]; /* Data segment length */
    uint8_t  lun[8];           /* Logical Unit Number */
    uint32_t init_task_tag;    /* Initiator Task Tag */
    uint32_t opcode_specific[7]; /* Opcode-specific fields */
} __attribute__((packed)) iscsi_bhs_t;

/* Login request */
typedef struct iscsi_login_req {
    uint8_t  opcode;           /* 0x03 */
    uint8_t  flags;            /* T|C|CSG|NSG */
    uint8_t  version_max;
    uint8_t  version_min;
    uint8_t  ahs_length;
    uint8_t  data_segment_length[3];
    uint8_t  isid[6];          /* Initiator Session ID */
    uint16_t tsih;             /* Target Session Handle */
    uint32_t init_task_tag;
    uint16_t cid;              /* Connection ID */
    uint16_t rsvd;
    uint32_t cmd_sn;
    uint32_t exp_stat_sn;
    uint8_t  rsvd2[16];
} __attribute__((packed)) iscsi_login_req_t;

/* Login response */
typedef struct iscsi_login_rsp {
    uint8_t  opcode;           /* 0x23 */
    uint8_t  flags;            /* T|C|CSG|NSG */
    uint8_t  version_max;
    uint8_t  version_active;
    uint8_t  ahs_length;
    uint8_t  data_segment_length[3];
    uint8_t  isid[6];
    uint16_t tsih;
    uint32_t init_task_tag;
    uint32_t rsvd;
    uint32_t stat_sn;
    uint32_t exp_cmd_sn;
    uint32_t max_cmd_sn;
    uint8_t  status_class;
    uint8_t  status_detail;
    uint8_t  rsvd2[10];
} __attribute__((packed)) iscsi_login_rsp_t;

/* SCSI Command PDU */
typedef struct iscsi_scsi_cmd {
    uint8_t  opcode;           /* 0x01 */
    uint8_t  flags;            /* F|R|W|ATTR */
    uint16_t rsvd;
    uint8_t  ahs_length;
    uint8_t  data_segment_length[3];
    uint8_t  lun[8];
    uint32_t init_task_tag;
    uint32_t expected_data_length;
    uint32_t cmd_sn;
    uint32_t exp_stat_sn;
    uint8_t  cdb[16];          /* SCSI CDB */
} __attribute__((packed)) iscsi_scsi_cmd_t;

/* SCSI Response PDU */
typedef struct iscsi_scsi_rsp {
    uint8_t  opcode;           /* 0x21 */
    uint8_t  flags;
    uint8_t  response;
    uint8_t  status;
    uint8_t  ahs_length;
    uint8_t  data_segment_length[3];
    uint8_t  rsvd[8];
    uint32_t init_task_tag;
    uint32_t snack_tag;
    uint32_t stat_sn;
    uint32_t exp_cmd_sn;
    uint32_t max_cmd_sn;
    uint32_t exp_data_sn;
    uint32_t bidi_residual_count;
    uint32_t residual_count;
} __attribute__((packed)) iscsi_scsi_rsp_t;

/* Data-In PDU (target → initiator) */
typedef struct iscsi_data_in {
    uint8_t  opcode;           /* 0x25 */
    uint8_t  flags;            /* F|A|O|U|S */
    uint8_t  rsvd;
    uint8_t  status;           /* SCSI status (if S bit) */
    uint8_t  ahs_length;
    uint8_t  data_segment_length[3];
    uint8_t  lun[8];
    uint32_t init_task_tag;
    uint32_t target_transfer_tag;
    uint32_t stat_sn;
    uint32_t exp_cmd_sn;
    uint32_t max_cmd_sn;
    uint32_t data_sn;
    uint32_t buffer_offset;
    uint32_t residual_count;
} __attribute__((packed)) iscsi_data_in_t;

/* Data-Out PDU (initiator → target) */
typedef struct iscsi_data_out {
    uint8_t  opcode;           /* 0x05 */
    uint8_t  flags;
    uint8_t  rsvd[2];
    uint8_t  ahs_length;
    uint8_t  data_segment_length[3];
    uint8_t  lun[8];
    uint32_t init_task_tag;
    uint32_t target_transfer_tag;
    uint32_t rsvd2;
    uint32_t exp_stat_sn;
    uint32_t rsvd3;
    uint32_t data_sn;
    uint32_t buffer_offset;
    uint32_t rsvd4;
} __attribute__((packed)) iscsi_data_out_t;

/* NOP-Out / NOP-In */
typedef struct iscsi_nop {
    uint8_t  opcode;           /* 0x00 / 0x20 */
    uint8_t  flags;
    uint8_t  rsvd[2];
    uint8_t  ahs_length;
    uint8_t  data_segment_length[3];
    uint8_t  lun[8];
    uint32_t init_task_tag;
    uint32_t target_transfer_tag;
    uint32_t stat_or_cmd_sn;
    uint32_t exp_sn;
    uint32_t max_sn;
    uint8_t  rsvd2[12];
} __attribute__((packed)) iscsi_nop_t;

/* ===========================================================================
 * CRC32C digest helper (declaration only — implemented in iscsi_target.c)
 * ===========================================================================
 */

uint32_t iscsi_crc32c(const void *data, size_t len);

#endif /* QUANTAVIRT_ISCSI_PROTO_H */
