/* ===========================================================================
 * QuantaVirt Hypervisor - NVMe over Fabrics Protocol Definitions
 * File: devices/storage/nvmeof/nvmeof_proto.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * NVMe-oF protocol structures and constants per NVMe/TCP Transport
 * Specification 1.0a (TP8000).
 * ===========================================================================
 */

#ifndef QUANTAVIRT_NVMEOF_PROTO_H
#define QUANTAVIRT_NVMEOF_PROTO_H

#include <quantavirt/types.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define NVMEOF_TCP_PORT           4420
#define NVMEOF_MAX_NQN_LEN       223
#define NVMEOF_MAX_NAMESPACES     128
#define NVMEOF_MAX_QUEUES         64
#define NVMEOF_MAX_QUEUE_DEPTH    128
#define NVMEOF_ADMIN_QID          0

/* NVMe-oF transport types */
typedef enum nvmeof_transport_type {
    NVMEOF_TRTYPE_RDMA = 1,
    NVMEOF_TRTYPE_TCP  = 3,
} nvmeof_transport_type_t;

/* NVMe/TCP PDU types (per TP8000 section 3) */
#define NVME_TCP_PDU_IC_REQ       0x00  /* Initialize Connection Request */
#define NVME_TCP_PDU_IC_RESP      0x01  /* Initialize Connection Response */
#define NVME_TCP_PDU_H2C_TERM     0x02  /* Host to Controller Terminate */
#define NVME_TCP_PDU_C2H_TERM     0x03  /* Controller to Host Terminate */
#define NVME_TCP_PDU_CMD          0x04  /* Command Capsule */
#define NVME_TCP_PDU_RSP          0x05  /* Response Capsule */
#define NVME_TCP_PDU_H2C_DATA     0x06  /* Host to Controller Data */
#define NVME_TCP_PDU_C2H_DATA     0x07  /* Controller to Host Data */
#define NVME_TCP_PDU_R2T          0x09  /* Ready to Transfer */

/* NVMe admin opcodes */
#define NVME_ADMIN_OP_DELETE_SQ    0x00
#define NVME_ADMIN_OP_CREATE_SQ    0x01
#define NVME_ADMIN_OP_GET_LOG      0x02
#define NVME_ADMIN_OP_DELETE_CQ    0x04
#define NVME_ADMIN_OP_CREATE_CQ    0x05
#define NVME_ADMIN_OP_IDENTIFY     0x06
#define NVME_ADMIN_OP_ABORT        0x08
#define NVME_ADMIN_OP_SET_FEATURES 0x09
#define NVME_ADMIN_OP_GET_FEATURES 0x0A
#define NVME_ADMIN_OP_ASYNC_EVENT  0x0C
#define NVME_ADMIN_OP_KEEP_ALIVE   0x18

/* NVMe I/O opcodes */
#define NVME_IO_OP_FLUSH           0x00
#define NVME_IO_OP_WRITE           0x01
#define NVME_IO_OP_READ            0x02

/* NVMe Fabric opcodes (in admin opcode space) */
#define NVME_FABRICS_OP            0x7F
#define NVME_FCTYPE_CONNECT        0x01
#define NVME_FCTYPE_PROP_SET       0x00
#define NVME_FCTYPE_PROP_GET       0x04

/* Identify CNS values */
#define NVME_ID_CNS_NS             0x00  /* Identify Namespace */
#define NVME_ID_CNS_CTRL           0x01  /* Identify Controller */
#define NVME_ID_CNS_ACTIVE_NSLIST  0x02  /* Active NS list */

/* NVMe status codes */
#define NVME_SC_SUCCESS            0x0000
#define NVME_SC_INVALID_OPCODE     0x0001
#define NVME_SC_INVALID_FIELD      0x0002
#define NVME_SC_DATA_XFER_ERROR    0x0004
#define NVME_SC_INTERNAL_ERROR     0x0006
#define NVME_SC_INVALID_NS         0x000B
#define NVME_SC_CONNECT_INVALID    0x0180

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* NVMe/TCP Common Header (CH) — 8 bytes */
typedef struct nvme_tcp_hdr {
    uint8_t  type;             /* PDU type */
    uint8_t  flags;            /* HDGST | DDGST flags */
    uint8_t  hlen;             /* Header length (including CH) */
    uint8_t  pdo;              /* PDU Data Offset */
    uint32_t plen;             /* PDU length (total including CH) */
} __attribute__((packed)) nvme_tcp_hdr_t;

/* Initialize Connection Request */
typedef struct nvme_tcp_ic_req {
    nvme_tcp_hdr_t hdr;
    uint16_t pfv;              /* PDU format version */
    uint8_t  hpda;             /* Host PDU Data Alignment (0's based, x4) */
    uint8_t  dgst;             /* Header/Data digest enable */
    uint32_t maxr2t;           /* Maximum R2Ts outstanding */
    uint8_t  rsvd[112];
} __attribute__((packed)) nvme_tcp_ic_req_t;

/* Initialize Connection Response */
typedef struct nvme_tcp_ic_resp {
    nvme_tcp_hdr_t hdr;
    uint16_t pfv;
    uint8_t  cpda;             /* Controller PDU Data Alignment */
    uint8_t  dgst;             /* Digest negotiation result */
    uint32_t maxh2cdata;       /* Max H2C Data PDU data length */
    uint8_t  rsvd[112];
} __attribute__((packed)) nvme_tcp_ic_resp_t;

/* NVMe Submission Queue Entry (SQE) — 64 bytes */
typedef struct nvme_cmd {
    uint8_t  opcode;
    uint8_t  flags;
    uint16_t cid;              /* Command ID */
    uint32_t nsid;             /* Namespace ID */
    uint64_t rsvd1;
    uint64_t mptr;             /* Metadata pointer */
    uint64_t dptr[2];          /* Data pointer (PRP or SGL) */
    uint32_t cdw10;
    uint32_t cdw11;
    uint32_t cdw12;
    uint32_t cdw13;
    uint32_t cdw14;
    uint32_t cdw15;
} __attribute__((packed)) nvme_cmd_t;

/* NVMe Completion Queue Entry (CQE) — 16 bytes */
typedef struct nvme_cqe {
    uint32_t result;           /* Command-specific result */
    uint32_t rsvd;
    uint16_t sq_head;          /* SQ head pointer */
    uint16_t sq_id;            /* SQ identifier */
    uint16_t cid;              /* Command ID */
    uint16_t status;           /* Status field (P | SC | SCT | CRD | M | DNR) */
} __attribute__((packed)) nvme_cqe_t;

/* Fabrics Connect command data (in-capsule) */
typedef struct nvme_fabrics_connect_data {
    uint8_t  hostid[16];       /* Host identifier */
    uint16_t cntlid;           /* Controller ID */
    uint8_t  rsvd[238];
    char     subnqn[NVMEOF_MAX_NQN_LEN + 1]; /* Subsystem NQN */
    char     hostnqn[NVMEOF_MAX_NQN_LEN + 1]; /* Host NQN */
    uint8_t  rsvd2[256];
} __attribute__((packed)) nvme_fabrics_connect_data_t;

/* NVMe/TCP Command Capsule PDU */
typedef struct nvme_tcp_cmd_pdu {
    nvme_tcp_hdr_t hdr;
    nvme_cmd_t     cmd;
} __attribute__((packed)) nvme_tcp_cmd_pdu_t;

/* NVMe/TCP Response Capsule PDU */
typedef struct nvme_tcp_rsp_pdu {
    nvme_tcp_hdr_t hdr;
    nvme_cqe_t     cqe;
} __attribute__((packed)) nvme_tcp_rsp_pdu_t;

/* NVMe/TCP C2H Data PDU */
typedef struct nvme_tcp_c2h_data {
    nvme_tcp_hdr_t hdr;
    uint16_t cid;              /* Command ID this data is for */
    uint16_t ttag;             /* Transfer tag */
    uint32_t data_offset;      /* Data offset in the command buffer */
    uint32_t data_length;      /* Data length */
    uint8_t  rsvd[4];
} __attribute__((packed)) nvme_tcp_c2h_data_t;

/* NVMe/TCP H2C Data PDU */
typedef struct nvme_tcp_h2c_data {
    nvme_tcp_hdr_t hdr;
    uint16_t cid;
    uint16_t ttag;
    uint32_t data_offset;
    uint32_t data_length;
    uint8_t  rsvd[4];
} __attribute__((packed)) nvme_tcp_h2c_data_t;

/* NVMe/TCP R2T PDU */
typedef struct nvme_tcp_r2t {
    nvme_tcp_hdr_t hdr;
    uint16_t cid;
    uint16_t ttag;
    uint32_t r2t_offset;       /* Data offset for transfer */
    uint32_t r2t_length;       /* Data length for transfer */
    uint8_t  rsvd[4];
} __attribute__((packed)) nvme_tcp_r2t_t;

#endif /* QUANTAVIRT_NVMEOF_PROTO_H */
