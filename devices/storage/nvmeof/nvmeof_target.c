/* ===========================================================================
 * QuantaVirt Hypervisor - NVMe over Fabrics Target Implementation
 * File: devices/storage/nvmeof/nvmeof_target.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * NVMe-oF/TCP target that serves block backends as NVMe namespaces to
 * remote hosts.
 *
 * Protocol flow:
 *   1. TCP accept on port 4420
 *   2. IC_REQ / IC_RESP — initialize NVMe/TCP connection
 *   3. Fabrics Connect — bind host to subsystem controller
 *   4. Admin commands: Identify, Get Log Page, Set/Get Features
 *   5. I/O commands: Read, Write, Flush
 *   6. Disconnect / connection teardown
 *
 * Transport: NVMe/TCP per TP8000 specification.
 * ===========================================================================
 */

#include "nvmeof_target.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define NVMEOF_CTRL_MODEL    "QuantaVirt NVMe-oF"
#define NVMEOF_CTRL_SERIAL   "QVNVMEOF0001"
#define NVMEOF_CTRL_FIRMWARE "1.0.0"
#define NVMEOF_CTRL_VENDOR   0xDEBE   /* Dyber vendor ID */

/* Identify Controller data size */
#define NVME_IDENTIFY_DATA_SIZE 4096

/* Maximum in-capsule data for IC negotiation */
#define NVME_TCP_MAX_INCAPSULE  (16 * 1024)

/* ===========================================================================
 * Internal Data Structures
 * ===========================================================================
 */

/* Namespace entry */
typedef struct nvmeof_namespace {
    uint32_t       nsid;
    blk_backend_t *backend;
    bool           active;
    uint8_t        nguid[16];   /* Namespace GUID */
} nvmeof_namespace_t;

/* Per-connection state */
typedef struct nvmeof_connection {
    int      conn_fd;
    uint16_t qid;              /* Queue ID (0 = admin) */
    bool     active;
    bool     connected;        /* Past Fabrics Connect */

    /* NVMe/TCP negotiated parameters */
    bool     hdgst_enable;     /* Header digest */
    bool     ddgst_enable;     /* Data digest */
    uint32_t maxh2cdata;       /* Max host-to-controller data */

    /* Controller state for this connection */
    uint16_t cntlid;
    uint16_t sq_head;
    char     hostnqn[NVMEOF_MAX_NQN_LEN + 1];
} nvmeof_connection_t;

/* NVMe subsystem */
struct nvmeof_subsystem {
    char nqn[NVMEOF_MAX_NQN_LEN + 1];
    nvmeof_namespace_t namespaces[NVMEOF_MAX_NAMESPACES];
    uint32_t ns_count;
};

/* NVMe-oF target instance */
struct nvmeof_target {
    /* Configuration */
    nvmeof_transport_type_t transport;
    char     listen_addr[64];
    uint16_t port;
    char     nqn[NVMEOF_MAX_NQN_LEN + 1];

    /* Listener */
    int      listen_fd;
    bool     running;

    /* Subsystem (single subsystem per target for now) */
    nvmeof_subsystem_t subsys;

    /* Connections */
    nvmeof_connection_t connections[NVMEOF_MAX_CONNECTIONS];
    uint16_t next_cntlid;

    /* Statistics */
    nvmeof_target_stats_t stats;
};

/* ===========================================================================
 * Helper: find namespace by NSID
 * ===========================================================================
 */

static nvmeof_namespace_t *nvmeof_find_ns(nvmeof_target_t *target,
                                           uint32_t nsid)
{
    if (nsid == 0 || nsid > NVMEOF_MAX_NAMESPACES)
        return NULL;
    nvmeof_namespace_t *ns = &target->subsys.namespaces[nsid - 1];
    return ns->active ? ns : NULL;
}

/* ===========================================================================
 * Helper: allocate connection slot
 * ===========================================================================
 */

static nvmeof_connection_t *nvmeof_alloc_conn(nvmeof_target_t *target)
{
    for (int i = 0; i < NVMEOF_MAX_CONNECTIONS; i++) {
        if (!target->connections[i].active) {
            nvmeof_connection_t *conn = &target->connections[i];
            memset(conn, 0, sizeof(*conn));
            conn->active = true;
            conn->conn_fd = -1;
            conn->cntlid = ++target->next_cntlid;
            conn->maxh2cdata = NVME_TCP_MAX_INCAPSULE;
            return conn;
        }
    }
    return NULL;
}

static void nvmeof_close_conn(nvmeof_connection_t *conn)
{
    if (!conn || !conn->active)
        return;
    conn->active = false;
    conn->connected = false;
    conn->conn_fd = -1;
}

/* ===========================================================================
 * IC (Initialize Connection) Processing
 * ===========================================================================
 */

static int nvmeof_process_ic_req(nvmeof_connection_t *conn,
                                 const nvme_tcp_ic_req_t *req,
                                 uint8_t *rsp_buf, size_t *rsp_len)
{
    if (!conn || !req || !rsp_buf)
        return -EINVAL;

    /* Validate PDU format version */
    if (req->pfv != 0) {
        printf("[NVMe-oF] IC_REQ: unsupported PFV %u\n", req->pfv);
        return -ENOTSUP;
    }

    /* Negotiate digests */
    conn->hdgst_enable = (req->dgst & 0x01) != 0;
    conn->ddgst_enable = (req->dgst & 0x02) != 0;

    nvme_tcp_ic_resp_t *rsp = (nvme_tcp_ic_resp_t *)rsp_buf;
    memset(rsp, 0, sizeof(*rsp));
    rsp->hdr.type = NVME_TCP_PDU_IC_RESP;
    rsp->hdr.hlen = (uint8_t)sizeof(*rsp);
    rsp->hdr.plen = (uint32_t)sizeof(*rsp);
    rsp->pfv = 0;
    rsp->cpda = 0;
    rsp->dgst = req->dgst; /* Accept requested digest settings */
    rsp->maxh2cdata = conn->maxh2cdata;

    *rsp_len = sizeof(*rsp);
    printf("[NVMe-oF] IC established: HDGST=%d, DDGST=%d\n",
           conn->hdgst_enable, conn->ddgst_enable);
    return 0;
}

/* ===========================================================================
 * Fabrics Connect Command
 * ===========================================================================
 */

static int nvmeof_process_connect(nvmeof_target_t *target,
                                  nvmeof_connection_t *conn,
                                  const nvme_cmd_t *cmd,
                                  const uint8_t *data, size_t data_len,
                                  nvme_cqe_t *cqe)
{
    (void)data_len;

    if (!target || !conn || !cmd || !cqe)
        return -EINVAL;

    uint16_t qid = (uint16_t)(cmd->cdw10 & 0xFFFF);
    uint16_t sqsize = (uint16_t)((cmd->cdw10 >> 16) & 0xFFFF);

    conn->qid = qid;
    (void)sqsize; /* Queue size recorded but not enforced here */

    /* Parse connect data if provided */
    if (data && data_len >= sizeof(nvme_fabrics_connect_data_t)) {
        const nvme_fabrics_connect_data_t *cd =
            (const nvme_fabrics_connect_data_t *)data;

        /* Validate subsystem NQN */
        if (strncmp(cd->subnqn, target->subsys.nqn,
                    NVMEOF_MAX_NQN_LEN) != 0) {
            printf("[NVMe-oF] Connect: NQN mismatch '%s' != '%s'\n",
                   cd->subnqn, target->subsys.nqn);
            cqe->status = NVME_SC_CONNECT_INVALID << 1;
            target->stats.connect_failures++;
            return 0;
        }

        snprintf(conn->hostnqn, sizeof(conn->hostnqn), "%s", cd->hostnqn);
    }

    conn->connected = true;
    target->stats.connect_requests++;

    /* Build successful completion */
    cqe->result = conn->cntlid; /* Return controller ID */
    cqe->status = NVME_SC_SUCCESS << 1;
    cqe->cid = cmd->cid;

    printf("[NVMe-oF] Connect: QID=%u, CNTLID=%u, host=%s\n",
           qid, conn->cntlid, conn->hostnqn);
    return 0;
}

/* ===========================================================================
 * Fabrics Property Get/Set
 * ===========================================================================
 */

static int nvmeof_process_prop_get(const nvme_cmd_t *cmd, nvme_cqe_t *cqe)
{
    uint32_t offset = cmd->cdw11;

    switch (offset) {
    case 0x00: /* CAP — Controller Capabilities */
        cqe->result = (NVMEOF_MAX_QUEUE_DEPTH - 1) |  /* MQES */
                      (1 << 16) |                      /* CQR */
                      (0x01 << 24);                    /* CSS: NVM command set */
        break;
    case 0x08: /* VS — Version (1.4) */
        cqe->result = 0x00010400;
        break;
    case 0x14: /* CC — Controller Configuration */
        cqe->result = 0x00460001; /* EN=1, CSS=0, MPS=0, IOSQES=6, IOCQES=4 */
        break;
    case 0x1C: /* CSTS — Controller Status */
        cqe->result = 0x01; /* Ready */
        break;
    default:
        cqe->status = NVME_SC_INVALID_FIELD << 1;
        return 0;
    }

    cqe->status = NVME_SC_SUCCESS << 1;
    cqe->cid = cmd->cid;
    return 0;
}

/* ===========================================================================
 * Admin Command: Identify Controller
 * ===========================================================================
 */

static int nvmeof_identify_ctrl(nvmeof_target_t *target,
                                uint8_t *data, size_t *data_len)
{
    if (*data_len < NVME_IDENTIFY_DATA_SIZE)
        return -ENOMEM;

    memset(data, 0, NVME_IDENTIFY_DATA_SIZE);

    /* PCI Vendor/Subsystem IDs */
    data[0] = (uint8_t)(NVMEOF_CTRL_VENDOR & 0xFF);
    data[1] = (uint8_t)(NVMEOF_CTRL_VENDOR >> 8);
    data[2] = data[0]; /* SSVID */
    data[3] = data[1];

    /* Serial Number (bytes 4-23) */
    memcpy(&data[4], NVMEOF_CTRL_SERIAL, strlen(NVMEOF_CTRL_SERIAL));

    /* Model Number (bytes 24-63) */
    memcpy(&data[24], NVMEOF_CTRL_MODEL, strlen(NVMEOF_CTRL_MODEL));

    /* Firmware Revision (bytes 64-71) */
    memcpy(&data[64], NVMEOF_CTRL_FIRMWARE, strlen(NVMEOF_CTRL_FIRMWARE));

    /* MDTS — Maximum Data Transfer Size (2^n * min page size) */
    data[77] = 5; /* 2^5 * 4096 = 128KB */

    /* Controller ID */
    data[78] = 0x01;
    data[79] = 0x00;

    /* NVMe version (1.4) */
    data[80] = 0x00;
    data[81] = 0x04;
    data[82] = 0x01;
    data[83] = 0x00;

    /* OACS — Optional Admin Command Support */
    data[256] = 0x00; /* No optional admin commands */
    data[257] = 0x00;

    /* SQES — Submission Queue Entry Size (min=6, max=6) → 2^6=64 bytes */
    data[512] = (6 << 4) | 6;

    /* CQES — Completion Queue Entry Size (min=4, max=4) → 2^4=16 bytes */
    data[513] = (4 << 4) | 4;

    /* Maximum outstanding commands */
    data[514] = 0xFF;
    data[515] = 0x00;

    /* Number of namespaces */
    uint32_t nn = target->subsys.ns_count;
    data[516] = (uint8_t)(nn & 0xFF);
    data[517] = (uint8_t)((nn >> 8) & 0xFF);
    data[518] = (uint8_t)((nn >> 16) & 0xFF);
    data[519] = (uint8_t)((nn >> 24) & 0xFF);

    /* Subsystem NQN (bytes 768-1023) */
    size_t nqn_len = strlen(target->subsys.nqn);
    if (nqn_len > 255)
        nqn_len = 255;
    memcpy(&data[768], target->subsys.nqn, nqn_len);

    *data_len = NVME_IDENTIFY_DATA_SIZE;
    return 0;
}

/* ===========================================================================
 * Admin Command: Identify Namespace
 * ===========================================================================
 */

static int nvmeof_identify_ns(nvmeof_target_t *target, uint32_t nsid,
                               uint8_t *data, size_t *data_len)
{
    if (*data_len < NVME_IDENTIFY_DATA_SIZE)
        return -ENOMEM;

    nvmeof_namespace_t *ns = nvmeof_find_ns(target, nsid);
    if (!ns) {
        memset(data, 0, NVME_IDENTIFY_DATA_SIZE);
        *data_len = NVME_IDENTIFY_DATA_SIZE;
        return 0; /* Empty data = inactive namespace */
    }

    memset(data, 0, NVME_IDENTIFY_DATA_SIZE);

    blk_backend_t *be = ns->backend;
    uint32_t sector_size = be->sector_size ? be->sector_size : BLK_SECTOR_SIZE;
    uint64_t total_sectors = be->size / sector_size;

    /* NSZE — Namespace Size (in LBAs) */
    memcpy(&data[0], &total_sectors, 8);

    /* NCAP — Namespace Capacity */
    memcpy(&data[8], &total_sectors, 8);

    /* NUSE — Namespace Utilization */
    memcpy(&data[16], &total_sectors, 8);

    /* NSFEAT — Namespace Features */
    data[24] = 0;

    /* NLBAF — Number of LBA Formats (0-based, so 0 = 1 format) */
    data[25] = 0;

    /* FLBAS — Formatted LBA Size (index 0) */
    data[26] = 0;

    /* LBA Format 0 (bytes 128-131) */
    /* LBADS: log2(sector_size) */
    uint8_t lbads = 9; /* 512 bytes default */
    uint32_t ss = sector_size;
    while (ss > 1) {
        ss >>= 1;
        lbads = (lbads == 9 && sector_size != 512) ? 1 : lbads;
    }
    /* Recalculate properly */
    lbads = 0;
    ss = sector_size;
    while (ss > 1) {
        ss >>= 1;
        lbads++;
    }
    data[130] = lbads; /* LBADS */
    data[131] = 0;     /* RP: best performance */

    /* NGUID (bytes 104-119) */
    memcpy(&data[104], ns->nguid, 16);

    *data_len = NVME_IDENTIFY_DATA_SIZE;
    return 0;
}

/* ===========================================================================
 * Admin Command: Active Namespace List
 * ===========================================================================
 */

static int nvmeof_active_ns_list(nvmeof_target_t *target, uint32_t start_nsid,
                                  uint8_t *data, size_t *data_len)
{
    if (*data_len < NVME_IDENTIFY_DATA_SIZE)
        return -ENOMEM;

    memset(data, 0, NVME_IDENTIFY_DATA_SIZE);

    /* Up to 1024 NSIDs (4 bytes each) */
    uint32_t *nsids = (uint32_t *)data;
    int idx = 0;
    int max_entries = NVME_IDENTIFY_DATA_SIZE / 4;

    for (uint32_t i = 0; i < NVMEOF_MAX_NAMESPACES && idx < max_entries; i++) {
        uint32_t nsid = i + 1;
        if (nsid > start_nsid && target->subsys.namespaces[i].active)
            nsids[idx++] = nsid;
    }

    *data_len = NVME_IDENTIFY_DATA_SIZE;
    return 0;
}

/* ===========================================================================
 * Admin Command Dispatch
 * ===========================================================================
 */

static int nvmeof_process_admin_cmd(nvmeof_target_t *target,
                                    nvmeof_connection_t *conn,
                                    const nvme_cmd_t *cmd,
                                    const uint8_t *in_data, size_t in_len,
                                    uint8_t *rsp_buf, size_t rsp_buf_sz,
                                    size_t *rsp_len)
{
    (void)in_len;
    if (!target || !conn || !cmd || !rsp_buf)
        return -EINVAL;

    /* Response is always a Response Capsule PDU */
    nvme_tcp_rsp_pdu_t *rsp_pdu = (nvme_tcp_rsp_pdu_t *)rsp_buf;
    memset(rsp_pdu, 0, sizeof(*rsp_pdu));
    rsp_pdu->hdr.type = NVME_TCP_PDU_RSP;
    rsp_pdu->hdr.hlen = (uint8_t)sizeof(*rsp_pdu);
    rsp_pdu->hdr.plen = (uint32_t)sizeof(*rsp_pdu);
    rsp_pdu->cqe.cid = cmd->cid;
    rsp_pdu->cqe.sq_head = conn->sq_head++;
    rsp_pdu->cqe.sq_id = conn->qid;

    /* For commands returning data, build C2H Data PDU after response */
    uint8_t *data_area = rsp_buf + sizeof(*rsp_pdu) + sizeof(nvme_tcp_c2h_data_t);
    size_t data_max = rsp_buf_sz - sizeof(*rsp_pdu) - sizeof(nvme_tcp_c2h_data_t);
    size_t data_out_len = data_max;
    bool has_data = false;

    /* Check for Fabrics commands first */
    if (cmd->opcode == NVME_FABRICS_OP) {
        uint8_t fctype = (uint8_t)(cmd->cdw10 & 0xFF); /* In fabrics, fctype in cdw10[7:0] */
        /* For fabrics connect, fctype is in flags field or cdw10 */
        /* Use the fctype from the second byte of the SQE (flags position) */
        fctype = cmd->flags; /* Fabrics stores fctype at byte 1 */

        switch (fctype) {
        case NVME_FCTYPE_CONNECT:
            nvmeof_process_connect(target, conn, cmd, in_data, in_len,
                                   &rsp_pdu->cqe);
            *rsp_len = sizeof(*rsp_pdu);
            target->stats.admin_cmds++;
            return 0;

        case NVME_FCTYPE_PROP_GET:
            nvmeof_process_prop_get(cmd, &rsp_pdu->cqe);
            *rsp_len = sizeof(*rsp_pdu);
            target->stats.admin_cmds++;
            return 0;

        case NVME_FCTYPE_PROP_SET:
            /* Accept property sets silently */
            rsp_pdu->cqe.status = NVME_SC_SUCCESS << 1;
            *rsp_len = sizeof(*rsp_pdu);
            target->stats.admin_cmds++;
            return 0;

        default:
            printf("[NVMe-oF] Unknown fabrics command type 0x%02x\n", fctype);
            rsp_pdu->cqe.status = NVME_SC_INVALID_OPCODE << 1;
            *rsp_len = sizeof(*rsp_pdu);
            return 0;
        }
    }

    switch (cmd->opcode) {
    case NVME_ADMIN_OP_IDENTIFY: {
        uint8_t cns = (uint8_t)(cmd->cdw10 & 0xFF);
        switch (cns) {
        case NVME_ID_CNS_CTRL:
            nvmeof_identify_ctrl(target, data_area, &data_out_len);
            has_data = true;
            break;
        case NVME_ID_CNS_NS:
            nvmeof_identify_ns(target, cmd->nsid, data_area, &data_out_len);
            has_data = true;
            break;
        case NVME_ID_CNS_ACTIVE_NSLIST:
            nvmeof_active_ns_list(target, cmd->nsid, data_area, &data_out_len);
            has_data = true;
            break;
        default:
            rsp_pdu->cqe.status = NVME_SC_INVALID_FIELD << 1;
            break;
        }
        break;
    }

    case NVME_ADMIN_OP_GET_LOG: {
        /* Return empty log page */
        size_t log_len = ((cmd->cdw10 >> 16) + 1) * 4;
        if (log_len > data_max)
            log_len = data_max;
        memset(data_area, 0, log_len);
        data_out_len = log_len;
        has_data = true;
        break;
    }

    case NVME_ADMIN_OP_SET_FEATURES:
        rsp_pdu->cqe.status = NVME_SC_SUCCESS << 1;
        break;

    case NVME_ADMIN_OP_GET_FEATURES: {
        uint8_t fid = (uint8_t)(cmd->cdw10 & 0xFF);
        switch (fid) {
        case 0x07: /* Number of Queues */
            rsp_pdu->cqe.result =
                ((NVMEOF_MAX_QUEUES - 1) << 16) | (NVMEOF_MAX_QUEUES - 1);
            break;
        default:
            rsp_pdu->cqe.result = 0;
            break;
        }
        rsp_pdu->cqe.status = NVME_SC_SUCCESS << 1;
        break;
    }

    case NVME_ADMIN_OP_KEEP_ALIVE:
        rsp_pdu->cqe.status = NVME_SC_SUCCESS << 1;
        break;

    default:
        printf("[NVMe-oF] Unknown admin opcode 0x%02x\n", cmd->opcode);
        rsp_pdu->cqe.status = NVME_SC_INVALID_OPCODE << 1;
        break;
    }

    if (has_data && data_out_len > 0) {
        /* Prepend C2H Data PDU before the data */
        nvme_tcp_c2h_data_t *c2h =
            (nvme_tcp_c2h_data_t *)(rsp_buf + sizeof(*rsp_pdu));
        memset(c2h, 0, sizeof(*c2h));
        c2h->hdr.type = NVME_TCP_PDU_C2H_DATA;
        c2h->hdr.flags = 0x04; /* Last PDU */
        c2h->hdr.hlen = (uint8_t)sizeof(*c2h);
        c2h->hdr.pdo = (uint8_t)sizeof(*c2h);
        c2h->hdr.plen = (uint32_t)(sizeof(*c2h) + data_out_len);
        c2h->cid = cmd->cid;
        c2h->data_offset = 0;
        c2h->data_length = (uint32_t)data_out_len;

        rsp_pdu->cqe.status = NVME_SC_SUCCESS << 1;
        *rsp_len = sizeof(*rsp_pdu) + sizeof(*c2h) + data_out_len;
    } else {
        if (rsp_pdu->cqe.status == 0)
            rsp_pdu->cqe.status = NVME_SC_SUCCESS << 1;
        *rsp_len = sizeof(*rsp_pdu);
    }

    target->stats.admin_cmds++;
    target->stats.cmds_executed++;
    return 0;
}

/* ===========================================================================
 * I/O Command: Read
 * ===========================================================================
 */

static int nvmeof_process_io_read(nvmeof_target_t *target,
                                  const nvme_cmd_t *cmd,
                                  uint8_t *data, size_t *data_len)
{
    nvmeof_namespace_t *ns = nvmeof_find_ns(target, cmd->nsid);
    if (!ns) {
        printf("[NVMe-oF] Read: invalid NSID %u\n", cmd->nsid);
        return NVME_SC_INVALID_NS;
    }

    blk_backend_t *be = ns->backend;
    uint32_t sector_size = be->sector_size ? be->sector_size : BLK_SECTOR_SIZE;

    uint64_t slba = ((uint64_t)cmd->cdw11 << 32) | cmd->cdw10;
    uint32_t nlb = (cmd->cdw12 & 0xFFFF) + 1;
    uint64_t offset = slba * sector_size;
    size_t byte_len = (size_t)nlb * sector_size;

    if (byte_len > *data_len)
        byte_len = *data_len;

    ssize_t ret = -EIO;
    if (be->ops && be->ops->read)
        ret = be->ops->read(be, offset, data, byte_len);

    if (ret < 0) {
        printf("[NVMe-oF] Read error NSID %u SLBA %lu: %zd\n",
               cmd->nsid, (unsigned long)slba, ret);
        return NVME_SC_DATA_XFER_ERROR;
    }

    *data_len = (size_t)ret;
    target->stats.bytes_read += (uint64_t)ret;
    return NVME_SC_SUCCESS;
}

/* ===========================================================================
 * I/O Command: Write
 * ===========================================================================
 */

static int nvmeof_process_io_write(nvmeof_target_t *target,
                                   const nvme_cmd_t *cmd,
                                   const uint8_t *data, size_t data_len)
{
    nvmeof_namespace_t *ns = nvmeof_find_ns(target, cmd->nsid);
    if (!ns) {
        printf("[NVMe-oF] Write: invalid NSID %u\n", cmd->nsid);
        return NVME_SC_INVALID_NS;
    }

    blk_backend_t *be = ns->backend;
    uint32_t sector_size = be->sector_size ? be->sector_size : BLK_SECTOR_SIZE;

    uint64_t slba = ((uint64_t)cmd->cdw11 << 32) | cmd->cdw10;
    uint32_t nlb = (cmd->cdw12 & 0xFFFF) + 1;
    uint64_t offset = slba * sector_size;
    size_t byte_len = (size_t)nlb * sector_size;

    if (byte_len > data_len)
        byte_len = data_len;

    ssize_t ret = -EIO;
    if (be->ops && be->ops->write)
        ret = be->ops->write(be, offset, data, byte_len);

    if (ret < 0) {
        printf("[NVMe-oF] Write error NSID %u SLBA %lu: %zd\n",
               cmd->nsid, (unsigned long)slba, ret);
        return NVME_SC_DATA_XFER_ERROR;
    }

    target->stats.bytes_written += (uint64_t)ret;
    return NVME_SC_SUCCESS;
}

/* ===========================================================================
 * I/O Command: Flush
 * ===========================================================================
 */

static int nvmeof_process_io_flush(nvmeof_target_t *target,
                                   const nvme_cmd_t *cmd)
{
    nvmeof_namespace_t *ns = nvmeof_find_ns(target, cmd->nsid);
    if (!ns)
        return NVME_SC_INVALID_NS;

    blk_backend_t *be = ns->backend;
    if (be->ops && be->ops->flush)
        be->ops->flush(be);

    return NVME_SC_SUCCESS;
}

/* ===========================================================================
 * I/O Command Dispatch
 * ===========================================================================
 */

static int nvmeof_process_io_cmd(nvmeof_target_t *target,
                                 nvmeof_connection_t *conn,
                                 const nvme_cmd_t *cmd,
                                 const uint8_t *in_data, size_t in_len,
                                 uint8_t *rsp_buf, size_t rsp_buf_sz,
                                 size_t *rsp_len)
{
    if (!target || !conn || !cmd || !rsp_buf)
        return -EINVAL;

    nvme_tcp_rsp_pdu_t *rsp_pdu = (nvme_tcp_rsp_pdu_t *)rsp_buf;
    memset(rsp_pdu, 0, sizeof(*rsp_pdu));
    rsp_pdu->hdr.type = NVME_TCP_PDU_RSP;
    rsp_pdu->hdr.hlen = (uint8_t)sizeof(*rsp_pdu);
    rsp_pdu->hdr.plen = (uint32_t)sizeof(*rsp_pdu);
    rsp_pdu->cqe.cid = cmd->cid;
    rsp_pdu->cqe.sq_head = conn->sq_head++;
    rsp_pdu->cqe.sq_id = conn->qid;

    uint8_t *data_area = rsp_buf + sizeof(*rsp_pdu) + sizeof(nvme_tcp_c2h_data_t);
    size_t data_max = rsp_buf_sz - sizeof(*rsp_pdu) - sizeof(nvme_tcp_c2h_data_t);
    size_t data_out_len = data_max;
    uint16_t sc = NVME_SC_SUCCESS;
    bool has_data = false;

    switch (cmd->opcode) {
    case NVME_IO_OP_READ:
        sc = (uint16_t)nvmeof_process_io_read(target, cmd,
                                               data_area, &data_out_len);
        has_data = (sc == NVME_SC_SUCCESS && data_out_len > 0);
        break;

    case NVME_IO_OP_WRITE:
        sc = (uint16_t)nvmeof_process_io_write(target, cmd, in_data, in_len);
        break;

    case NVME_IO_OP_FLUSH:
        sc = (uint16_t)nvmeof_process_io_flush(target, cmd);
        break;

    default:
        printf("[NVMe-oF] Unknown I/O opcode 0x%02x\n", cmd->opcode);
        sc = NVME_SC_INVALID_OPCODE;
        break;
    }

    if (has_data) {
        nvme_tcp_c2h_data_t *c2h =
            (nvme_tcp_c2h_data_t *)(rsp_buf + sizeof(*rsp_pdu));
        memset(c2h, 0, sizeof(*c2h));
        c2h->hdr.type = NVME_TCP_PDU_C2H_DATA;
        c2h->hdr.flags = 0x04;
        c2h->hdr.hlen = (uint8_t)sizeof(*c2h);
        c2h->hdr.pdo = (uint8_t)sizeof(*c2h);
        c2h->hdr.plen = (uint32_t)(sizeof(*c2h) + data_out_len);
        c2h->cid = cmd->cid;
        c2h->data_offset = 0;
        c2h->data_length = (uint32_t)data_out_len;

        *rsp_len = sizeof(*rsp_pdu) + sizeof(*c2h) + data_out_len;
    } else {
        *rsp_len = sizeof(*rsp_pdu);
    }

    rsp_pdu->cqe.status = sc << 1;
    target->stats.io_cmds++;
    target->stats.cmds_executed++;
    return 0;
}

/* ===========================================================================
 * PDU Dispatch
 * ===========================================================================
 */

/**
 * Process a received NVMe/TCP PDU.
 * @param target     Target instance
 * @param conn       Connection for this PDU
 * @param pdu        Incoming PDU (header + data)
 * @param pdu_len    Length of incoming PDU
 * @param rsp_buf    Buffer for response PDU(s)
 * @param rsp_buf_sz Size of response buffer
 * @param rsp_len    Output: actual response length
 * @return 0 on success, -errno on error
 */
int nvmeof_target_process_pdu(nvmeof_target_t *target,
                              nvmeof_connection_t *conn,
                              const uint8_t *pdu, size_t pdu_len,
                              uint8_t *rsp_buf, size_t rsp_buf_sz,
                              size_t *rsp_len)
{
    if (!target || !conn || !pdu || pdu_len < sizeof(nvme_tcp_hdr_t))
        return -EINVAL;

    const nvme_tcp_hdr_t *hdr = (const nvme_tcp_hdr_t *)pdu;

    switch (hdr->type) {
    case NVME_TCP_PDU_IC_REQ:
        return nvmeof_process_ic_req(conn, (const nvme_tcp_ic_req_t *)pdu,
                                     rsp_buf, rsp_len);

    case NVME_TCP_PDU_CMD: {
        const nvme_tcp_cmd_pdu_t *cmd_pdu = (const nvme_tcp_cmd_pdu_t *)pdu;
        const uint8_t *in_data = NULL;
        size_t in_len = 0;

        /* Check for in-capsule data */
        if (pdu_len > sizeof(*cmd_pdu)) {
            in_data = pdu + cmd_pdu->hdr.pdo;
            in_len = pdu_len - cmd_pdu->hdr.pdo;
        }

        if (conn->qid == NVMEOF_ADMIN_QID) {
            return nvmeof_process_admin_cmd(target, conn, &cmd_pdu->cmd,
                                            in_data, in_len,
                                            rsp_buf, rsp_buf_sz, rsp_len);
        } else {
            return nvmeof_process_io_cmd(target, conn, &cmd_pdu->cmd,
                                         in_data, in_len,
                                         rsp_buf, rsp_buf_sz, rsp_len);
        }
    }

    case NVME_TCP_PDU_H2C_DATA:
        /* H2C data for writes — currently handled inline */
        printf("[NVMe-oF] Standalone H2C_DATA received\n");
        *rsp_len = 0;
        return 0;

    case NVME_TCP_PDU_H2C_TERM:
        printf("[NVMe-oF] H2C Terminate received\n");
        *rsp_len = 0;
        return 1; /* Signal disconnect */

    default:
        printf("[NVMe-oF] Unknown PDU type 0x%02x\n", hdr->type);
        return -ENOTSUP;
    }
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

nvmeof_target_t *nvmeof_target_create(nvmeof_transport_type_t transport,
                                      const char *listen_addr,
                                      uint16_t port, const char *nqn)
{
    if (!nqn || strlen(nqn) >= NVMEOF_MAX_NQN_LEN)
        return NULL;

    if (transport != NVMEOF_TRTYPE_TCP) {
        printf("[NVMe-oF] Only TCP transport is supported\n");
        return NULL;
    }

    nvmeof_target_t *target = calloc(1, sizeof(nvmeof_target_t));
    if (!target)
        return NULL;

    target->transport = transport;
    if (listen_addr)
        snprintf(target->listen_addr, sizeof(target->listen_addr),
                 "%s", listen_addr);
    else
        snprintf(target->listen_addr, sizeof(target->listen_addr),
                 "0.0.0.0");

    target->port = (port != 0) ? port : NVMEOF_TCP_PORT;
    snprintf(target->nqn, sizeof(target->nqn), "%s", nqn);
    snprintf(target->subsys.nqn, sizeof(target->subsys.nqn), "%s", nqn);
    target->listen_fd = -1;
    target->next_cntlid = 0;

    printf("[NVMe-oF] Target created: %s on %s:%u (TCP)\n",
           target->nqn, target->listen_addr, target->port);
    return target;
}

int nvmeof_target_add_namespace(nvmeof_target_t *target, uint32_t nsid,
                                blk_backend_t *backend)
{
    if (!target || !backend)
        return -EINVAL;
    if (nsid == 0 || nsid > NVMEOF_MAX_NAMESPACES)
        return -EINVAL;

    nvmeof_namespace_t *ns = &target->subsys.namespaces[nsid - 1];
    if (ns->active)
        return -EEXIST;

    ns->nsid    = nsid;
    ns->backend = backend;
    ns->active  = true;

    /* Generate a simple NGUID from nsid */
    memset(ns->nguid, 0, sizeof(ns->nguid));
    ns->nguid[0] = 0xDE;
    ns->nguid[1] = 0xBE;
    ns->nguid[14] = (uint8_t)(nsid >> 8);
    ns->nguid[15] = (uint8_t)(nsid & 0xFF);

    target->subsys.ns_count++;
    blk_backend_ref(backend);

    printf("[NVMe-oF] Namespace %u added: size=%lu bytes\n",
           nsid, (unsigned long)backend->size);
    return 0;
}

int nvmeof_target_remove_namespace(nvmeof_target_t *target, uint32_t nsid)
{
    if (!target)
        return -EINVAL;
    if (nsid == 0 || nsid > NVMEOF_MAX_NAMESPACES)
        return -EINVAL;

    nvmeof_namespace_t *ns = &target->subsys.namespaces[nsid - 1];
    if (!ns->active)
        return -ENOENT;

    blk_backend_unref(ns->backend);
    ns->backend = NULL;
    ns->active  = false;
    target->subsys.ns_count--;

    printf("[NVMe-oF] Namespace %u removed\n", nsid);
    return 0;
}

int nvmeof_target_start(nvmeof_target_t *target)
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
     * For now we mark the target as running.
     * The host networking layer calls nvmeof_target_process_pdu().
     */
    target->running = true;
    printf("[NVMe-oF] Target started: %s on %s:%u (%u namespaces)\n",
           target->nqn, target->listen_addr, target->port,
           target->subsys.ns_count);
    return 0;
}

int nvmeof_target_stop(nvmeof_target_t *target)
{
    if (!target)
        return -EINVAL;
    if (!target->running)
        return -EALREADY;

    /* Close all connections */
    for (int i = 0; i < NVMEOF_MAX_CONNECTIONS; i++) {
        if (target->connections[i].active)
            nvmeof_close_conn(&target->connections[i]);
    }

    target->running = false;
    printf("[NVMe-oF] Target stopped: %s\n", target->nqn);
    return 0;
}

void nvmeof_target_destroy(nvmeof_target_t *target)
{
    if (!target)
        return;

    if (target->running)
        nvmeof_target_stop(target);

    /* Release all namespace backends */
    for (uint32_t i = 0; i < NVMEOF_MAX_NAMESPACES; i++) {
        if (target->subsys.namespaces[i].active) {
            blk_backend_unref(target->subsys.namespaces[i].backend);
            target->subsys.namespaces[i].active = false;
        }
    }

    printf("[NVMe-oF] Target destroyed: %s\n", target->nqn);
    free(target);
}

int nvmeof_target_stats(nvmeof_target_t *target, nvmeof_target_stats_t *stats)
{
    if (!target || !stats)
        return -EINVAL;

    uint32_t active = 0;
    for (int i = 0; i < NVMEOF_MAX_CONNECTIONS; i++) {
        if (target->connections[i].active)
            active++;
    }

    *stats = target->stats;
    stats->connections_active = active;
    return 0;
}

/* ===========================================================================
 * Subsystem API
 * ===========================================================================
 */

nvmeof_subsystem_t *nvmeof_subsystem_create(const char *nqn)
{
    if (!nqn || strlen(nqn) >= NVMEOF_MAX_NQN_LEN)
        return NULL;

    nvmeof_subsystem_t *subsys = calloc(1, sizeof(nvmeof_subsystem_t));
    if (!subsys)
        return NULL;

    snprintf(subsys->nqn, sizeof(subsys->nqn), "%s", nqn);
    printf("[NVMe-oF] Subsystem created: %s\n", subsys->nqn);
    return subsys;
}

void nvmeof_subsystem_destroy(nvmeof_subsystem_t *subsys)
{
    if (!subsys)
        return;
    printf("[NVMe-oF] Subsystem destroyed: %s\n", subsys->nqn);
    free(subsys);
}
