/* ===========================================================================
 * QuantaVirt Hypervisor - NVMe Controller Emulation
 * File: devices/storage/nvme.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * NVMe (Non-Volatile Memory Express) controller emulation.
 *
 * Features:
 *   - NVMe 1.4 specification compliance
 *   - Multiple I/O queues
 *   - Admin and I/O command sets
 *   - MSI-X interrupt support
 *   - Multiple namespaces
 *   - Submission/Completion queue pairs
 * ===========================================================================
 */

#include "backends/backend.h"
#include <quantavirt/debug.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/pci.h>
#include <quantavirt/types.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

/* PCI Configuration */
#define NVME_PCI_VENDOR 0x8086  /* Intel */
#define NVME_PCI_DEVICE 0x5845  /* QEMU NVMe */
#define NVME_PCI_CLASS 0x010802 /* NVMe controller */

/* NVMe Limits */
#define NVME_MAX_QUEUES 64
#define NVME_MAX_NAMESPACES 256
#define NVME_MAX_QUEUE_ENTRIES 4096
#define NVME_ADMIN_QUEUE_ID 0

/* Controller Registers (offset from BAR0) */
#define NVME_REG_CAP 0x00    /* Controller Capabilities */
#define NVME_REG_VS 0x08     /* Version */
#define NVME_REG_INTMS 0x0C  /* Interrupt Mask Set */
#define NVME_REG_INTMC 0x10  /* Interrupt Mask Clear */
#define NVME_REG_CC 0x14     /* Controller Configuration */
#define NVME_REG_CSTS 0x1C   /* Controller Status */
#define NVME_REG_NSSR 0x20   /* NVM Subsystem Reset */
#define NVME_REG_AQA 0x24    /* Admin Queue Attributes */
#define NVME_REG_ASQ 0x28    /* Admin SQ Base Address */
#define NVME_REG_ACQ 0x30    /* Admin CQ Base Address */
#define NVME_REG_CMBLOC 0x38 /* Controller Memory Buffer Location */
#define NVME_REG_CMBSZ 0x3C  /* Controller Memory Buffer Size */

/* Doorbell Registers (offset 0x1000 + queue_id * 8) */
#define NVME_REG_SQ_TDBL(qid) (0x1000 + (qid) * 8)
#define NVME_REG_CQ_HDBL(qid) (0x1004 + (qid) * 8)

/* Controller Capabilities (CAP) */
#define NVME_CAP_MQES(cap) ((cap) & 0xFFFF)     /* Max Queue Entries */
#define NVME_CAP_CQR (1ULL << 16)               /* Contiguous Queues Required */
#define NVME_CAP_AMS_WRR (1ULL << 17)           /* Weighted Round Robin */
#define NVME_CAP_AMS_VS (1ULL << 18)            /* Vendor Specific */
#define NVME_CAP_TO(cap) (((cap) >> 24) & 0xFF) /* Timeout (500ms units) */
#define NVME_CAP_DSTRD(cap) (((cap) >> 32) & 0xF)  /* Doorbell Stride */
#define NVME_CAP_NSSRS (1ULL << 36)                /* NVM Subsystem Reset */
#define NVME_CAP_CSS_NVM (1ULL << 37)              /* NVM Command Set */
#define NVME_CAP_CSS_ADMIN (1ULL << 44)            /* Admin Command Set Only */
#define NVME_CAP_BPS (1ULL << 45)                  /* Boot Partition Support */
#define NVME_CAP_MPSMIN(cap) (((cap) >> 48) & 0xF) /* Memory Page Size Min */
#define NVME_CAP_MPSMAX(cap) (((cap) >> 52) & 0xF) /* Memory Page Size Max */

/* Controller Configuration (CC) */
#define NVME_CC_EN (1 << 0)                     /* Enable */
#define NVME_CC_CSS_NVM (0 << 4)                /* NVM Command Set */
#define NVME_CC_MPS(cc) (((cc) >> 7) & 0xF)     /* Memory Page Size */
#define NVME_CC_AMS(cc) (((cc) >> 11) & 0x7)    /* Arbitration Mechanism */
#define NVME_CC_SHN(cc) (((cc) >> 14) & 0x3)    /* Shutdown Notification */
#define NVME_CC_IOSQES(cc) (((cc) >> 16) & 0xF) /* I/O SQ Entry Size */
#define NVME_CC_IOCQES(cc) (((cc) >> 20) & 0xF) /* I/O CQ Entry Size */

#define NVME_CC_SHN_NONE 0
#define NVME_CC_SHN_NORMAL 1
#define NVME_CC_SHN_ABRUPT 2

/* Controller Status (CSTS) */
#define NVME_CSTS_RDY (1 << 0)       /* Ready */
#define NVME_CSTS_CFS (1 << 1)       /* Controller Fatal Status */
#define NVME_CSTS_SHST_MASK (3 << 2) /* Shutdown Status */
#define NVME_CSTS_SHST_NORMAL (0 << 2)
#define NVME_CSTS_SHST_OCCUR (1 << 2)
#define NVME_CSTS_SHST_COMPLETE (2 << 2)
#define NVME_CSTS_NSSRO (1 << 4) /* NVM Subsystem Reset Occurred */
#define NVME_CSTS_PP (1 << 5)    /* Processing Paused */

/* Admin Queue Attributes (AQA) */
#define NVME_AQA_ASQS(aqa) ((aqa) & 0xFFF)         /* Admin SQ Size */
#define NVME_AQA_ACQS(aqa) (((aqa) >> 16) & 0xFFF) /* Admin CQ Size */

/* ===========================================================================
 * Command Structures
 * ===========================================================================
 */

/* Submission Queue Entry (64 bytes) */
typedef struct nvme_sqe {
    /* Command Dword 0 */
    uint8_t opcode;
    uint8_t flags;
    uint16_t cid; /* Command ID */

    /* Command Dword 1 */
    uint32_t nsid; /* Namespace ID */

    /* Command Dwords 2-3 */
    uint64_t reserved;

    /* Command Dwords 4-5: Metadata Pointer */
    uint64_t mptr;

    /* Command Dwords 6-9: Data Pointer (PRP or SGL) */
    uint64_t prp1;
    uint64_t prp2;

    /* Command Dwords 10-15: Command Specific */
    uint32_t cdw10;
    uint32_t cdw11;
    uint32_t cdw12;
    uint32_t cdw13;
    uint32_t cdw14;
    uint32_t cdw15;
} __attribute__((packed)) nvme_sqe_t;

/* Completion Queue Entry (16 bytes) */
typedef struct nvme_cqe {
    uint32_t result; /* Command Specific */
    uint32_t rsvd;
    uint16_t sq_head; /* SQ Head Pointer */
    uint16_t sq_id;   /* SQ Identifier */
    uint16_t cid;     /* Command ID */
    uint16_t status;  /* Status Field */
} __attribute__((packed)) nvme_cqe_t;

/* Status Field */
#define NVME_CQE_STATUS_P (1 << 0)                    /* Phase Tag */
#define NVME_CQE_SC(status) (((status) >> 1) & 0xFF)  /* Status Code */
#define NVME_CQE_SCT(status) (((status) >> 9) & 0x7)  /* Status Code Type */
#define NVME_CQE_CRD(status) (((status) >> 12) & 0x3) /* Command Retry Delay   \
                                                       */
#define NVME_CQE_M (1 << 14)                          /* More */
#define NVME_CQE_DNR (1 << 15)                        /* Do Not Retry */

/* Status Code Types */
#define NVME_SCT_GENERIC 0
#define NVME_SCT_CMD_SPECIFIC 1
#define NVME_SCT_MEDIA 2
#define NVME_SCT_PATH 3
#define NVME_SCT_VENDOR 7

/* Generic Status Codes */
#define NVME_SC_SUCCESS 0x00
#define NVME_SC_INVALID_OPCODE 0x01
#define NVME_SC_INVALID_FIELD 0x02
#define NVME_SC_CMD_ID_CONFLICT 0x03
#define NVME_SC_DATA_XFER_ERROR 0x04
#define NVME_SC_ABORTED_POWER_LOSS 0x05
#define NVME_SC_INTERNAL_ERROR 0x06
#define NVME_SC_ABORTED_BY_REQ 0x07
#define NVME_SC_ABORTED_SQ_DEL 0x08
#define NVME_SC_INVALID_NS 0x0B
#define NVME_SC_LBA_OUT_OF_RANGE 0x80
#define NVME_SC_NS_NOT_READY 0x82

/* ===========================================================================
 * Admin Commands
 * ===========================================================================
 */

#define NVME_ADM_CMD_DELETE_SQ 0x00
#define NVME_ADM_CMD_CREATE_SQ 0x01
#define NVME_ADM_CMD_GET_LOG_PAGE 0x02
#define NVME_ADM_CMD_DELETE_CQ 0x04
#define NVME_ADM_CMD_CREATE_CQ 0x05
#define NVME_ADM_CMD_IDENTIFY 0x06
#define NVME_ADM_CMD_ABORT 0x08
#define NVME_ADM_CMD_SET_FEATURES 0x09
#define NVME_ADM_CMD_GET_FEATURES 0x0A
#define NVME_ADM_CMD_ASYNC_EV_REQ 0x0C
#define NVME_ADM_CMD_NS_MGMT 0x0D
#define NVME_ADM_CMD_FW_COMMIT 0x10
#define NVME_ADM_CMD_FW_DOWNLOAD 0x11
#define NVME_ADM_CMD_NS_ATTACH 0x15
#define NVME_ADM_CMD_FORMAT_NVM 0x80
#define NVME_ADM_CMD_SECURITY_SEND 0x81
#define NVME_ADM_CMD_SECURITY_RECV 0x82

/* I/O Commands */
#define NVME_IO_CMD_FLUSH 0x00
#define NVME_IO_CMD_WRITE 0x01
#define NVME_IO_CMD_READ 0x02
#define NVME_IO_CMD_WRITE_UNCORR 0x04
#define NVME_IO_CMD_COMPARE 0x05
#define NVME_IO_CMD_WRITE_ZEROES 0x08
#define NVME_IO_CMD_DSM 0x09

/* Identify CNS values */
#define NVME_ID_CNS_NS 0x00             /* Namespace */
#define NVME_ID_CNS_CTRL 0x01           /* Controller */
#define NVME_ID_CNS_NS_ACTIVE_LIST 0x02 /* Active Namespace List */
#define NVME_ID_CNS_NS_DESC_LIST 0x03   /* Namespace Descriptors */

/* ===========================================================================
 * Identify Structures
 * ===========================================================================
 */

/* Identify Controller Data (4096 bytes) */
typedef struct nvme_id_ctrl {
    uint16_t vid;    /* PCI Vendor ID */
    uint16_t ssvid;  /* PCI Subsystem Vendor ID */
    char sn[20];     /* Serial Number */
    char mn[40];     /* Model Number */
    char fr[8];      /* Firmware Revision */
    uint8_t rab;     /* Recommended Arbitration Burst */
    uint8_t ieee[3]; /* IEEE OUI */
    uint8_t cmic;    /* Controller Multi-Path */
    uint8_t mdts;    /* Max Data Transfer Size */
    uint16_t cntlid; /* Controller ID */
    uint32_t ver;    /* Version */
    uint32_t rtd3r;  /* RTD3 Resume Latency */
    uint32_t rtd3e;  /* RTD3 Entry Latency */
    uint32_t oaes;   /* Optional Async Events */
    uint32_t ctratt; /* Controller Attributes */
    uint8_t rsvd100[12];
    uint8_t fguid[16]; /* FRU GUID */
    uint8_t rsvd128[128];

    /* Admin Command Set */
    uint16_t oacs;       /* Optional Admin Commands */
    uint8_t acl;         /* Abort Command Limit */
    uint8_t aerl;        /* Async Event Request Limit */
    uint8_t frmw;        /* Firmware Updates */
    uint8_t lpa;         /* Log Page Attributes */
    uint8_t elpe;        /* Error Log Page Entries */
    uint8_t npss;        /* Number of Power States */
    uint8_t avscc;       /* Admin Vendor Specific Config */
    uint8_t apsta;       /* Autonomous Power State */
    uint16_t wctemp;     /* Warning Temp */
    uint16_t cctemp;     /* Critical Temp */
    uint16_t mtfa;       /* Max Time for Firmware Activation */
    uint32_t hmpre;      /* Host Memory Buffer Preferred Size */
    uint32_t hmmin;      /* Host Memory Buffer Min Size */
    uint8_t tnvmcap[16]; /* Total NVM Capacity */
    uint8_t unvmcap[16]; /* Unallocated NVM Capacity */
    uint32_t rpmbs;      /* Replay Protected Memory Block */
    uint16_t edstt;      /* Extended Device Self-test Time */
    uint8_t dsto;        /* Device Self-test Options */
    uint8_t fwug;        /* Firmware Update Granularity */
    uint8_t rsvd320[192];

    /* NVM Command Set */
    uint8_t sqes;    /* SQ Entry Size */
    uint8_t cqes;    /* CQ Entry Size */
    uint16_t maxcmd; /* Max Outstanding Commands */
    uint32_t nn;     /* Number of Namespaces */
    uint16_t oncs;   /* Optional NVM Commands */
    uint16_t fuses;  /* Fused Operations */
    uint8_t fna;     /* Format NVM Attributes */
    uint8_t vwc;     /* Volatile Write Cache */
    uint16_t awun;   /* Atomic Write Unit Normal */
    uint16_t awupf;  /* Atomic Write Unit Power Fail */
    uint8_t nvscc;   /* NVM Vendor Specific Config */
    uint8_t nwpc;    /* Namespace Write Protection */
    uint16_t acwu;   /* Atomic Compare & Write Unit */
    uint8_t rsvd534[2];
    uint32_t sgls; /* SGL Support */
    uint32_t mnan; /* Max Number of Allowed Namespaces */
    uint8_t rsvd544[224];
    char subnqn[256]; /* NVM Subsystem NQN */
    uint8_t rsvd1024[768];
    uint8_t rsvd1792[256];
    uint8_t psd[1024]; /* Power State Descriptors */
    uint8_t vs[1024];  /* Vendor Specific */
} __attribute__((packed)) nvme_id_ctrl_t;

/* Identify Namespace Data (4096 bytes) */
typedef struct nvme_id_ns {
    uint64_t nsze;      /* Namespace Size */
    uint64_t ncap;      /* Namespace Capacity */
    uint64_t nuse;      /* Namespace Utilization */
    uint8_t nsfeat;     /* Namespace Features */
    uint8_t nlbaf;      /* Number of LBA Formats */
    uint8_t flbas;      /* Formatted LBA Size */
    uint8_t mc;         /* Metadata Capabilities */
    uint8_t dpc;        /* Data Protection Caps */
    uint8_t dps;        /* Data Protection Settings */
    uint8_t nmic;       /* NS Multi-path/Sharing */
    uint8_t rescap;     /* Reservation Capabilities */
    uint8_t fpi;        /* Format Progress Indicator */
    uint8_t dlfeat;     /* Deallocate Logical Block */
    uint16_t nawun;     /* NS Atomic Write Unit Normal */
    uint16_t nawupf;    /* NS Atomic Write Unit Power Fail */
    uint16_t nacwu;     /* NS Atomic Compare & Write Unit */
    uint16_t nabsn;     /* NS Atomic Boundary Size Normal */
    uint16_t nabo;      /* NS Atomic Boundary Offset */
    uint16_t nabspf;    /* NS Atomic Boundary Size PF */
    uint16_t noiob;     /* NS Optimal I/O Boundary */
    uint8_t nvmcap[16]; /* NVM Capacity */
    uint8_t rsvd64[40];
    uint8_t nguid[16]; /* NS Globally Unique ID */
    uint8_t eui64[8];  /* IEEE Extended Unique ID */
    uint32_t lbaf[16]; /* LBA Format Support */
    uint8_t rsvd192[192];
    uint8_t vs[3712]; /* Vendor Specific */
} __attribute__((packed)) nvme_id_ns_t;

/* LBA Format */
#define NVME_LBAF_MS(lbaf) ((lbaf) & 0xFFFF) /* Metadata Size */
#define NVME_LBAF_DS(lbaf)                                                     \
    (((lbaf) >> 16) & 0xFF) /* LBA Data Size (power of 2) */
#define NVME_LBAF_RP(lbaf) (((lbaf) >> 24) & 0x3) /* Relative Performance */

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* Queue state */
typedef struct nvme_queue {
    uint64_t base;   /* Base address */
    uint32_t size;   /* Number of entries */
    uint32_t head;   /* Head pointer */
    uint32_t tail;   /* Tail pointer */
    uint16_t id;     /* Queue ID */
    uint16_t cq_id;  /* Associated CQ ID (for SQ) */
    uint16_t vector; /* Interrupt vector (for CQ) */
    bool phase;      /* Phase bit (for CQ) */
    bool enabled;
} nvme_queue_t;

/* Namespace state */
typedef struct nvme_namespace {
    uint32_t nsid;
    uint64_t size;       /* Size in blocks */
    uint32_t block_size; /* Block size */
    blk_backend_t *backend;
    nvme_id_ns_t id_ns;
    bool active;
} nvme_namespace_t;

/* NVMe controller state */
typedef struct nvme_state {
    /* PCI device */
    pci_device_t *pci_dev;

    /* Registers */
    uint64_t cap;   /* Capabilities */
    uint32_t vs;    /* Version */
    uint32_t intms; /* Interrupt Mask Set */
    uint32_t intmc; /* Interrupt Mask Clear */
    uint32_t cc;    /* Controller Configuration */
    uint32_t csts;  /* Controller Status */
    uint32_t aqa;   /* Admin Queue Attributes */
    uint64_t asq;   /* Admin SQ Base */
    uint64_t acq;   /* Admin CQ Base */

    /* Queues */
    nvme_queue_t sq[NVME_MAX_QUEUES];
    nvme_queue_t cq[NVME_MAX_QUEUES];
    int num_queues;

    /* Namespaces */
    nvme_namespace_t namespaces[NVME_MAX_NAMESPACES];
    int num_namespaces;

    /* Identify data */
    nvme_id_ctrl_t id_ctrl;

    /* Memory access */
    int (*mem_read)(void *opaque, uint64_t addr, void *buf, size_t len);
    int (*mem_write)(void *opaque, uint64_t addr, const void *buf, size_t len);
    void *mem_opaque;

    /* Interrupt */
    void (*irq_cb)(void *opaque, int vector, int level);
    void *irq_opaque;

    /* MMIO base */
    uint64_t mmio_base;

    /* Page size */
    uint32_t page_size;

    /* Statistics */
    uint64_t read_ops;
    uint64_t write_ops;

} nvme_state_t;

/* ===========================================================================
 * Helper Functions
 * ===========================================================================
 */

static void nvme_irq(nvme_state_t *s, int vector) {
    if (s->intms & (1 << vector)) {
        return; /* Masked */
    }

    if (s->irq_cb) {
        s->irq_cb(s->irq_opaque, vector, 1);
    }
}

static void nvme_post_cqe(nvme_state_t *s, nvme_queue_t *cq, nvme_cqe_t *cqe) {
    uint64_t addr = cq->base + cq->tail * sizeof(nvme_cqe_t);

    /* Set phase bit */
    cqe->status = (cqe->status & ~NVME_CQE_STATUS_P) |
                  (cq->phase ? NVME_CQE_STATUS_P : 0);

    /* Write CQE */
    s->mem_write(s->mem_opaque, addr, cqe, sizeof(*cqe));

    /* Advance tail */
    cq->tail++;
    if (cq->tail >= cq->size) {
        cq->tail = 0;
        cq->phase = !cq->phase;
    }

    /* Assert interrupt */
    nvme_irq(s, cq->vector);
}

static void nvme_complete_cmd(nvme_state_t *s, nvme_queue_t *sq, uint16_t cid,
                              uint16_t status, uint32_t result) {
    nvme_queue_t *cq = &s->cq[sq->cq_id];
    nvme_cqe_t cqe;

    memset(&cqe, 0, sizeof(cqe));
    cqe.result = result;
    cqe.sq_head = sq->head;
    cqe.sq_id = sq->id;
    cqe.cid = cid;
    cqe.status = status << 1;

    nvme_post_cqe(s, cq, &cqe);
}

static int nvme_read_sqe(nvme_state_t *s, nvme_queue_t *sq, nvme_sqe_t *sqe) {
    if (sq->head == sq->tail) {
        return -1; /* Empty */
    }

    uint64_t addr = sq->base + sq->head * sizeof(nvme_sqe_t);
    s->mem_read(s->mem_opaque, addr, sqe, sizeof(*sqe));

    sq->head++;
    if (sq->head >= sq->size) {
        sq->head = 0;
    }

    return 0;
}

/* ===========================================================================
 * PRP Handling
 * ===========================================================================
 */

static int nvme_dma_read(nvme_state_t *s, uint64_t prp1, uint64_t prp2,
                         void *buf, size_t len) {
    size_t done = 0;
    uint8_t *p = buf;

    /* First PRP */
    size_t offset = prp1 & (s->page_size - 1);
    size_t chunk = s->page_size - offset;
    if (chunk > len)
        chunk = len;

    s->mem_read(s->mem_opaque, prp1, p, chunk);
    done += chunk;
    p += chunk;

    if (done >= len)
        return 0;

    /* Second PRP or PRP list */
    if (len - done <= s->page_size) {
        /* Single PRP2 */
        s->mem_read(s->mem_opaque, prp2, p, len - done);
    } else {
        /* PRP list */
        uint64_t *prp_list = kmalloc(s->page_size, GFP_KERNEL);
        if (!prp_list)
            return -ENOMEM;
        s->mem_read(s->mem_opaque, prp2, prp_list, s->page_size);

        /* SECURITY: the PRP list holds at most page_size/8 entries; never
         * index past the host allocation regardless of the guest length. */
        const int max_prp = (int)(s->page_size / sizeof(uint64_t));
        int prp_idx = 0;
        while (done < len && prp_idx < max_prp) {
            chunk = len - done;
            if (chunk > s->page_size)
                chunk = s->page_size;
            s->mem_read(s->mem_opaque, prp_list[prp_idx++], p, chunk);
            done += chunk;
            p += chunk;
        }

        kfree(prp_list);
    }

    return 0;
}

static int nvme_dma_write(nvme_state_t *s, uint64_t prp1, uint64_t prp2,
                          const void *buf, size_t len) {
    size_t done = 0;
    const uint8_t *p = buf;

    /* First PRP */
    size_t offset = prp1 & (s->page_size - 1);
    size_t chunk = s->page_size - offset;
    if (chunk > len)
        chunk = len;

    s->mem_write(s->mem_opaque, prp1, p, chunk);
    done += chunk;
    p += chunk;

    if (done >= len)
        return 0;

    /* Second PRP or PRP list */
    if (len - done <= s->page_size) {
        s->mem_write(s->mem_opaque, prp2, p, len - done);
    } else {
        uint64_t *prp_list = kmalloc(s->page_size, GFP_KERNEL);
        if (!prp_list)
            return -ENOMEM;
        s->mem_read(s->mem_opaque, prp2, prp_list, s->page_size);

        /* SECURITY: the PRP list holds at most page_size/8 entries; never
         * index past the host allocation regardless of the guest length. */
        const int max_prp = (int)(s->page_size / sizeof(uint64_t));
        int prp_idx = 0;
        while (done < len && prp_idx < max_prp) {
            chunk = len - done;
            if (chunk > s->page_size)
                chunk = s->page_size;
            s->mem_write(s->mem_opaque, prp_list[prp_idx++], p, chunk);
            done += chunk;
            p += chunk;
        }

        kfree(prp_list);
    }

    return 0;
}

/* ===========================================================================
 * Admin Commands
 * ===========================================================================
 */

static void nvme_admin_identify(nvme_state_t *s, nvme_sqe_t *sqe) {
    uint8_t cns = sqe->cdw10 & 0xFF;
    uint32_t nsid = sqe->nsid;
    uint8_t data[4096];

    memset(data, 0, sizeof(data));

    switch (cns) {
    case NVME_ID_CNS_NS:
        if (nsid == 0 || nsid > (uint32_t)s->num_namespaces) {
            nvme_complete_cmd(s, &s->sq[0], sqe->cid,
                              (NVME_SCT_GENERIC << 8) | NVME_SC_INVALID_NS, 0);
            return;
        }
        memcpy(data, &s->namespaces[nsid - 1].id_ns, sizeof(nvme_id_ns_t));
        break;

    case NVME_ID_CNS_CTRL:
        memcpy(data, &s->id_ctrl, sizeof(nvme_id_ctrl_t));
        break;

    case NVME_ID_CNS_NS_ACTIVE_LIST:
        /* Return list of active namespace IDs */
        {
            uint32_t *ns_list = (uint32_t *)data;
            int idx = 0;
            for (int i = 0; i < s->num_namespaces && idx < 1024; i++) {
                if (s->namespaces[i].active) {
                    ns_list[idx++] = s->namespaces[i].nsid;
                }
            }
        }
        break;

    default:
        nvme_complete_cmd(s, &s->sq[0], sqe->cid,
                          (NVME_SCT_GENERIC << 8) | NVME_SC_INVALID_FIELD, 0);
        return;
    }

    nvme_dma_write(s, sqe->prp1, sqe->prp2, data, sizeof(data));
    nvme_complete_cmd(s, &s->sq[0], sqe->cid, NVME_SC_SUCCESS, 0);
}

static void nvme_admin_create_cq(nvme_state_t *s, nvme_sqe_t *sqe) {
    uint16_t qid = sqe->cdw10 & 0xFFFF;
    uint16_t qsize = (sqe->cdw10 >> 16) & 0xFFFF;
    uint16_t vector = (sqe->cdw11 >> 16) & 0xFFFF;
    bool ien = sqe->cdw11 & (1 << 1);
    bool pc = sqe->cdw11 & (1 << 0);

    if (qid == 0 || qid >= NVME_MAX_QUEUES || qsize == 0) {
        nvme_complete_cmd(s, &s->sq[0], sqe->cid,
                          (NVME_SCT_GENERIC << 8) | NVME_SC_INVALID_FIELD, 0);
        return;
    }

    nvme_queue_t *cq = &s->cq[qid];
    cq->id = qid;
    cq->base = sqe->prp1;
    cq->size = qsize + 1;
    cq->head = 0;
    cq->tail = 0;
    cq->vector = vector;
    cq->phase = true;
    cq->enabled = true;

    nvme_complete_cmd(s, &s->sq[0], sqe->cid, NVME_SC_SUCCESS, 0);
}

static void nvme_admin_create_sq(nvme_state_t *s, nvme_sqe_t *sqe) {
    uint16_t qid = sqe->cdw10 & 0xFFFF;
    uint16_t qsize = (sqe->cdw10 >> 16) & 0xFFFF;
    uint16_t cqid = (sqe->cdw11 >> 16) & 0xFFFF;
    bool pc = sqe->cdw11 & (1 << 0);

    if (qid == 0 || qid >= NVME_MAX_QUEUES || qsize == 0 ||
        cqid >= NVME_MAX_QUEUES || !s->cq[cqid].enabled) {
        nvme_complete_cmd(s, &s->sq[0], sqe->cid,
                          (NVME_SCT_GENERIC << 8) | NVME_SC_INVALID_FIELD, 0);
        return;
    }

    nvme_queue_t *sq = &s->sq[qid];
    sq->id = qid;
    sq->base = sqe->prp1;
    sq->size = qsize + 1;
    sq->head = 0;
    sq->tail = 0;
    sq->cq_id = cqid;
    sq->enabled = true;

    nvme_complete_cmd(s, &s->sq[0], sqe->cid, NVME_SC_SUCCESS, 0);
}

static void nvme_admin_delete_sq(nvme_state_t *s, nvme_sqe_t *sqe) {
    uint16_t qid = sqe->cdw10 & 0xFFFF;

    if (qid == 0 || qid >= NVME_MAX_QUEUES) {
        nvme_complete_cmd(s, &s->sq[0], sqe->cid,
                          (NVME_SCT_GENERIC << 8) | NVME_SC_INVALID_FIELD, 0);
        return;
    }

    s->sq[qid].enabled = false;
    nvme_complete_cmd(s, &s->sq[0], sqe->cid, NVME_SC_SUCCESS, 0);
}

static void nvme_admin_delete_cq(nvme_state_t *s, nvme_sqe_t *sqe) {
    uint16_t qid = sqe->cdw10 & 0xFFFF;

    if (qid == 0 || qid >= NVME_MAX_QUEUES) {
        nvme_complete_cmd(s, &s->sq[0], sqe->cid,
                          (NVME_SCT_GENERIC << 8) | NVME_SC_INVALID_FIELD, 0);
        return;
    }

    s->cq[qid].enabled = false;
    nvme_complete_cmd(s, &s->sq[0], sqe->cid, NVME_SC_SUCCESS, 0);
}

static void nvme_admin_set_features(nvme_state_t *s, nvme_sqe_t *sqe) {
    uint8_t fid = sqe->cdw10 & 0xFF;

    /* Accept most features silently */
    nvme_complete_cmd(s, &s->sq[0], sqe->cid, NVME_SC_SUCCESS, 0);
}

static void nvme_admin_get_features(nvme_state_t *s, nvme_sqe_t *sqe) {
    uint8_t fid = sqe->cdw10 & 0xFF;
    uint32_t result = 0;

    switch (fid) {
    case 0x07: /* Number of Queues */
        result = ((NVME_MAX_QUEUES - 1) << 16) | (NVME_MAX_QUEUES - 1);
        break;
    default:
        break;
    }

    nvme_complete_cmd(s, &s->sq[0], sqe->cid, NVME_SC_SUCCESS, result);
}

static void nvme_process_admin_cmd(nvme_state_t *s, nvme_sqe_t *sqe) {
    switch (sqe->opcode) {
    case NVME_ADM_CMD_IDENTIFY:
        nvme_admin_identify(s, sqe);
        break;
    case NVME_ADM_CMD_CREATE_CQ:
        nvme_admin_create_cq(s, sqe);
        break;
    case NVME_ADM_CMD_CREATE_SQ:
        nvme_admin_create_sq(s, sqe);
        break;
    case NVME_ADM_CMD_DELETE_SQ:
        nvme_admin_delete_sq(s, sqe);
        break;
    case NVME_ADM_CMD_DELETE_CQ:
        nvme_admin_delete_cq(s, sqe);
        break;
    case NVME_ADM_CMD_SET_FEATURES:
        nvme_admin_set_features(s, sqe);
        break;
    case NVME_ADM_CMD_GET_FEATURES:
        nvme_admin_get_features(s, sqe);
        break;
    default:
        pr_warn("nvme: Unknown admin cmd 0x%02x\n", sqe->opcode);
        nvme_complete_cmd(s, &s->sq[0], sqe->cid,
                          (NVME_SCT_GENERIC << 8) | NVME_SC_INVALID_OPCODE, 0);
        break;
    }
}

/* ===========================================================================
 * I/O Commands
 * ===========================================================================
 */

static void nvme_io_read(nvme_state_t *s, nvme_queue_t *sq, nvme_sqe_t *sqe) {
    uint32_t nsid = sqe->nsid;
    uint64_t slba = sqe->cdw10 | ((uint64_t)sqe->cdw11 << 32);
    uint16_t nlb = (sqe->cdw12 & 0xFFFF) + 1;

    if (nsid == 0 || nsid > (uint32_t)s->num_namespaces) {
        nvme_complete_cmd(s, sq, sqe->cid,
                          (NVME_SCT_GENERIC << 8) | NVME_SC_INVALID_NS, 0);
        return;
    }

    nvme_namespace_t *ns = &s->namespaces[nsid - 1];

    /* SECURITY: overflow-safe LBA range check. slba is a full 64-bit guest
     * value, so `slba + nlb` can wrap and bypass a naive comparison. */
    if (slba >= ns->size || nlb > ns->size - slba) {
        nvme_complete_cmd(s, sq, sqe->cid,
                          (NVME_SCT_GENERIC << 8) | NVME_SC_LBA_OUT_OF_RANGE,
                          0);
        return;
    }

    size_t len = nlb * ns->block_size;
    uint8_t *buf = kmalloc(len, GFP_KERNEL);

    blk_read(ns->backend, slba * ns->block_size, buf, len);
    nvme_dma_write(s, sqe->prp1, sqe->prp2, buf, len);

    kfree(buf);
    s->read_ops++;

    nvme_complete_cmd(s, sq, sqe->cid, NVME_SC_SUCCESS, 0);
}

static void nvme_io_write(nvme_state_t *s, nvme_queue_t *sq, nvme_sqe_t *sqe) {
    uint32_t nsid = sqe->nsid;
    uint64_t slba = sqe->cdw10 | ((uint64_t)sqe->cdw11 << 32);
    uint16_t nlb = (sqe->cdw12 & 0xFFFF) + 1;

    if (nsid == 0 || nsid > (uint32_t)s->num_namespaces) {
        nvme_complete_cmd(s, sq, sqe->cid,
                          (NVME_SCT_GENERIC << 8) | NVME_SC_INVALID_NS, 0);
        return;
    }

    nvme_namespace_t *ns = &s->namespaces[nsid - 1];

    /* SECURITY: overflow-safe LBA range check. slba is a full 64-bit guest
     * value, so `slba + nlb` can wrap and bypass a naive comparison. */
    if (slba >= ns->size || nlb > ns->size - slba) {
        nvme_complete_cmd(s, sq, sqe->cid,
                          (NVME_SCT_GENERIC << 8) | NVME_SC_LBA_OUT_OF_RANGE,
                          0);
        return;
    }

    size_t len = nlb * ns->block_size;
    uint8_t *buf = kmalloc(len, GFP_KERNEL);

    nvme_dma_read(s, sqe->prp1, sqe->prp2, buf, len);
    blk_write(ns->backend, slba * ns->block_size, buf, len);

    kfree(buf);
    s->write_ops++;

    nvme_complete_cmd(s, sq, sqe->cid, NVME_SC_SUCCESS, 0);
}

static void nvme_io_flush(nvme_state_t *s, nvme_queue_t *sq, nvme_sqe_t *sqe) {
    uint32_t nsid = sqe->nsid;

    if (nsid == 0 || nsid > (uint32_t)s->num_namespaces) {
        nvme_complete_cmd(s, sq, sqe->cid,
                          (NVME_SCT_GENERIC << 8) | NVME_SC_INVALID_NS, 0);
        return;
    }

    nvme_namespace_t *ns = &s->namespaces[nsid - 1];
    blk_flush(ns->backend);

    nvme_complete_cmd(s, sq, sqe->cid, NVME_SC_SUCCESS, 0);
}

static void nvme_process_io_cmd(nvme_state_t *s, nvme_queue_t *sq,
                                nvme_sqe_t *sqe) {
    switch (sqe->opcode) {
    case NVME_IO_CMD_READ:
        nvme_io_read(s, sq, sqe);
        break;
    case NVME_IO_CMD_WRITE:
        nvme_io_write(s, sq, sqe);
        break;
    case NVME_IO_CMD_FLUSH:
        nvme_io_flush(s, sq, sqe);
        break;
    default:
        pr_warn("nvme: Unknown I/O cmd 0x%02x\n", sqe->opcode);
        nvme_complete_cmd(s, sq, sqe->cid,
                          (NVME_SCT_GENERIC << 8) | NVME_SC_INVALID_OPCODE, 0);
        break;
    }
}

/* ===========================================================================
 * Register Access
 * ===========================================================================
 */

uint64_t nvme_mmio_read(void *opaque, uint64_t addr, int size) {
    nvme_state_t *s = opaque;
    uint64_t val = 0;

    addr -= s->mmio_base;

    switch (addr) {
    case NVME_REG_CAP:
        val = s->cap;
        break;
    case NVME_REG_CAP + 4:
        val = s->cap >> 32;
        break;
    case NVME_REG_VS:
        val = s->vs;
        break;
    case NVME_REG_INTMS:
        val = s->intms;
        break;
    case NVME_REG_INTMC:
        val = s->intmc;
        break;
    case NVME_REG_CC:
        val = s->cc;
        break;
    case NVME_REG_CSTS:
        val = s->csts;
        break;
    case NVME_REG_AQA:
        val = s->aqa;
        break;
    case NVME_REG_ASQ:
        val = s->asq;
        break;
    case NVME_REG_ASQ + 4:
        val = s->asq >> 32;
        break;
    case NVME_REG_ACQ:
        val = s->acq;
        break;
    case NVME_REG_ACQ + 4:
        val = s->acq >> 32;
        break;
    }

    return val;
}

void nvme_mmio_write(void *opaque, uint64_t addr, uint64_t val, int size) {
    nvme_state_t *s = opaque;

    addr -= s->mmio_base;

    switch (addr) {
    case NVME_REG_INTMS:
        s->intms |= val;
        break;
    case NVME_REG_INTMC:
        s->intms &= ~val;
        break;
    case NVME_REG_CC:
        if ((val & NVME_CC_EN) && !(s->cc & NVME_CC_EN)) {
            /* Enable controller */
            s->page_size = 1 << (12 + NVME_CC_MPS(val));

            /* Setup admin queues */
            s->sq[0].base = s->asq;
            s->sq[0].size = NVME_AQA_ASQS(s->aqa) + 1;
            s->sq[0].id = 0;
            s->sq[0].cq_id = 0;
            s->sq[0].enabled = true;

            s->cq[0].base = s->acq;
            s->cq[0].size = NVME_AQA_ACQS(s->aqa) + 1;
            s->cq[0].id = 0;
            s->cq[0].vector = 0;
            s->cq[0].phase = true;
            s->cq[0].enabled = true;

            s->csts |= NVME_CSTS_RDY;
        } else if (!(val & NVME_CC_EN) && (s->cc & NVME_CC_EN)) {
            /* Disable controller */
            s->csts &= ~NVME_CSTS_RDY;
        }

        /* Handle shutdown */
        if (NVME_CC_SHN(val) == NVME_CC_SHN_NORMAL ||
            NVME_CC_SHN(val) == NVME_CC_SHN_ABRUPT) {
            s->csts =
                (s->csts & ~NVME_CSTS_SHST_MASK) | NVME_CSTS_SHST_COMPLETE;
        }

        s->cc = val;
        break;
    case NVME_REG_AQA:
        s->aqa = val;
        break;
    case NVME_REG_ASQ:
        s->asq = (s->asq & 0xFFFFFFFF00000000ULL) | (val & ~0xFFF);
        break;
    case NVME_REG_ASQ + 4:
        s->asq = (s->asq & 0xFFFFFFFF) | ((val & 0xFFFFFFFF) << 32);
        break;
    case NVME_REG_ACQ:
        s->acq = (s->acq & 0xFFFFFFFF00000000ULL) | (val & ~0xFFF);
        break;
    case NVME_REG_ACQ + 4:
        s->acq = (s->acq & 0xFFFFFFFF) | ((val & 0xFFFFFFFF) << 32);
        break;
    default:
        /* Doorbell registers */
        if (addr >= 0x1000) {
            int qid = (addr - 0x1000) / 8;
            bool is_cq = (addr - 0x1000) % 8 == 4;

            /* SECURITY: a guest doorbell write at a large MMIO offset must not
             * index the fixed sq[]/cq[] arrays out of bounds. */
            if (qid < 0 || qid >= NVME_MAX_QUEUES)
                break;

            if (is_cq) {
                /* CQ Head Doorbell */
                s->cq[qid].head = val & 0xFFFF;
            } else {
                /* SQ Tail Doorbell */
                s->sq[qid].tail = val & 0xFFFF;

                /* Process commands */
                nvme_sqe_t sqe;
                while (nvme_read_sqe(s, &s->sq[qid], &sqe) == 0) {
                    if (qid == 0) {
                        nvme_process_admin_cmd(s, &sqe);
                    } else {
                        nvme_process_io_cmd(s, &s->sq[qid], &sqe);
                    }
                }
            }
        }
        break;
    }
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

nvme_state_t *nvme_create(void) {
    nvme_state_t *s;

    s = kzalloc(sizeof(nvme_state_t), GFP_KERNEL);
    if (!s)
        return NULL;

    /* Set capabilities */
    s->cap = (NVME_MAX_QUEUE_ENTRIES - 1) | /* MQES */
             NVME_CAP_CQR |                 /* Contiguous Queues */
             (0ULL << 24) |                 /* Timeout: 0 * 500ms */
             (0ULL << 32) |                 /* Doorbell Stride: 0 (4 bytes) */
             NVME_CAP_NSSRS |               /* NVM Subsystem Reset */
             NVME_CAP_CSS_NVM |             /* NVM Command Set */
             (0ULL << 48) |                 /* MPSMIN: 4KB */
             (4ULL << 52);                  /* MPSMAX: 64KB */

    s->vs = 0x00010400; /* Version 1.4 */
    s->page_size = 4096;

    /* Build Identify Controller */
    nvme_id_ctrl_t *id = &s->id_ctrl;
    memset(id, 0, sizeof(*id));
    id->vid = NVME_PCI_VENDOR;
    id->ssvid = NVME_PCI_VENDOR;
    memcpy(id->sn, "QV00000001          ", 20);
    memcpy(id->mn, "QuantaVirt NVMe Controller              ", 40);
    memcpy(id->fr, "1.0     ", 8);
    id->rab = 6;
    id->mdts = 5; /* Max 128KB transfer */
    id->cntlid = 1;
    id->ver = s->vs;
    id->oacs = (1 << 0); /* Security commands */
    id->acl = 3;
    id->aerl = 3;
    id->frmw = (1 << 0);
    id->lpa = 0;
    id->elpe = 63;
    id->npss = 0;
    id->sqes = (6 << 4) | 6; /* 64 bytes */
    id->cqes = (4 << 4) | 4; /* 16 bytes */
    id->nn = NVME_MAX_NAMESPACES;
    id->oncs = (1 << 2) | (1 << 1) | (1 << 0); /* DSM, Write Zeroes, Compare */
    id->vwc = 1;

    pr_info("nvme: Created controller\n");
    return s;
}

void nvme_destroy(nvme_state_t *s) {
    if (!s)
        return;
    pr_info("nvme: Destroyed controller\n");
    kfree(s);
}

int nvme_attach_namespace(nvme_state_t *s, int nsid, blk_backend_t *backend) {
    if (nsid < 1 || nsid > NVME_MAX_NAMESPACES)
        return -EINVAL;

    nvme_namespace_t *ns = &s->namespaces[nsid - 1];

    ns->nsid = nsid;
    ns->backend = backend;
    ns->block_size = 512;
    ns->size = blk_get_size(backend) / ns->block_size;
    ns->active = true;

    /* Build Identify Namespace */
    nvme_id_ns_t *id = &ns->id_ns;
    memset(id, 0, sizeof(*id));
    id->nsze = ns->size;
    id->ncap = ns->size;
    id->nuse = ns->size;
    id->nlbaf = 0;
    id->flbas = 0;
    id->lbaf[0] = (0 << 24) | (9 << 16) | 0; /* 512 bytes, RP=0 */

    s->num_namespaces = nsid;

    pr_info("nvme: Attached namespace %d (size=%lu blocks)\n", nsid, ns->size);
    return 0;
}

void nvme_set_irq_callback(nvme_state_t *s, void (*cb)(void *, int, int),
                           void *opaque) {
    s->irq_cb = cb;
    s->irq_opaque = opaque;
}

void nvme_set_memory_callbacks(
    nvme_state_t *s, int (*read)(void *, uint64_t, void *, size_t),
    int (*write)(void *, uint64_t, const void *, size_t), void *opaque) {
    s->mem_read = read;
    s->mem_write = write;
    s->mem_opaque = opaque;
}

void nvme_set_mmio_base(nvme_state_t *s, uint64_t base) { s->mmio_base = base; }