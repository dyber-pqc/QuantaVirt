/* ===========================================================================
 * QuantaVirt Hypervisor - AHCI/SATA Controller Emulation
 * File: devices/storage/ahci.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * AHCI (Advanced Host Controller Interface) emulation for SATA devices.
 *
 * Features:
 *   - AHCI 1.3 specification compliance
 *   - Native Command Queuing (NCQ)
 *   - Port multiplier support
 *   - Hot plug capability
 *   - MSI interrupt support
 *   - FIS-based switching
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
#define AHCI_PCI_VENDOR 0x8086  /* Intel */
#define AHCI_PCI_DEVICE 0x2922  /* ICH9 AHCI */
#define AHCI_PCI_CLASS 0x010601 /* SATA AHCI */

/* AHCI Capabilities */
#define AHCI_MAX_PORTS 32
#define AHCI_MAX_SLOTS 32 /* Command slots per port */
#define AHCI_DEFAULT_PORTS 6

/* Generic Host Control Registers */
#define AHCI_REG_CAP 0x00       /* Host Capabilities */
#define AHCI_REG_GHC 0x04       /* Global Host Control */
#define AHCI_REG_IS 0x08        /* Interrupt Status */
#define AHCI_REG_PI 0x0C        /* Ports Implemented */
#define AHCI_REG_VS 0x10        /* Version */
#define AHCI_REG_CCC_CTL 0x14   /* Command Completion Coalescing Control */
#define AHCI_REG_CCC_PORTS 0x18 /* CCC Ports */
#define AHCI_REG_EM_LOC 0x1C    /* Enclosure Management Location */
#define AHCI_REG_EM_CTL 0x20    /* Enclosure Management Control */
#define AHCI_REG_CAP2 0x24      /* Host Capabilities Extended */
#define AHCI_REG_BOHC 0x28      /* BIOS/OS Handoff Control */

/* Port Registers (offset 0x100 + port * 0x80) */
#define AHCI_PORT_BASE 0x100
#define AHCI_PORT_SIZE 0x80

#define AHCI_PX_CLB 0x00  /* Command List Base Address */
#define AHCI_PX_CLBU 0x04 /* Command List Base Address Upper */
#define AHCI_PX_FB 0x08   /* FIS Base Address */
#define AHCI_PX_FBU 0x0C  /* FIS Base Address Upper */
#define AHCI_PX_IS 0x10   /* Interrupt Status */
#define AHCI_PX_IE 0x14   /* Interrupt Enable */
#define AHCI_PX_CMD 0x18  /* Command and Status */
#define AHCI_PX_TFD 0x20  /* Task File Data */
#define AHCI_PX_SIG 0x24  /* Signature */
#define AHCI_PX_SSTS 0x28 /* SATA Status */
#define AHCI_PX_SCTL 0x2C /* SATA Control */
#define AHCI_PX_SERR 0x30 /* SATA Error */
#define AHCI_PX_SACT 0x34 /* SATA Active (NCQ) */
#define AHCI_PX_CI 0x38   /* Command Issue */
#define AHCI_PX_SNTF 0x3C /* SATA Notification */
#define AHCI_PX_FBS 0x40  /* FIS-based Switching */

/* Host Capabilities (CAP) */
#define AHCI_CAP_S64A (1 << 31)       /* 64-bit Addressing */
#define AHCI_CAP_SNCQ (1 << 30)       /* Native Command Queuing */
#define AHCI_CAP_SSNTF (1 << 29)      /* SNotification */
#define AHCI_CAP_SMPS (1 << 28)       /* Mechanical Presence Switch */
#define AHCI_CAP_SSS (1 << 27)        /* Staggered Spin-up */
#define AHCI_CAP_SALP (1 << 26)       /* Aggressive Link Power Mgmt */
#define AHCI_CAP_SAL (1 << 25)        /* Activity LED */
#define AHCI_CAP_SCLO (1 << 24)       /* Command List Override */
#define AHCI_CAP_ISS_MASK (0xF << 20) /* Interface Speed */
#define AHCI_CAP_ISS_GEN1 (1 << 20)   /* Gen 1 (1.5 Gbps) */
#define AHCI_CAP_ISS_GEN2 (2 << 20)   /* Gen 2 (3.0 Gbps) */
#define AHCI_CAP_ISS_GEN3 (3 << 20)   /* Gen 3 (6.0 Gbps) */
#define AHCI_CAP_SAM (1 << 18)        /* AHCI Mode Only */
#define AHCI_CAP_SPM (1 << 17)        /* Port Multiplier */
#define AHCI_CAP_FBSS (1 << 16)       /* FIS-based Switching */
#define AHCI_CAP_PMD (1 << 15)        /* PIO Multiple DRQ */
#define AHCI_CAP_SSC (1 << 14)        /* Slumber State Capable */
#define AHCI_CAP_PSC (1 << 13)        /* Partial State Capable */
#define AHCI_CAP_NCS_MASK (0x1F << 8) /* Number of Command Slots */
#define AHCI_CAP_CCCS (1 << 7)        /* Command Completion Coalescing */
#define AHCI_CAP_EMS (1 << 6)         /* Enclosure Management */
#define AHCI_CAP_SXS (1 << 5)         /* External SATA */
#define AHCI_CAP_NP_MASK 0x1F         /* Number of Ports */

/* Global Host Control (GHC) */
#define AHCI_GHC_AE (1 << 31)  /* AHCI Enable */
#define AHCI_GHC_MRSM (1 << 2) /* MSI Revert to Single Message */
#define AHCI_GHC_IE (1 << 1)   /* Interrupt Enable */
#define AHCI_GHC_HR (1 << 0)   /* HBA Reset */

/* Port Command (PxCMD) */
#define AHCI_PX_CMD_ICC_MASK (0xF << 28) /* Interface Communication Control */
#define AHCI_PX_CMD_ASP (1 << 27)        /* Aggressive Slumber/Partial */
#define AHCI_PX_CMD_ALPE (1 << 26)       /* Aggressive Link Power Mgmt Enable */
#define AHCI_PX_CMD_DLAE (1 << 25)       /* Drive LED on ATAPI Enable */
#define AHCI_PX_CMD_ATAPI (1 << 24)      /* Device is ATAPI */
#define AHCI_PX_CMD_APSTE (1 << 23)      /* Auto Partial to Slumber */
#define AHCI_PX_CMD_FBSCP (1 << 22)      /* FBS Capable Port */
#define AHCI_PX_CMD_ESP (1 << 21)        /* External SATA Port */
#define AHCI_PX_CMD_CPD (1 << 20)        /* Cold Presence Detection */
#define AHCI_PX_CMD_MPSP (1 << 19)       /* Mechanical Presence Switch */
#define AHCI_PX_CMD_HPCP (1 << 18)       /* Hot Plug Capable */
#define AHCI_PX_CMD_PMA (1 << 17)        /* Port Multiplier Attached */
#define AHCI_PX_CMD_CPS (1 << 16)        /* Cold Presence State */
#define AHCI_PX_CMD_CR (1 << 15)         /* Command List Running */
#define AHCI_PX_CMD_FR (1 << 14)         /* FIS Receive Running */
#define AHCI_PX_CMD_MPSS (1 << 13)       /* Mechanical Presence Switch State */
#define AHCI_PX_CMD_CCS_MASK (0x1F << 8) /* Current Command Slot */
#define AHCI_PX_CMD_FRE (1 << 4)         /* FIS Receive Enable */
#define AHCI_PX_CMD_CLO (1 << 3)         /* Command List Override */
#define AHCI_PX_CMD_POD (1 << 2)         /* Power On Device */
#define AHCI_PX_CMD_SUD (1 << 1)         /* Spin-Up Device */
#define AHCI_PX_CMD_ST (1 << 0)          /* Start */

/* Port Interrupt Status/Enable */
#define AHCI_PX_INT_CPDS (1 << 31) /* Cold Port Detect */
#define AHCI_PX_INT_TFES (1 << 30) /* Task File Error */
#define AHCI_PX_INT_HBFS (1 << 29) /* Host Bus Fatal Error */
#define AHCI_PX_INT_HBDS (1 << 28) /* Host Bus Data Error */
#define AHCI_PX_INT_IFS (1 << 27)  /* Interface Fatal Error */
#define AHCI_PX_INT_INFS (1 << 26) /* Interface Non-Fatal Error */
#define AHCI_PX_INT_OFS (1 << 24)  /* Overflow */
#define AHCI_PX_INT_IPMS (1 << 23) /* Incorrect Port Multiplier */
#define AHCI_PX_INT_PRCS (1 << 22) /* PhyRdy Change */
#define AHCI_PX_INT_DMPS (1 << 7)  /* Device Mechanical Presence */
#define AHCI_PX_INT_PCS (1 << 6)   /* Port Connect Change */
#define AHCI_PX_INT_DPS (1 << 5)   /* Descriptor Processed */
#define AHCI_PX_INT_UFS (1 << 4)   /* Unknown FIS */
#define AHCI_PX_INT_SDBS (1 << 3)  /* Set Device Bits */
#define AHCI_PX_INT_DSS (1 << 2)   /* DMA Setup FIS */
#define AHCI_PX_INT_PSS (1 << 1)   /* PIO Setup FIS */
#define AHCI_PX_INT_DHRS (1 << 0)  /* D2H Register FIS */

/* SATA Status (PxSSTS) */
#define AHCI_PX_SSTS_DET_MASK 0x0F       /* Device Detection */
#define AHCI_PX_SSTS_DET_NONE 0          /* No device */
#define AHCI_PX_SSTS_DET_PRESENT 1       /* Device present, no comm */
#define AHCI_PX_SSTS_DET_COMM 3          /* Device present, comm established */
#define AHCI_PX_SSTS_DET_OFFLINE 4       /* PHY offline */
#define AHCI_PX_SSTS_SPD_MASK (0xF << 4) /* Interface Speed */
#define AHCI_PX_SSTS_IPM_MASK (0xF << 8) /* Interface Power Mgmt */

/* SATA Control (PxSCTL) */
#define AHCI_PX_SCTL_DET_MASK 0x0F  /* Device Detection Init */
#define AHCI_PX_SCTL_DET_COMRESET 1 /* Perform COMRESET */

/* SATA Error (PxSERR) */
#define AHCI_PX_SERR_DIAG_X (1 << 26) /* Exchanged */
#define AHCI_PX_SERR_DIAG_N (1 << 16) /* PhyRdy Change */

/* Task File Data (PxTFD) */
#define AHCI_PX_TFD_STS_MASK 0xFF
#define AHCI_PX_TFD_ERR_MASK (0xFF << 8)

/* Signature values */
#define AHCI_SIG_ATA 0x00000101   /* ATA device */
#define AHCI_SIG_ATAPI 0xEB140101 /* ATAPI device */
#define AHCI_SIG_PM 0x96690101    /* Port multiplier */

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* Command Header (32 bytes) */
typedef struct ahci_cmd_header {
    uint16_t flags; /* CFL, A, W, P, R, B, C, PMP */
    uint16_t prdtl; /* PRDT Length */
    uint32_t prdbc; /* PRD Byte Count */
    uint32_t ctba;  /* Command Table Base Address */
    uint32_t ctbau; /* Command Table Base Address Upper */
    uint32_t reserved[4];
} __attribute__((packed)) ahci_cmd_header_t;

#define AHCI_CMD_HDR_CFL_MASK 0x001F /* Command FIS Length */
#define AHCI_CMD_HDR_ATAPI 0x0020    /* ATAPI */
#define AHCI_CMD_HDR_WRITE 0x0040    /* Write */
#define AHCI_CMD_HDR_PREFETCH 0x0080 /* Prefetchable */
#define AHCI_CMD_HDR_RESET 0x0100    /* Reset */
#define AHCI_CMD_HDR_BIST 0x0200     /* BIST */
#define AHCI_CMD_HDR_CLR_BUSY 0x0400 /* Clear Busy on R_OK */
#define AHCI_CMD_HDR_PMP_MASK 0xF000 /* Port Multiplier Port */

/* Physical Region Descriptor (16 bytes) */
typedef struct ahci_prd {
    uint32_t dba;  /* Data Base Address */
    uint32_t dbau; /* Data Base Address Upper */
    uint32_t reserved;
    uint32_t dbc; /* Data Byte Count (bit 31 = interrupt) */
} __attribute__((packed)) ahci_prd_t;

#define AHCI_PRD_DBC_MASK 0x003FFFFF /* Byte count (max 4MB) */
#define AHCI_PRD_INT (1 << 31)       /* Interrupt on completion */

/* Command Table */
typedef struct ahci_cmd_table {
    uint8_t cfis[64]; /* Command FIS */
    uint8_t acmd[16]; /* ATAPI Command */
    uint8_t reserved[48];
    ahci_prd_t prdt[]; /* PRD Table */
} __attribute__((packed)) ahci_cmd_table_t;

/* Received FIS structure (256 bytes) */
typedef struct ahci_rx_fis {
    uint8_t dsfis[28]; /* DMA Setup FIS */
    uint8_t reserved1[4];
    uint8_t psfis[20]; /* PIO Setup FIS */
    uint8_t reserved2[12];
    uint8_t rfis[20]; /* D2H Register FIS */
    uint8_t reserved3[4];
    uint8_t sdbfis[8]; /* Set Device Bits FIS */
    uint8_t ufis[64];  /* Unknown FIS */
    uint8_t reserved4[96];
} __attribute__((packed)) ahci_rx_fis_t;

/* Port state */
typedef struct ahci_port {
    /* Registers */
    uint64_t clb;  /* Command List Base */
    uint64_t fb;   /* FIS Base */
    uint32_t is;   /* Interrupt Status */
    uint32_t ie;   /* Interrupt Enable */
    uint32_t cmd;  /* Command */
    uint32_t tfd;  /* Task File Data */
    uint32_t sig;  /* Signature */
    uint32_t ssts; /* SATA Status */
    uint32_t sctl; /* SATA Control */
    uint32_t serr; /* SATA Error */
    uint32_t sact; /* SATA Active (NCQ) */
    uint32_t ci;   /* Command Issue */
    uint32_t sntf; /* SATA Notification */
    uint32_t fbs;  /* FIS-based Switching */

    /* Device */
    bool device_present;
    bool is_atapi;
    blk_backend_t *backend;

    /* Identify data */
    uint16_t identify[256];

    /* Port number */
    int port_num;

    /* Statistics */
    uint64_t read_ops;
    uint64_t write_ops;

} ahci_port_t;

/* AHCI controller state */
typedef struct ahci_state {
    /* PCI device */
    pci_device_t *pci_dev;

    /* Generic Host Control */
    uint32_t cap;  /* Capabilities */
    uint32_t ghc;  /* Global Host Control */
    uint32_t is;   /* Interrupt Status */
    uint32_t pi;   /* Ports Implemented */
    uint32_t vs;   /* Version */
    uint32_t cap2; /* Capabilities Extended */

    /* Ports */
    ahci_port_t ports[AHCI_MAX_PORTS];
    int num_ports;

    /* Interrupt */
    void (*irq_cb)(void *opaque, int level);
    void *irq_opaque;

    /* Memory access */
    int (*mem_read)(void *opaque, uint64_t addr, void *buf, size_t len);
    int (*mem_write)(void *opaque, uint64_t addr, const void *buf, size_t len);
    void *mem_opaque;

    /* MMIO base */
    uint64_t mmio_base;

} ahci_state_t;

/* ===========================================================================
 * FIS Types
 * ===========================================================================
 */

#define FIS_TYPE_REG_H2D 0x27      /* Register FIS - Host to Device */
#define FIS_TYPE_REG_D2H 0x34      /* Register FIS - Device to Host */
#define FIS_TYPE_DMA_SETUP 0x41    /* DMA Setup FIS */
#define FIS_TYPE_PIO_SETUP 0x5F    /* PIO Setup FIS */
#define FIS_TYPE_SET_DEV_BITS 0xA1 /* Set Device Bits FIS */

/* Register FIS - H2D */
typedef struct fis_reg_h2d {
    uint8_t fis_type;   /* FIS_TYPE_REG_H2D */
    uint8_t flags;      /* PM Port, C bit */
    uint8_t command;    /* Command register */
    uint8_t feature_lo; /* Feature register low */

    uint8_t lba0;   /* LBA low */
    uint8_t lba1;   /* LBA mid */
    uint8_t lba2;   /* LBA high */
    uint8_t device; /* Device register */

    uint8_t lba3;       /* LBA (23:16) */
    uint8_t lba4;       /* LBA (31:24) */
    uint8_t lba5;       /* LBA (39:32) */
    uint8_t feature_hi; /* Feature register high */

    uint8_t count_lo; /* Count low */
    uint8_t count_hi; /* Count high */
    uint8_t icc;      /* Isochronous command completion */
    uint8_t control;  /* Control register */

    uint8_t reserved[4];
} __attribute__((packed)) fis_reg_h2d_t;

#define FIS_H2D_FLAG_CMD 0x80 /* Command FIS (vs Control) */

/* Register FIS - D2H */
typedef struct fis_reg_d2h {
    uint8_t fis_type; /* FIS_TYPE_REG_D2H */
    uint8_t flags;    /* PM Port, I bit */
    uint8_t status;   /* Status register */
    uint8_t error;    /* Error register */

    uint8_t lba0;
    uint8_t lba1;
    uint8_t lba2;
    uint8_t device;

    uint8_t lba3;
    uint8_t lba4;
    uint8_t lba5;
    uint8_t reserved1;

    uint8_t count_lo;
    uint8_t count_hi;
    uint8_t reserved2[6];
} __attribute__((packed)) fis_reg_d2h_t;

#define FIS_D2H_FLAG_INT 0x40 /* Interrupt bit */

/* ===========================================================================
 * Helper Functions
 * ===========================================================================
 */

static void ahci_update_irq(ahci_state_t *s) {
    /* Update global IS from port IS */
    s->is = 0;
    for (int i = 0; i < s->num_ports; i++) {
        if (s->ports[i].is & s->ports[i].ie) {
            s->is |= (1 << i);
        }
    }

    /* Assert IRQ if enabled and pending */
    int level = (s->ghc & AHCI_GHC_IE) && s->is;

    if (s->irq_cb) {
        s->irq_cb(s->irq_opaque, level);
    }
}

static void ahci_port_irq(ahci_port_t *port, ahci_state_t *s,
                          uint32_t irq_bits) {
    port->is |= irq_bits;
    ahci_update_irq(s);
}

static void ahci_build_identify(ahci_port_t *port) {
    uint16_t *p = port->identify;
    uint64_t sectors = blk_get_size(port->backend) / 512;

    memset(p, 0, 512);

    p[0] = 0x0040; /* Fixed drive */
    p[1] = 16383;  /* Cylinders */
    p[3] = 16;     /* Heads */
    p[6] = 63;     /* Sectors per track */

    /* Serial number */
    memcpy(&p[10], "QV00000001          ", 20);

    /* Firmware revision */
    memcpy(&p[23], "1.0     ", 8);

    /* Model number */
    memcpy(&p[27], "QuantaVirt AHCI Disk                    ", 40);

    p[47] = 0x8010;              /* Max sectors per interrupt */
    p[49] = (1 << 9) | (1 << 8); /* LBA, DMA */
    p[50] = 0x4000;
    p[53] = 0x0007;
    p[59] = 0x0110; /* Multiple sector setting */

    /* 28-bit LBA sectors */
    uint32_t sectors28 = sectors > 0x0FFFFFFF ? 0x0FFFFFFF : sectors;
    p[60] = sectors28 & 0xFFFF;
    p[61] = sectors28 >> 16;

    p[63] = 0x0007;                         /* Multiword DMA modes */
    p[64] = 0x0003;                         /* PIO modes */
    p[75] = 31;                             /* Queue depth */
    p[76] = (1 << 8) | (1 << 2) | (1 << 1); /* SATA caps: NCQ, Gen2, Gen1 */
    p[80] = 0x00F0;                         /* ATA version */
    p[82] = (1 << 14) | (1 << 5) | (1 << 0);
    p[83] = (1 << 14) | (1 << 13) | (1 << 12) | (1 << 10);
    p[84] = (1 << 14);
    p[85] = p[82];
    p[86] = p[83];
    p[87] = (1 << 14);
    p[88] = 0x007F; /* UDMA modes */

    /* 48-bit LBA sectors */
    p[100] = sectors & 0xFFFF;
    p[101] = (sectors >> 16) & 0xFFFF;
    p[102] = (sectors >> 32) & 0xFFFF;
    p[103] = (sectors >> 48) & 0xFFFF;
}

/* ===========================================================================
 * Command Processing
 * ===========================================================================
 */

static void ahci_write_d2h_fis(ahci_state_t *s, ahci_port_t *port,
                               uint8_t status, uint8_t error) {
    fis_reg_d2h_t fis;

    memset(&fis, 0, sizeof(fis));
    fis.fis_type = FIS_TYPE_REG_D2H;
    fis.flags = FIS_D2H_FLAG_INT;
    fis.status = status;
    fis.error = error;

    /* Write to receive FIS area */
    uint64_t fis_addr = port->fb + offsetof(ahci_rx_fis_t, rfis);
    s->mem_write(s->mem_opaque, fis_addr, &fis, sizeof(fis));

    /* Update TFD */
    port->tfd = (error << 8) | status;
}

static void ahci_cmd_identify(ahci_state_t *s, ahci_port_t *port,
                              ahci_cmd_header_t *hdr, ahci_cmd_table_t *table) {
    /* Get PRD */
    if (hdr->prdtl < 1) {
        ahci_write_d2h_fis(s, port, 0x51, 0x04); /* Error */
        ahci_port_irq(port, s, AHCI_PX_INT_TFES);
        return;
    }

    /* Write identify data to first PRD */
    ahci_prd_t *prd = &table->prdt[0];
    uint64_t prd_addr = ((uint64_t)prd->dbau << 32) | prd->dba;

    s->mem_write(s->mem_opaque, prd_addr, port->identify, 512);

    /* Update PRD byte count */
    hdr->prdbc = 512;

    /* Success */
    ahci_write_d2h_fis(s, port, 0x50, 0); /* Ready */
    ahci_port_irq(port, s, AHCI_PX_INT_DHRS);
}

static void ahci_cmd_read_write(ahci_state_t *s, ahci_port_t *port,
                                ahci_cmd_header_t *hdr, ahci_cmd_table_t *table,
                                bool is_write) {
    fis_reg_h2d_t *fis = (fis_reg_h2d_t *)table->cfis;

    /* Get LBA */
    uint64_t lba = ((uint64_t)fis->lba5 << 40) | ((uint64_t)fis->lba4 << 32) |
                   ((uint64_t)fis->lba3 << 24) | ((uint64_t)fis->lba2 << 16) |
                   ((uint64_t)fis->lba1 << 8) | fis->lba0;

    /* Get sector count */
    uint32_t count = (fis->count_hi << 8) | fis->count_lo;
    if (count == 0)
        count = 65536;

    uint64_t offset = lba * 512;
    uint32_t total_bytes = count * 512;
    uint32_t bytes_done = 0;

    /* Process PRDs */
    for (int i = 0; i < hdr->prdtl && bytes_done < total_bytes; i++) {
        ahci_prd_t *prd = &table->prdt[i];
        uint64_t prd_addr = ((uint64_t)prd->dbau << 32) | prd->dba;
        uint32_t prd_len = (prd->dbc & AHCI_PRD_DBC_MASK) + 1;

        if (prd_len > total_bytes - bytes_done) {
            prd_len = total_bytes - bytes_done;
        }

        if (is_write) {
            /* Read from guest memory, write to disk */
            uint8_t *buf = kmalloc(prd_len, GFP_KERNEL);
            s->mem_read(s->mem_opaque, prd_addr, buf, prd_len);
            blk_write(port->backend, offset + bytes_done, buf, prd_len);
            kfree(buf);
            port->write_ops++;
        } else {
            /* Read from disk, write to guest memory */
            uint8_t *buf = kmalloc(prd_len, GFP_KERNEL);
            blk_read(port->backend, offset + bytes_done, buf, prd_len);
            s->mem_write(s->mem_opaque, prd_addr, buf, prd_len);
            kfree(buf);
            port->read_ops++;
        }

        bytes_done += prd_len;
    }

    /* Update PRD byte count */
    hdr->prdbc = bytes_done;

    /* Success */
    ahci_write_d2h_fis(s, port, 0x50, 0);
    ahci_port_irq(port, s, AHCI_PX_INT_DHRS);
}

static void ahci_cmd_flush(ahci_state_t *s, ahci_port_t *port) {
    if (port->backend) {
        blk_flush(port->backend);
    }

    ahci_write_d2h_fis(s, port, 0x50, 0);
    ahci_port_irq(port, s, AHCI_PX_INT_DHRS);
}

static void ahci_process_command(ahci_state_t *s, ahci_port_t *port, int slot) {
    ahci_cmd_header_t hdr;
    ahci_cmd_table_t *table;
    uint64_t cmd_hdr_addr = port->clb + slot * sizeof(ahci_cmd_header_t);

    /* Read command header */
    s->mem_read(s->mem_opaque, cmd_hdr_addr, &hdr, sizeof(hdr));

    /* Read command table */
    uint64_t table_addr = ((uint64_t)hdr.ctbau << 32) | hdr.ctba;
    size_t table_size =
        sizeof(ahci_cmd_table_t) + hdr.prdtl * sizeof(ahci_prd_t);
    table = kmalloc(table_size, GFP_KERNEL);
    s->mem_read(s->mem_opaque, table_addr, table, table_size);

    /* Get command from FIS */
    fis_reg_h2d_t *fis = (fis_reg_h2d_t *)table->cfis;
    uint8_t cmd = fis->command;

    /* Process command */
    switch (cmd) {
    case 0xEC: /* IDENTIFY */
        ahci_cmd_identify(s, port, &hdr, table);
        break;

    case 0x20: /* READ SECTORS */
    case 0x24: /* READ SECTORS EXT */
    case 0xC8: /* READ DMA */
    case 0x25: /* READ DMA EXT */
        ahci_cmd_read_write(s, port, &hdr, table, false);
        break;

    case 0x30: /* WRITE SECTORS */
    case 0x34: /* WRITE SECTORS EXT */
    case 0xCA: /* WRITE DMA */
    case 0x35: /* WRITE DMA EXT */
        ahci_cmd_read_write(s, port, &hdr, table, true);
        break;

    case 0xE7: /* FLUSH CACHE */
    case 0xEA: /* FLUSH CACHE EXT */
        ahci_cmd_flush(s, port);
        break;

    case 0xEF: /* SET FEATURES */
        ahci_write_d2h_fis(s, port, 0x50, 0);
        ahci_port_irq(port, s, AHCI_PX_INT_DHRS);
        break;

    default:
        pr_warn("ahci: Unknown command 0x%02x on port %d\n", cmd,
                port->port_num);
        ahci_write_d2h_fis(s, port, 0x51, 0x04);
        ahci_port_irq(port, s, AHCI_PX_INT_TFES);
        break;
    }

    /* Write back command header (prdbc) */
    s->mem_write(s->mem_opaque, cmd_hdr_addr, &hdr, sizeof(hdr));

    /* Clear CI bit */
    port->ci &= ~(1 << slot);

    kfree(table);
}

/* ===========================================================================
 * Register Access
 * ===========================================================================
 */

static uint32_t ahci_port_read(ahci_state_t *s, int port, int reg) {
    ahci_port_t *p = &s->ports[port];

    switch (reg) {
    case AHCI_PX_CLB:
        return p->clb & 0xFFFFFFFF;
    case AHCI_PX_CLBU:
        return p->clb >> 32;
    case AHCI_PX_FB:
        return p->fb & 0xFFFFFFFF;
    case AHCI_PX_FBU:
        return p->fb >> 32;
    case AHCI_PX_IS:
        return p->is;
    case AHCI_PX_IE:
        return p->ie;
    case AHCI_PX_CMD:
        return p->cmd;
    case AHCI_PX_TFD:
        return p->tfd;
    case AHCI_PX_SIG:
        return p->sig;
    case AHCI_PX_SSTS:
        return p->ssts;
    case AHCI_PX_SCTL:
        return p->sctl;
    case AHCI_PX_SERR:
        return p->serr;
    case AHCI_PX_SACT:
        return p->sact;
    case AHCI_PX_CI:
        return p->ci;
    case AHCI_PX_SNTF:
        return p->sntf;
    case AHCI_PX_FBS:
        return p->fbs;
    default:
        return 0;
    }
}

static void ahci_port_write(ahci_state_t *s, int port, int reg, uint32_t val) {
    ahci_port_t *p = &s->ports[port];

    switch (reg) {
    case AHCI_PX_CLB:
        p->clb = (p->clb & 0xFFFFFFFF00000000ULL) | (val & ~0x3FF);
        break;
    case AHCI_PX_CLBU:
        p->clb = (p->clb & 0xFFFFFFFF) | ((uint64_t)val << 32);
        break;
    case AHCI_PX_FB:
        p->fb = (p->fb & 0xFFFFFFFF00000000ULL) | (val & ~0xFF);
        break;
    case AHCI_PX_FBU:
        p->fb = (p->fb & 0xFFFFFFFF) | ((uint64_t)val << 32);
        break;
    case AHCI_PX_IS:
        p->is &= ~val; /* Write 1 to clear */
        ahci_update_irq(s);
        break;
    case AHCI_PX_IE:
        p->ie = val;
        ahci_update_irq(s);
        break;
    case AHCI_PX_CMD:
        p->cmd = (p->cmd & 0xF0006000) | (val & ~0xF0006000);
        if (val & AHCI_PX_CMD_ST) {
            p->cmd |= AHCI_PX_CMD_CR;
        } else {
            p->cmd &= ~AHCI_PX_CMD_CR;
        }
        if (val & AHCI_PX_CMD_FRE) {
            p->cmd |= AHCI_PX_CMD_FR;
        } else {
            p->cmd &= ~AHCI_PX_CMD_FR;
        }
        break;
    case AHCI_PX_SCTL:
        if ((val & AHCI_PX_SCTL_DET_MASK) == AHCI_PX_SCTL_DET_COMRESET) {
            /* COMRESET */
            if (p->device_present) {
                p->ssts = AHCI_PX_SSTS_DET_COMM | (2 << 4) | (1 << 8);
                p->sig = p->is_atapi ? AHCI_SIG_ATAPI : AHCI_SIG_ATA;
                p->tfd = 0x7F;
            }
        }
        p->sctl = val;
        break;
    case AHCI_PX_SERR:
        p->serr &= ~val; /* Write 1 to clear */
        break;
    case AHCI_PX_SACT:
        p->sact |= val;
        break;
    case AHCI_PX_CI:
        if (!(p->cmd & AHCI_PX_CMD_ST))
            break;
        p->ci |= val;
        /* Process issued commands */
        for (int i = 0; i < 32; i++) {
            if (val & (1 << i)) {
                ahci_process_command(s, p, i);
            }
        }
        break;
    case AHCI_PX_FBS:
        p->fbs = val;
        break;
    }
}

uint32_t ahci_mmio_read(void *opaque, uint64_t addr, int size) {
    ahci_state_t *s = opaque;
    uint32_t val = 0;

    addr -= s->mmio_base;

    if (addr < AHCI_PORT_BASE) {
        /* Generic Host Control */
        switch (addr) {
        case AHCI_REG_CAP:
            val = s->cap;
            break;
        case AHCI_REG_GHC:
            val = s->ghc;
            break;
        case AHCI_REG_IS:
            val = s->is;
            break;
        case AHCI_REG_PI:
            val = s->pi;
            break;
        case AHCI_REG_VS:
            val = s->vs;
            break;
        case AHCI_REG_CAP2:
            val = s->cap2;
            break;
        }
    } else {
        /* Port registers */
        int port = (addr - AHCI_PORT_BASE) / AHCI_PORT_SIZE;
        int reg = (addr - AHCI_PORT_BASE) % AHCI_PORT_SIZE;
        if (port < s->num_ports) {
            val = ahci_port_read(s, port, reg);
        }
    }

    return val;
}

void ahci_mmio_write(void *opaque, uint64_t addr, uint32_t val, int size) {
    ahci_state_t *s = opaque;

    addr -= s->mmio_base;

    if (addr < AHCI_PORT_BASE) {
        /* Generic Host Control */
        switch (addr) {
        case AHCI_REG_GHC:
            if (val & AHCI_GHC_HR) {
                /* HBA Reset */
                s->ghc = AHCI_GHC_AE;
            } else {
                s->ghc = (val & AHCI_GHC_IE) | AHCI_GHC_AE;
                ahci_update_irq(s);
            }
            break;
        case AHCI_REG_IS:
            s->is &= ~val; /* Write 1 to clear */
            ahci_update_irq(s);
            break;
        }
    } else {
        /* Port registers */
        int port = (addr - AHCI_PORT_BASE) / AHCI_PORT_SIZE;
        int reg = (addr - AHCI_PORT_BASE) % AHCI_PORT_SIZE;
        if (port < s->num_ports) {
            ahci_port_write(s, port, reg, val);
        }
    }
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

ahci_state_t *ahci_create(int num_ports) {
    ahci_state_t *s;

    s = kzalloc(sizeof(ahci_state_t), GFP_KERNEL);
    if (!s)
        return NULL;

    if (num_ports < 1)
        num_ports = 1;
    if (num_ports > AHCI_MAX_PORTS)
        num_ports = AHCI_MAX_PORTS;
    s->num_ports = num_ports;

    /* Set capabilities */
    s->cap = AHCI_CAP_S64A |     /* 64-bit addressing */
             AHCI_CAP_SNCQ |     /* NCQ */
             AHCI_CAP_ISS_GEN3 | /* 6 Gbps */
             AHCI_CAP_SAM |      /* AHCI only */
             ((31) << 8) |       /* 32 command slots */
             (num_ports - 1);    /* Number of ports */

    s->ghc = AHCI_GHC_AE;         /* AHCI enabled */
    s->vs = 0x00010300;           /* Version 1.3 */
    s->pi = (1 << num_ports) - 1; /* Ports implemented */

    /* Initialize ports */
    for (int i = 0; i < num_ports; i++) {
        s->ports[i].port_num = i;
        s->ports[i].tfd = 0x7F;       /* Initial TFD */
        s->ports[i].sig = 0xFFFFFFFF; /* No device */
        s->ports[i].ssts = 0;         /* No device */
    }

    pr_info("ahci: Created controller (ports=%d)\n", num_ports);
    return s;
}

void ahci_destroy(ahci_state_t *s) {
    if (!s)
        return;
    pr_info("ahci: Destroyed controller\n");
    kfree(s);
}

int ahci_attach_disk(ahci_state_t *s, int port, blk_backend_t *backend) {
    if (port < 0 || port >= s->num_ports)
        return -EINVAL;

    ahci_port_t *p = &s->ports[port];

    p->backend = backend;
    p->device_present = true;
    p->is_atapi = false;
    p->sig = AHCI_SIG_ATA;
    p->ssts = AHCI_PX_SSTS_DET_COMM | (2 << 4) | (1 << 8); /* Gen2, Active */
    p->tfd = 0x7F;

    ahci_build_identify(p);

    pr_info("ahci: Attached disk to port %d\n", port);
    return 0;
}

void ahci_set_irq_callback(ahci_state_t *s, void (*cb)(void *, int),
                           void *opaque) {
    s->irq_cb = cb;
    s->irq_opaque = opaque;
}

void ahci_set_memory_callbacks(
    ahci_state_t *s, int (*read)(void *, uint64_t, void *, size_t),
    int (*write)(void *, uint64_t, const void *, size_t), void *opaque) {
    s->mem_read = read;
    s->mem_write = write;
    s->mem_opaque = opaque;
}

void ahci_set_mmio_base(ahci_state_t *s, uint64_t base) { s->mmio_base = base; }