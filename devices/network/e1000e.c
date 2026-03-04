/* ===========================================================================
 * QuantaVirt Hypervisor - Intel E1000E Network Adapter Emulation
 * File: devices/network/e1000e.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Intel 82574L Gigabit Ethernet Controller (E1000E) emulation.
 *
 * Improvements over E1000:
 *   - MSI-X interrupt support
 *   - Enhanced descriptor formats
 *   - Receive Side Scaling (RSS)
 *   - Low latency interrupts
 *   - Improved power management
 * ===========================================================================
 */

#include "backends/backend.h"
#include <quantavirt/debug.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/pci.h>
#include <quantavirt/types.h>

#include <string.h>

/* ===========================================================================
 * PCI Configuration
 * ===========================================================================
 */

#define E1000E_VENDOR_ID 0x8086
#define E1000E_DEVICE_ID 0x10D3 /* 82574L */
#define E1000E_SUBSYSTEM_VENDOR 0x8086
#define E1000E_SUBSYSTEM_ID 0x0000
#define E1000E_REVISION 0x00

/* ===========================================================================
 * Register Definitions (additional to E1000)
 * ===========================================================================
 */

/* Device Control */
#define E1000E_CTRL 0x00000
#define E1000E_CTRL_EXT 0x00018

/* Extended Device Control */
#define E1000E_CTRL_EXT_IAME (1 << 27)  /* Interrupt auto mask enable */
#define E1000E_CTRL_EXT_EIAME (1 << 24) /* Extended interrupt auto mask */

/* Status */
#define E1000E_STATUS 0x00008

/* Interrupt */
#define E1000E_ICR 0x000C0
#define E1000E_ICS 0x000C8
#define E1000E_IMS 0x000D0
#define E1000E_IMC 0x000D8
#define E1000E_IAM 0x000E0 /* Interrupt auto mask */

/* Extended Interrupt */
#define E1000E_EICR 0x01580 /* Extended interrupt cause */
#define E1000E_EICS 0x01520 /* Extended interrupt cause set */
#define E1000E_EIMS 0x01524 /* Extended interrupt mask set */
#define E1000E_EIMC 0x01528 /* Extended interrupt mask clear */
#define E1000E_EIAC 0x0152C /* Extended interrupt auto clear */
#define E1000E_EIAM 0x01530 /* Extended interrupt auto mask */

/* MSI-X */
#define E1000E_IVAR 0x000E4      /* Interrupt vector allocation */
#define E1000E_IVAR_MISC 0x01700 /* Misc interrupt vector */

/* Receive */
#define E1000E_RCTL 0x00100
#define E1000E_RDBAL 0x02800
#define E1000E_RDBAH 0x02804
#define E1000E_RDLEN 0x02808
#define E1000E_RDH 0x02810
#define E1000E_RDT 0x02818
#define E1000E_RXDCTL 0x02828 /* RX descriptor control */
#define E1000E_SRRCTL 0x0280C /* Split/replication RX control */

/* Transmit */
#define E1000E_TCTL 0x00400
#define E1000E_TCTL_EXT 0x00404
#define E1000E_TDBAL 0x03800
#define E1000E_TDBAH 0x03804
#define E1000E_TDLEN 0x03808
#define E1000E_TDH 0x03810
#define E1000E_TDT 0x03818
#define E1000E_TXDCTL 0x03828 /* TX descriptor control */
#define E1000E_TARC0 0x03840  /* TX arbitration count */

/* RX/TX Descriptor Control */
#define E1000E_RXDCTL_ENABLE (1 << 25)
#define E1000E_TXDCTL_ENABLE (1 << 25)

/* SRRCTL Fields */
#define E1000E_SRRCTL_BSIZEPKT_SHIFT 10
#define E1000E_SRRCTL_BSIZEHDR_SHIFT 2
#define E1000E_SRRCTL_DESCTYPE_MASK (7 << 25)
#define E1000E_SRRCTL_DESCTYPE_ADV (1 << 25)

/* Receive Address */
#define E1000E_RAL 0x05400
#define E1000E_RAH 0x05404

/* RSS */
#define E1000E_MRQC 0x05818  /* Multiple RX queues command */
#define E1000E_RETA 0x05C00  /* Redirection table (128 bytes) */
#define E1000E_RSSRK 0x05C80 /* RSS random key (40 bytes) */

/* Statistic registers */
#define E1000E_GPRC 0x04074
#define E1000E_GPTC 0x04080
#define E1000E_GORCL 0x04088
#define E1000E_GORCH 0x0408C
#define E1000E_GOTCL 0x04090
#define E1000E_GOTCH 0x04094

/* Register space size */
#define E1000E_REG_SIZE 0x20000

/* MSI-X vectors */
#define E1000E_MSIX_VECTORS 5

/* ===========================================================================
 * Descriptor Structures
 * ===========================================================================
 */

/* Advanced RX Descriptor (Read) */
typedef struct e1000e_rx_desc_read {
    uint64_t pkt_addr;
    uint64_t hdr_addr;
} __attribute__((packed)) e1000e_rx_desc_read_t;

/* Advanced RX Descriptor (Write-Back) */
typedef struct e1000e_rx_desc_wb {
    uint32_t rss_hash;
    uint16_t ip_id;
    uint16_t checksum;
    uint32_t status_error;
    uint16_t length;
    uint16_t vlan;
} __attribute__((packed)) e1000e_rx_desc_wb_t;

/* RX Descriptor Status */
#define E1000E_RXD_STAT_DD (1 << 0)
#define E1000E_RXD_STAT_EOP (1 << 1)
#define E1000E_RXD_STAT_VP (1 << 3)
#define E1000E_RXD_STAT_UDPCS (1 << 4)
#define E1000E_RXD_STAT_TCPCS (1 << 5)
#define E1000E_RXD_STAT_IPCS (1 << 6)

/* Advanced TX Descriptor (Read) */
typedef struct e1000e_tx_desc_read {
    uint64_t buffer_addr;
    uint32_t cmd_type_len;
    uint32_t olinfo_status;
} __attribute__((packed)) e1000e_tx_desc_read_t;

/* Advanced TX Descriptor (Write-Back) */
typedef struct e1000e_tx_desc_wb {
    uint64_t rsvd;
    uint32_t nxtseq_seed;
    uint32_t status;
} __attribute__((packed)) e1000e_tx_desc_wb_t;

/* TX Descriptor Command */
#define E1000E_TXD_CMD_EOP (1 << 24)
#define E1000E_TXD_CMD_IFCS (1 << 25)
#define E1000E_TXD_CMD_RS (1 << 27)
#define E1000E_TXD_CMD_DEXT (1 << 29)
#define E1000E_TXD_CMD_VLE (1 << 30)
#define E1000E_TXD_CMD_TSE (1 << 31)

/* TX Descriptor Type */
#define E1000E_TXD_DTYP_DATA (3 << 20)

/* TX Status */
#define E1000E_TXD_STAT_DD (1 << 0)

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* MSI-X vector */
typedef struct e1000e_msix {
    bool enabled;
    uint64_t addr;
    uint32_t data;
    uint32_t ctrl;
} e1000e_msix_t;

typedef struct e1000e_state {
    /* PCI device */
    pci_device_t *pci_dev;

    /* Memory-mapped registers */
    uint32_t regs[E1000E_REG_SIZE / 4];

    /* MAC address */
    uint8_t mac[6];

    /* Descriptors */
    uint64_t tx_desc_base;
    uint32_t tx_desc_len;
    uint32_t tx_head;
    uint32_t tx_tail;

    uint64_t rx_desc_base;
    uint32_t rx_desc_len;
    uint32_t rx_head;
    uint32_t rx_tail;

    /* Descriptor format */
    bool adv_desc; /* Using advanced descriptors */

    /* Interrupts */
    uint32_t icr;
    uint32_t ims;
    uint32_t eicr;
    uint32_t eims;
    uint32_t ivar[4];

    /* MSI-X */
    e1000e_msix_t msix[E1000E_MSIX_VECTORS];
    bool msix_enabled;

    void (*irq_cb)(void *opaque, int vector, int level);
    void *irq_opaque;

    /* Network backend */
    net_backend_t *backend;

    /* Guest memory access */
    int (*mem_read)(void *opaque, uint64_t addr, void *buf, size_t len);
    int (*mem_write)(void *opaque, uint64_t addr, const void *buf, size_t len);
    void *mem_opaque;

    /* TX/RX buffers */
    uint8_t *tx_buf;
    uint8_t *rx_buf;

    /* RSS */
    uint8_t rss_key[40];
    uint8_t reta[128];

    /* Statistics */
    uint64_t tx_packets;
    uint64_t rx_packets;
    uint64_t tx_bytes;
    uint64_t rx_bytes;

} e1000e_state_t;

/* Forward declaration for e1000e_reset (defined later in this file) */
void e1000e_reset(e1000e_state_t *s);

/* ===========================================================================
 * Interrupt Handling
 * ===========================================================================
 */

static void e1000e_update_irq(e1000e_state_t *s) {
    if (s->msix_enabled) {
        /* MSI-X mode */
        for (int i = 0; i < E1000E_MSIX_VECTORS; i++) {
            if (s->msix[i].enabled && (s->eicr & (1 << i))) {
                if (s->irq_cb) {
                    s->irq_cb(s->irq_opaque, i, 1);
                }
            }
        }
    } else {
        /* Legacy/MSI mode */
        int level = (s->icr & s->ims) ? 1 : 0;
        if (s->irq_cb) {
            s->irq_cb(s->irq_opaque, 0, level);
        }
    }
}

static void e1000e_set_interrupt(e1000e_state_t *s, uint32_t cause) {
    s->icr |= cause;

    /* Map legacy interrupt to extended */
    if (cause & 0x80) {      /* RXT0 */
        s->eicr |= (1 << 0); /* RX queue 0 */
    }
    if (cause & 0x01) {      /* TXDW */
        s->eicr |= (1 << 1); /* TX queue 0 */
    }
    if (cause & 0x04) {      /* LSC */
        s->eicr |= (1 << 2); /* Other */
    }

    e1000e_update_irq(s);
}

/* ===========================================================================
 * Receive Path
 * ===========================================================================
 */

static int e1000e_receive_adv(e1000e_state_t *s, const uint8_t *buf,
                              size_t len) {
    e1000e_rx_desc_read_t desc_read;
    e1000e_rx_desc_wb_t desc_wb;

    /* Check for available descriptors */
    if (s->rx_head == s->rx_tail)
        return -1;

    /* Read descriptor */
    uint64_t desc_addr = s->rx_desc_base + s->rx_head * 16;
    s->mem_read(s->mem_opaque, desc_addr, &desc_read, sizeof(desc_read));

    /* Write packet to buffer */
    s->mem_write(s->mem_opaque, desc_read.pkt_addr, buf, len);

    /* Build write-back descriptor */
    memset(&desc_wb, 0, sizeof(desc_wb));
    desc_wb.status_error = E1000E_RXD_STAT_DD | E1000E_RXD_STAT_EOP;
    desc_wb.length = len;

    /* TODO: RSS hash calculation */
    desc_wb.rss_hash = 0;

    /* Write back descriptor */
    s->mem_write(s->mem_opaque, desc_addr, &desc_wb, sizeof(desc_wb));

    /* Advance head */
    s->rx_head = (s->rx_head + 1) % (s->rx_desc_len / 16);
    s->regs[E1000E_RDH / 4] = s->rx_head;

    /* Update statistics */
    s->rx_packets++;
    s->rx_bytes += len;

    return len;
}

static int e1000e_receive(e1000e_state_t *s, const uint8_t *buf, size_t len) {
    uint32_t rctl = s->regs[E1000E_RCTL / 4];

    /* Check if receiver is enabled */
    if (!(rctl & (1 << 1)))
        return 0;

    /* Check RX descriptor control */
    uint32_t rxdctl = s->regs[E1000E_RXDCTL / 4];
    if (!(rxdctl & E1000E_RXDCTL_ENABLE))
        return 0;

    /* Address filtering (simplified) */
    if (!(buf[0] & 0x01)) { /* Unicast */
        uint32_t ral = s->regs[E1000E_RAL / 4];
        uint32_t rah = s->regs[E1000E_RAH / 4];

        if (!(rah & (1 << 31)))
            return 0; /* Address not valid */

        if (buf[0] != (ral & 0xFF) || buf[1] != ((ral >> 8) & 0xFF) ||
            buf[2] != ((ral >> 16) & 0xFF) || buf[3] != ((ral >> 24) & 0xFF) ||
            buf[4] != (rah & 0xFF) || buf[5] != ((rah >> 8) & 0xFF)) {
            if (!(rctl & (1 << 3)))
                return 0; /* Unicast promiscuous disabled */
        }
    }

    int ret;
    if (s->adv_desc) {
        ret = e1000e_receive_adv(s, buf, len);
    } else {
        /* Legacy descriptor format */
        ret = e1000e_receive_adv(s, buf, len); /* Use same for now */
    }

    if (ret > 0) {
        e1000e_set_interrupt(s, 0x80); /* RXT0 */
    }

    return ret;
}

/* ===========================================================================
 * Transmit Path
 * ===========================================================================
 */

static void e1000e_transmit_adv(e1000e_state_t *s) {
    e1000e_tx_desc_read_t desc_read;
    e1000e_tx_desc_wb_t desc_wb;

    while (s->tx_head != s->tx_tail) {
        /* Read descriptor */
        uint64_t desc_addr = s->tx_desc_base + s->tx_head * 16;
        s->mem_read(s->mem_opaque, desc_addr, &desc_read, sizeof(desc_read));

        uint32_t cmd = desc_read.cmd_type_len;
        size_t len = cmd & 0xFFFF;

        if (len > 0 && desc_read.buffer_addr) {
            /* Read packet data */
            if (len > NET_BACKEND_MAX_PACKET)
                len = NET_BACKEND_MAX_PACKET;
            s->mem_read(s->mem_opaque, desc_read.buffer_addr, s->tx_buf, len);

            /* Send to backend */
            if (s->backend) {
                net_packet_t pkt = {
                    .data = s->tx_buf,
                    .len = len,
                    .capacity = NET_BACKEND_MAX_PACKET,
                };
                net_backend_send(s->backend, &pkt);
            }

            /* Update statistics */
            s->tx_packets++;
            s->tx_bytes += len;
        }

        /* Write back status */
        if (cmd & E1000E_TXD_CMD_RS) {
            memset(&desc_wb, 0, sizeof(desc_wb));
            desc_wb.status = E1000E_TXD_STAT_DD;
            s->mem_write(s->mem_opaque, desc_addr, &desc_wb, sizeof(desc_wb));
        }

        /* Advance head */
        s->tx_head = (s->tx_head + 1) % (s->tx_desc_len / 16);
        s->regs[E1000E_TDH / 4] = s->tx_head;

        /* Check for EOP */
        if (cmd & E1000E_TXD_CMD_EOP) {
            e1000e_set_interrupt(s, 0x01); /* TXDW */
        }
    }
}

static void e1000e_transmit(e1000e_state_t *s) {
    uint32_t tctl = s->regs[E1000E_TCTL / 4];

    if (!(tctl & (1 << 1)))
        return; /* TX not enabled */

    uint32_t txdctl = s->regs[E1000E_TXDCTL / 4];
    if (!(txdctl & E1000E_TXDCTL_ENABLE))
        return;

    e1000e_transmit_adv(s);
}

/* ===========================================================================
 * Register Access
 * ===========================================================================
 */

static uint32_t e1000e_reg_read(e1000e_state_t *s, uint32_t addr) {
    uint32_t val = 0;

    switch (addr) {
    case E1000E_CTRL:
    case E1000E_CTRL_EXT:
        val = s->regs[addr / 4];
        break;

    case E1000E_STATUS:
        val = (1 << 0) | (1 << 1) | (2 << 6); /* FD, LU, 1000Mbps */
        break;

    case E1000E_ICR:
        val = s->icr;
        s->icr = 0;
        e1000e_update_irq(s);
        break;

    case E1000E_IMS:
        val = s->ims;
        break;

    case E1000E_EICR:
        val = s->eicr;
        break;

    case E1000E_EIMS:
        val = s->eims;
        break;

    case E1000E_RCTL:
    case E1000E_TCTL:
    case E1000E_RDBAL:
    case E1000E_RDBAH:
    case E1000E_RDLEN:
    case E1000E_RDH:
    case E1000E_RDT:
    case E1000E_RXDCTL:
    case E1000E_SRRCTL:
    case E1000E_TDBAL:
    case E1000E_TDBAH:
    case E1000E_TDLEN:
    case E1000E_TDH:
    case E1000E_TDT:
    case E1000E_TXDCTL:
    case E1000E_RAL:
    case E1000E_RAH:
        val = s->regs[addr / 4];
        break;

    default:
        if (addr < E1000E_REG_SIZE) {
            val = s->regs[addr / 4];
        }
        break;
    }

    return val;
}

static void e1000e_reg_write(e1000e_state_t *s, uint32_t addr, uint32_t val) {
    switch (addr) {
    case E1000E_CTRL:
        if (val & (1 << 26)) { /* RST */
            e1000e_reset(s);
            val &= ~(1 << 26);
        }
        s->regs[addr / 4] = val;
        break;

    case E1000E_CTRL_EXT:
        s->regs[addr / 4] = val;
        break;

    case E1000E_ICS:
        s->icr |= val;
        e1000e_update_irq(s);
        break;

    case E1000E_IMS:
        s->ims |= val;
        e1000e_update_irq(s);
        break;

    case E1000E_IMC:
        s->ims &= ~val;
        e1000e_update_irq(s);
        break;

    case E1000E_EICS:
        s->eicr |= val;
        e1000e_update_irq(s);
        break;

    case E1000E_EIMS:
        s->eims |= val;
        e1000e_update_irq(s);
        break;

    case E1000E_EIMC:
        s->eims &= ~val;
        s->eicr &= ~val;
        e1000e_update_irq(s);
        break;

    case E1000E_RDBAL:
        s->regs[addr / 4] = val;
        s->rx_desc_base = (s->rx_desc_base & 0xFFFFFFFF00000000ULL) | val;
        break;

    case E1000E_RDBAH:
        s->regs[addr / 4] = val;
        s->rx_desc_base =
            (s->rx_desc_base & 0xFFFFFFFFULL) | ((uint64_t)val << 32);
        break;

    case E1000E_RDLEN:
        s->regs[addr / 4] = val;
        s->rx_desc_len = val;
        break;

    case E1000E_RDH:
        s->regs[addr / 4] = val;
        s->rx_head = val;
        break;

    case E1000E_RDT:
        s->regs[addr / 4] = val;
        s->rx_tail = val;
        break;

    case E1000E_RXDCTL:
        s->regs[addr / 4] = val;
        break;

    case E1000E_SRRCTL:
        s->regs[addr / 4] = val;
        s->adv_desc = (val & E1000E_SRRCTL_DESCTYPE_ADV) != 0;
        break;

    case E1000E_TDBAL:
        s->regs[addr / 4] = val;
        s->tx_desc_base = (s->tx_desc_base & 0xFFFFFFFF00000000ULL) | val;
        break;

    case E1000E_TDBAH:
        s->regs[addr / 4] = val;
        s->tx_desc_base =
            (s->tx_desc_base & 0xFFFFFFFFULL) | ((uint64_t)val << 32);
        break;

    case E1000E_TDLEN:
        s->regs[addr / 4] = val;
        s->tx_desc_len = val;
        break;

    case E1000E_TDH:
        s->regs[addr / 4] = val;
        s->tx_head = val;
        break;

    case E1000E_TDT:
        s->regs[addr / 4] = val;
        s->tx_tail = val;
        e1000e_transmit(s);
        break;

    case E1000E_TXDCTL:
        s->regs[addr / 4] = val;
        break;

    case E1000E_RAL:
        s->regs[addr / 4] = val;
        s->mac[0] = val & 0xFF;
        s->mac[1] = (val >> 8) & 0xFF;
        s->mac[2] = (val >> 16) & 0xFF;
        s->mac[3] = (val >> 24) & 0xFF;
        break;

    case E1000E_RAH:
        s->regs[addr / 4] = val;
        s->mac[4] = val & 0xFF;
        s->mac[5] = (val >> 8) & 0xFF;
        break;

    case E1000E_IVAR:
    case E1000E_IVAR + 4:
    case E1000E_IVAR + 8:
    case E1000E_IVAR + 12:
        s->ivar[(addr - E1000E_IVAR) / 4] = val;
        break;

    default:
        if (addr >= E1000E_RETA && addr < E1000E_RETA + 128) {
            int idx = (addr - E1000E_RETA);
            s->reta[idx] = val & 0xFF;
            s->reta[idx + 1] = (val >> 8) & 0xFF;
            s->reta[idx + 2] = (val >> 16) & 0xFF;
            s->reta[idx + 3] = (val >> 24) & 0xFF;
        } else if (addr >= E1000E_RSSRK && addr < E1000E_RSSRK + 40) {
            int idx = (addr - E1000E_RSSRK);
            s->rss_key[idx] = val & 0xFF;
            s->rss_key[idx + 1] = (val >> 8) & 0xFF;
            s->rss_key[idx + 2] = (val >> 16) & 0xFF;
            s->rss_key[idx + 3] = (val >> 24) & 0xFF;
        } else if (addr < E1000E_REG_SIZE) {
            s->regs[addr / 4] = val;
        }
        break;
    }
}

/* ===========================================================================
 * MMIO Handlers
 * ===========================================================================
 */

static uint64_t e1000e_mmio_read(void *opaque, uint64_t addr, unsigned size) {
    e1000e_state_t *s = opaque;

    addr &= (E1000E_REG_SIZE - 1);
    addr &= ~3;

    return e1000e_reg_read(s, addr);
}

static void e1000e_mmio_write(void *opaque, uint64_t addr, uint64_t val,
                              unsigned size) {
    e1000e_state_t *s = opaque;

    addr &= (E1000E_REG_SIZE - 1);
    addr &= ~3;

    e1000e_reg_write(s, addr, val);
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

e1000e_state_t *e1000e_create(void) {
    e1000e_state_t *s;

    s = kzalloc(sizeof(e1000e_state_t), GFP_KERNEL);
    if (!s)
        return NULL;

    /* Generate random MAC */
    net_backend_generate_mac(s->mac);

    /* Set MAC in RAL/RAH */
    s->regs[E1000E_RAL / 4] =
        s->mac[0] | (s->mac[1] << 8) | (s->mac[2] << 16) | (s->mac[3] << 24);
    s->regs[E1000E_RAH / 4] = s->mac[4] | (s->mac[5] << 8) | (1 << 31);

    /* Allocate buffers */
    s->tx_buf = kmalloc(NET_BACKEND_MAX_PACKET, GFP_KERNEL);
    s->rx_buf = kmalloc(NET_BACKEND_MAX_PACKET, GFP_KERNEL);

    if (!s->tx_buf || !s->rx_buf) {
        if (s->tx_buf)
            kfree(s->tx_buf);
        if (s->rx_buf)
            kfree(s->rx_buf);
        kfree(s);
        return NULL;
    }

    /* Default to advanced descriptors */
    s->adv_desc = true;

    pr_info(
        "e1000e: Created Intel 82574L (MAC=%02x:%02x:%02x:%02x:%02x:%02x)\n",
        s->mac[0], s->mac[1], s->mac[2], s->mac[3], s->mac[4], s->mac[5]);

    return s;
}

void e1000e_destroy(e1000e_state_t *s) {
    if (!s)
        return;

    pr_info("e1000e: Destroyed (tx=%lu rx=%lu)\n", s->tx_packets,
            s->rx_packets);

    if (s->tx_buf)
        kfree(s->tx_buf);
    if (s->rx_buf)
        kfree(s->rx_buf);
    kfree(s);
}

void e1000e_reset(e1000e_state_t *s) {
    if (!s)
        return;

    uint8_t mac[6];
    memcpy(mac, s->mac, 6);

    memset(s->regs, 0, sizeof(s->regs));

    memcpy(s->mac, mac, 6);
    s->regs[E1000E_RAL / 4] =
        s->mac[0] | (s->mac[1] << 8) | (s->mac[2] << 16) | (s->mac[3] << 24);
    s->regs[E1000E_RAH / 4] = s->mac[4] | (s->mac[5] << 8) | (1 << 31);

    s->icr = 0;
    s->ims = 0;
    s->eicr = 0;
    s->eims = 0;

    s->tx_head = 0;
    s->tx_tail = 0;
    s->rx_head = 0;
    s->rx_tail = 0;
}

void e1000e_set_backend(e1000e_state_t *s, net_backend_t *backend) {
    s->backend = backend;
}

void e1000e_set_irq_callback(e1000e_state_t *s, void (*cb)(void *, int, int),
                             void *opaque) {
    s->irq_cb = cb;
    s->irq_opaque = opaque;
}

void e1000e_set_memory_callbacks(
    e1000e_state_t *s, int (*read)(void *, uint64_t, void *, size_t),
    int (*write)(void *, uint64_t, const void *, size_t), void *opaque) {
    s->mem_read = read;
    s->mem_write = write;
    s->mem_opaque = opaque;
}

void e1000e_set_msix(e1000e_state_t *s, bool enabled) {
    s->msix_enabled = enabled;
}

int e1000e_can_receive(e1000e_state_t *s) {
    uint32_t rctl = s->regs[E1000E_RCTL / 4];
    if (!(rctl & (1 << 1)))
        return 0;
    return (s->rx_head != s->rx_tail) ? 1 : 0;
}

int e1000e_rx_packet(e1000e_state_t *s, const uint8_t *buf, size_t len) {
    return e1000e_receive(s, buf, len);
}

void e1000e_set_link_status(e1000e_state_t *s, bool up) {
    e1000e_set_interrupt(s, 0x04); /* LSC */
}

/* PCI device info */
pci_device_id_t e1000e_pci_id = {
    .vendor_id = E1000E_VENDOR_ID,
    .device_id = E1000E_DEVICE_ID,
    .class_code = 0x020000,
    .subsystem_vendor = E1000E_SUBSYSTEM_VENDOR,
    .subsystem_id = E1000E_SUBSYSTEM_ID,
    .revision = E1000E_REVISION,
};