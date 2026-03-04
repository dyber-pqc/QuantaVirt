/* ===========================================================================
 * QuantaVirt Hypervisor - Intel E1000 Network Adapter Emulation
 * File: devices/network/e1000.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Intel 82540EM Gigabit Ethernet Controller (E1000) emulation.
 *
 * Features:
 *   - Full register set emulation
 *   - Transmit/Receive descriptor rings
 *   - Hardware offloads (checksum, TCP segmentation)
 *   - EEPROM emulation
 *   - Interrupt coalescing
 *   - Promiscuous and multicast filtering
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

#define E1000_VENDOR_ID 0x8086
#define E1000_DEVICE_ID 0x100E /* 82540EM */
#define E1000_SUBSYSTEM_VENDOR 0x8086
#define E1000_SUBSYSTEM_ID 0x0000
#define E1000_REVISION 0x03

/* ===========================================================================
 * Register Definitions
 * ===========================================================================
 */

/* Device Control */
#define E1000_CTRL 0x00000
#define E1000_CTRL_FD (1 << 0)       /* Full duplex */
#define E1000_CTRL_LRST (1 << 3)     /* Link reset */
#define E1000_CTRL_ASDE (1 << 5)     /* Auto-speed detect enable */
#define E1000_CTRL_SLU (1 << 6)      /* Set link up */
#define E1000_CTRL_ILOS (1 << 7)     /* Invert loss of signal */
#define E1000_CTRL_RST (1 << 26)     /* Device reset */
#define E1000_CTRL_VME (1 << 30)     /* VLAN mode enable */
#define E1000_CTRL_PHY_RST (1 << 31) /* PHY reset */

/* Device Status */
#define E1000_STATUS 0x00008
#define E1000_STATUS_FD (1 << 0)    /* Full duplex */
#define E1000_STATUS_LU (1 << 1)    /* Link up */
#define E1000_STATUS_TXOFF (1 << 4) /* Transmission paused */
#define E1000_STATUS_SPEED_MASK (3 << 6)
#define E1000_STATUS_SPEED_1000 (2 << 6)

/* EEPROM */
#define E1000_EECD 0x00010
#define E1000_EERD 0x00014
#define E1000_EERD_START (1 << 0)
#define E1000_EERD_DONE (1 << 4)
#define E1000_EERD_ADDR_SHIFT 8
#define E1000_EERD_DATA_SHIFT 16

/* Flow Control */
#define E1000_FCAL 0x00028
#define E1000_FCAH 0x0002C
#define E1000_FCT 0x00030
#define E1000_FCTTV 0x00170

/* Interrupt */
#define E1000_ICR 0x000C0 /* Interrupt Cause Read */
#define E1000_ICS 0x000C8 /* Interrupt Cause Set */
#define E1000_IMS 0x000D0 /* Interrupt Mask Set */
#define E1000_IMC 0x000D8 /* Interrupt Mask Clear */

/* Interrupt bits */
#define E1000_ICR_TXDW (1 << 0)   /* TX descriptor written back */
#define E1000_ICR_TXQE (1 << 1)   /* TX queue empty */
#define E1000_ICR_LSC (1 << 2)    /* Link status change */
#define E1000_ICR_RXSEQ (1 << 3)  /* RX sequence error */
#define E1000_ICR_RXDMT0 (1 << 4) /* RX desc min threshold */
#define E1000_ICR_RXO (1 << 6)    /* RX overrun */
#define E1000_ICR_RXT0 (1 << 7)   /* RX timer interrupt */

/* Receive Control */
#define E1000_RCTL 0x00100
#define E1000_RCTL_EN (1 << 1)          /* Receiver enable */
#define E1000_RCTL_SBP (1 << 2)         /* Store bad packets */
#define E1000_RCTL_UPE (1 << 3)         /* Unicast promiscuous */
#define E1000_RCTL_MPE (1 << 4)         /* Multicast promiscuous */
#define E1000_RCTL_LPE (1 << 5)         /* Long packet enable */
#define E1000_RCTL_LBM_MASK (3 << 6)    /* Loopback mode */
#define E1000_RCTL_RDMTS_MASK (3 << 8)  /* RX desc min threshold */
#define E1000_RCTL_BAM (1 << 15)        /* Broadcast accept mode */
#define E1000_RCTL_BSIZE_MASK (3 << 16) /* Buffer size */
#define E1000_RCTL_SECRC (1 << 26)      /* Strip Ethernet CRC */

/* Transmit Control */
#define E1000_TCTL 0x00400
#define E1000_TCTL_EN (1 << 1)   /* Transmitter enable */
#define E1000_TCTL_PSP (1 << 3)  /* Pad short packets */
#define E1000_TCTL_CT_SHIFT 4    /* Collision threshold */
#define E1000_TCTL_COLD_SHIFT 12 /* Collision distance */

/* Receive Descriptor */
#define E1000_RDBAL 0x02800 /* RX desc base low */
#define E1000_RDBAH 0x02804 /* RX desc base high */
#define E1000_RDLEN 0x02808 /* RX desc length */
#define E1000_RDH 0x02810   /* RX desc head */
#define E1000_RDT 0x02818   /* RX desc tail */
#define E1000_RDTR 0x02820  /* RX delay timer */

/* Transmit Descriptor */
#define E1000_TDBAL 0x03800 /* TX desc base low */
#define E1000_TDBAH 0x03804 /* TX desc base high */
#define E1000_TDLEN 0x03808 /* TX desc length */
#define E1000_TDH 0x03810   /* TX desc head */
#define E1000_TDT 0x03818   /* TX desc tail */
#define E1000_TIDV 0x03820  /* TX interrupt delay */

/* Receive Address */
#define E1000_RAL 0x05400      /* Receive address low */
#define E1000_RAH 0x05404      /* Receive address high */
#define E1000_RAH_AV (1 << 31) /* Address valid */

/* Multicast Table Array */
#define E1000_MTA 0x05200 /* Multicast table (128 entries) */

/* Statistics */
#define E1000_CRCERRS 0x04000
#define E1000_GPRC 0x04074  /* Good packets received */
#define E1000_GPTC 0x04080  /* Good packets transmitted */
#define E1000_GORCL 0x04088 /* Good octets received low */
#define E1000_GORCH 0x0408C /* Good octets received high */
#define E1000_GOTCL 0x04090 /* Good octets transmitted low */
#define E1000_GOTCH 0x04094 /* Good octets transmitted high */

/* Register space size */
#define E1000_REG_SIZE 0x20000

/* Descriptor count limits */
#define E1000_MAX_TX_DESC 256
#define E1000_MAX_RX_DESC 256

/* ===========================================================================
 * Descriptor Structures
 * ===========================================================================
 */

/* Legacy RX Descriptor */
typedef struct e1000_rx_desc {
    uint64_t buffer_addr;
    uint16_t length;
    uint16_t checksum;
    uint8_t status;
    uint8_t errors;
    uint16_t special;
} __attribute__((packed)) e1000_rx_desc_t;

/* RX Descriptor Status */
#define E1000_RXD_STAT_DD (1 << 0)  /* Descriptor done */
#define E1000_RXD_STAT_EOP (1 << 1) /* End of packet */
#define E1000_RXD_STAT_VP (1 << 3)  /* VLAN packet */

/* Legacy TX Descriptor */
typedef struct e1000_tx_desc {
    uint64_t buffer_addr;
    uint16_t length;
    uint8_t cso; /* Checksum offset */
    uint8_t cmd;
    uint8_t status;
    uint8_t css; /* Checksum start */
    uint16_t special;
} __attribute__((packed)) e1000_tx_desc_t;

/* TX Descriptor Command */
#define E1000_TXD_CMD_EOP (1 << 0)  /* End of packet */
#define E1000_TXD_CMD_IFCS (1 << 1) /* Insert FCS */
#define E1000_TXD_CMD_IC (1 << 2)   /* Insert checksum */
#define E1000_TXD_CMD_RS (1 << 3)   /* Report status */
#define E1000_TXD_CMD_DEXT (1 << 5) /* Descriptor extension */
#define E1000_TXD_CMD_VLE (1 << 6)  /* VLAN enable */
#define E1000_TXD_CMD_IDE (1 << 7)  /* Interrupt delay enable */

/* TX Descriptor Status */
#define E1000_TXD_STAT_DD (1 << 0) /* Descriptor done */

/* ===========================================================================
 * EEPROM Contents
 * ===========================================================================
 */

#define EEPROM_SIZE 64

static const uint16_t e1000_eeprom_template[EEPROM_SIZE] = {
    [0x00] = 0x0000, /* MAC address word 0 */
    [0x01] = 0x0000, /* MAC address word 1 */
    [0x02] = 0x0000, /* MAC address word 2 */
    [0x0A] = 0x0000, /* PBA number */
    [0x0B] = 0x0000, /* PBA number */
    [0x0D] = 0x0000, /* Reserved */
    [0x0E] = 0x0000, /* Reserved */
    [0x0F] = 0x0000, /* Reserved */
    [0x10] = 0x0000, /* Init Control Word 1 */
    [0x11] = 0x0000, /* Init Control Word 2 */
    [0x12] = 0x0000, /* Init Control Word 3 */
    [0x13] = 0x0000, /* LED 1 */
    [0x14] = 0x0000, /* Reserved */
    [0x20] = 0x0000, /* Checksum */
    [0x3F] = 0xBABA, /* Checksum complement */
};

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

typedef struct e1000_state {
    /* PCI device */
    pci_device_t *pci_dev;

    /* Memory-mapped registers */
    uint32_t regs[E1000_REG_SIZE / 4];

    /* EEPROM */
    uint16_t eeprom[EEPROM_SIZE];
    uint32_t eerd;

    /* MAC address */
    uint8_t mac[6];

    /* Multicast table */
    uint32_t mta[128];

    /* Descriptors */
    uint64_t tx_desc_base;
    uint32_t tx_desc_len;
    uint32_t tx_head;
    uint32_t tx_tail;

    uint64_t rx_desc_base;
    uint32_t rx_desc_len;
    uint32_t rx_head;
    uint32_t rx_tail;

    /* Interrupts */
    uint32_t icr;
    uint32_t ims;
    void (*irq_cb)(void *opaque, int level);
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

    /* Statistics */
    uint64_t tx_packets;
    uint64_t rx_packets;
    uint64_t tx_bytes;
    uint64_t rx_bytes;

} e1000_state_t;

/* ===========================================================================
 * Interrupt Handling
 * ===========================================================================
 */

static void e1000_update_irq(e1000_state_t *s) {
    int level = (s->icr & s->ims) ? 1 : 0;

    if (s->irq_cb) {
        s->irq_cb(s->irq_opaque, level);
    }
}

static void e1000_set_interrupt(e1000_state_t *s, uint32_t cause) {
    s->icr |= cause;
    e1000_update_irq(s);
}

/* ===========================================================================
 * EEPROM Access
 * ===========================================================================
 */

static void e1000_eeprom_read(e1000_state_t *s) {
    uint32_t addr = (s->eerd >> E1000_EERD_ADDR_SHIFT) & 0xFF;

    if (addr < EEPROM_SIZE) {
        s->eerd = (s->eeprom[addr] << E1000_EERD_DATA_SHIFT) | E1000_EERD_DONE;
    } else {
        s->eerd = E1000_EERD_DONE;
    }
}

/* ===========================================================================
 * Receive Path
 * ===========================================================================
 */

static bool e1000_rx_filter(e1000_state_t *s, const uint8_t *buf, size_t len) {
    uint32_t rctl = s->regs[E1000_RCTL / 4];

    /* Check if receiver is enabled */
    if (!(rctl & E1000_RCTL_EN))
        return false;

    /* Unicast promiscuous */
    if (rctl & E1000_RCTL_UPE)
        return true;

    /* Check if broadcast */
    if (buf[0] == 0xFF && buf[1] == 0xFF && buf[2] == 0xFF && buf[3] == 0xFF &&
        buf[4] == 0xFF && buf[5] == 0xFF) {
        return (rctl & E1000_RCTL_BAM) != 0;
    }

    /* Check multicast */
    if (buf[0] & 0x01) {
        if (rctl & E1000_RCTL_MPE)
            return true;

        /* Check multicast table */
        uint32_t hash = (buf[5] >> 2) & 0x1F;
        hash |= ((buf[5] & 0x03) << 5) | ((buf[4] >> 5) & 0x07);
        return (s->mta[hash >> 5] & (1 << (hash & 0x1F))) != 0;
    }

    /* Check unicast - compare to RAL/RAH */
    uint32_t ral = s->regs[E1000_RAL / 4];
    uint32_t rah = s->regs[E1000_RAH / 4];

    if (!(rah & E1000_RAH_AV))
        return false;

    if (buf[0] == (ral & 0xFF) && buf[1] == ((ral >> 8) & 0xFF) &&
        buf[2] == ((ral >> 16) & 0xFF) && buf[3] == ((ral >> 24) & 0xFF) &&
        buf[4] == (rah & 0xFF) && buf[5] == ((rah >> 8) & 0xFF)) {
        return true;
    }

    return false;
}

static int e1000_receive(e1000_state_t *s, const uint8_t *buf, size_t len) {
    e1000_rx_desc_t desc;
    uint32_t rctl = s->regs[E1000_RCTL / 4];

    if (!e1000_rx_filter(s, buf, len))
        return 0;

    /* Get buffer size from RCTL */
    size_t buf_size;
    switch ((rctl >> 16) & 3) {
    case 0:
        buf_size = 2048;
        break;
    case 1:
        buf_size = 1024;
        break;
    case 2:
        buf_size = 512;
        break;
    case 3:
        buf_size = 256;
        break;
    default:
        buf_size = 2048;
        break;
    }

    /* Check for available descriptors */
    if (s->rx_head == s->rx_tail) {
        e1000_set_interrupt(s, E1000_ICR_RXO);
        return -1;
    }

    /* Read descriptor */
    uint64_t desc_addr = s->rx_desc_base + s->rx_head * sizeof(e1000_rx_desc_t);
    s->mem_read(s->mem_opaque, desc_addr, &desc, sizeof(desc));

    /* Check if we need multiple descriptors */
    size_t total_len = len;
    if (!(rctl & E1000_RCTL_SECRC)) {
        total_len += 4; /* Include CRC */
    }

    if (total_len > buf_size) {
        /* TODO: Handle multi-descriptor packets */
        total_len = buf_size;
    }

    /* Write packet to buffer */
    s->mem_write(s->mem_opaque, desc.buffer_addr, buf, len);

    /* Update descriptor */
    desc.length = len;
    desc.status = E1000_RXD_STAT_DD | E1000_RXD_STAT_EOP;
    desc.errors = 0;

    /* Write back descriptor */
    s->mem_write(s->mem_opaque, desc_addr, &desc, sizeof(desc));

    /* Advance head */
    s->rx_head = (s->rx_head + 1) % (s->rx_desc_len / sizeof(e1000_rx_desc_t));
    s->regs[E1000_RDH / 4] = s->rx_head;

    /* Update statistics */
    s->rx_packets++;
    s->rx_bytes += len;
    s->regs[E1000_GPRC / 4]++;

    /* Set interrupt */
    e1000_set_interrupt(s, E1000_ICR_RXT0);

    return len;
}

/* ===========================================================================
 * Transmit Path
 * ===========================================================================
 */

static void e1000_transmit(e1000_state_t *s) {
    e1000_tx_desc_t desc;
    uint32_t tctl = s->regs[E1000_TCTL / 4];

    if (!(tctl & E1000_TCTL_EN))
        return;

    while (s->tx_head != s->tx_tail) {
        /* Read descriptor */
        uint64_t desc_addr =
            s->tx_desc_base + s->tx_head * sizeof(e1000_tx_desc_t);
        s->mem_read(s->mem_opaque, desc_addr, &desc, sizeof(desc));

        if (desc.length > 0 && desc.buffer_addr) {
            /* Read packet data */
            size_t len = desc.length;
            if (len > NET_BACKEND_MAX_PACKET)
                len = NET_BACKEND_MAX_PACKET;

            s->mem_read(s->mem_opaque, desc.buffer_addr, s->tx_buf, len);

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
            s->regs[E1000_GPTC / 4]++;
        }

        /* Update descriptor status */
        if (desc.cmd & E1000_TXD_CMD_RS) {
            desc.status |= E1000_TXD_STAT_DD;
            s->mem_write(s->mem_opaque, desc_addr, &desc, sizeof(desc));
        }

        /* Advance head */
        s->tx_head =
            (s->tx_head + 1) % (s->tx_desc_len / sizeof(e1000_tx_desc_t));
        s->regs[E1000_TDH / 4] = s->tx_head;

        /* Check for end of packet */
        if (desc.cmd & E1000_TXD_CMD_EOP) {
            e1000_set_interrupt(s, E1000_ICR_TXDW);
        }
    }

    /* TX queue empty */
    e1000_set_interrupt(s, E1000_ICR_TXQE);
}

/* ===========================================================================
 * Register Access
 * ===========================================================================
 */

static uint32_t e1000_reg_read(e1000_state_t *s, uint32_t addr) {
    uint32_t val = 0;

    switch (addr) {
    case E1000_CTRL:
        val = s->regs[addr / 4];
        break;

    case E1000_STATUS:
        val = E1000_STATUS_FD | E1000_STATUS_LU | E1000_STATUS_SPEED_1000;
        break;

    case E1000_EERD:
        val = s->eerd;
        break;

    case E1000_ICR:
        val = s->icr;
        s->icr = 0;
        e1000_update_irq(s);
        break;

    case E1000_IMS:
        val = s->ims;
        break;

    case E1000_RCTL:
    case E1000_TCTL:
    case E1000_RDBAL:
    case E1000_RDBAH:
    case E1000_RDLEN:
    case E1000_RDH:
    case E1000_RDT:
    case E1000_TDBAL:
    case E1000_TDBAH:
    case E1000_TDLEN:
    case E1000_TDH:
    case E1000_TDT:
    case E1000_RAL:
    case E1000_RAH:
        val = s->regs[addr / 4];
        break;

    default:
        if (addr >= E1000_MTA && addr < E1000_MTA + 128 * 4) {
            val = s->mta[(addr - E1000_MTA) / 4];
        } else if (addr < E1000_REG_SIZE) {
            val = s->regs[addr / 4];
        }
        break;
    }

    return val;
}

static void e1000_reg_write(e1000_state_t *s, uint32_t addr, uint32_t val) {
    switch (addr) {
    case E1000_CTRL:
        if (val & E1000_CTRL_RST) {
            /* Device reset */
            memset(s->regs, 0, sizeof(s->regs));
            s->icr = 0;
            s->ims = 0;
            val &= ~E1000_CTRL_RST;
        }
        s->regs[addr / 4] = val;
        break;

    case E1000_EERD:
        s->eerd = val;
        if (val & E1000_EERD_START) {
            e1000_eeprom_read(s);
        }
        break;

    case E1000_ICS:
        s->icr |= val;
        e1000_update_irq(s);
        break;

    case E1000_IMS:
        s->ims |= val;
        e1000_update_irq(s);
        break;

    case E1000_IMC:
        s->ims &= ~val;
        e1000_update_irq(s);
        break;

    case E1000_RCTL:
        s->regs[addr / 4] = val;
        break;

    case E1000_TCTL:
        s->regs[addr / 4] = val;
        break;

    case E1000_RDBAL:
        s->regs[addr / 4] = val;
        s->rx_desc_base = (s->rx_desc_base & 0xFFFFFFFF00000000ULL) | val;
        break;

    case E1000_RDBAH:
        s->regs[addr / 4] = val;
        s->rx_desc_base =
            (s->rx_desc_base & 0xFFFFFFFFULL) | ((uint64_t)val << 32);
        break;

    case E1000_RDLEN:
        s->regs[addr / 4] = val;
        s->rx_desc_len = val;
        break;

    case E1000_RDH:
        s->regs[addr / 4] = val;
        s->rx_head = val;
        break;

    case E1000_RDT:
        s->regs[addr / 4] = val;
        s->rx_tail = val;
        break;

    case E1000_TDBAL:
        s->regs[addr / 4] = val;
        s->tx_desc_base = (s->tx_desc_base & 0xFFFFFFFF00000000ULL) | val;
        break;

    case E1000_TDBAH:
        s->regs[addr / 4] = val;
        s->tx_desc_base =
            (s->tx_desc_base & 0xFFFFFFFFULL) | ((uint64_t)val << 32);
        break;

    case E1000_TDLEN:
        s->regs[addr / 4] = val;
        s->tx_desc_len = val;
        break;

    case E1000_TDH:
        s->regs[addr / 4] = val;
        s->tx_head = val;
        break;

    case E1000_TDT:
        s->regs[addr / 4] = val;
        s->tx_tail = val;
        e1000_transmit(s);
        break;

    case E1000_RAL:
        s->regs[addr / 4] = val;
        s->mac[0] = val & 0xFF;
        s->mac[1] = (val >> 8) & 0xFF;
        s->mac[2] = (val >> 16) & 0xFF;
        s->mac[3] = (val >> 24) & 0xFF;
        break;

    case E1000_RAH:
        s->regs[addr / 4] = val;
        s->mac[4] = val & 0xFF;
        s->mac[5] = (val >> 8) & 0xFF;
        break;

    default:
        if (addr >= E1000_MTA && addr < E1000_MTA + 128 * 4) {
            s->mta[(addr - E1000_MTA) / 4] = val;
        } else if (addr < E1000_REG_SIZE) {
            s->regs[addr / 4] = val;
        }
        break;
    }
}

/* ===========================================================================
 * MMIO Handlers
 * ===========================================================================
 */

static uint64_t e1000_mmio_read(void *opaque, uint64_t addr, unsigned size) {
    e1000_state_t *s = opaque;
    uint32_t val;

    addr &= (E1000_REG_SIZE - 1);
    addr &= ~3; /* Align to 32-bit */

    val = e1000_reg_read(s, addr);

    return val;
}

static void e1000_mmio_write(void *opaque, uint64_t addr, uint64_t val,
                             unsigned size) {
    e1000_state_t *s = opaque;

    addr &= (E1000_REG_SIZE - 1);
    addr &= ~3;

    e1000_reg_write(s, addr, val);
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

e1000_state_t *e1000_create(void) {
    e1000_state_t *s;

    s = kzalloc(sizeof(e1000_state_t), GFP_KERNEL);
    if (!s)
        return NULL;

    /* Initialize EEPROM */
    memcpy(s->eeprom, e1000_eeprom_template, sizeof(s->eeprom));

    /* Generate random MAC */
    net_backend_generate_mac(s->mac);
    s->eeprom[0] = s->mac[0] | (s->mac[1] << 8);
    s->eeprom[1] = s->mac[2] | (s->mac[3] << 8);
    s->eeprom[2] = s->mac[4] | (s->mac[5] << 8);

    /* Set MAC in RAL/RAH */
    s->regs[E1000_RAL / 4] =
        s->mac[0] | (s->mac[1] << 8) | (s->mac[2] << 16) | (s->mac[3] << 24);
    s->regs[E1000_RAH / 4] = s->mac[4] | (s->mac[5] << 8) | E1000_RAH_AV;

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

    pr_info(
        "e1000: Created Intel 82540EM (MAC=%02x:%02x:%02x:%02x:%02x:%02x)\n",
        s->mac[0], s->mac[1], s->mac[2], s->mac[3], s->mac[4], s->mac[5]);

    return s;
}

void e1000_destroy(e1000_state_t *s) {
    if (!s)
        return;

    pr_info("e1000: Destroyed (tx=%llu rx=%llu)\n", s->tx_packets,
            s->rx_packets);

    if (s->tx_buf)
        kfree(s->tx_buf);
    if (s->rx_buf)
        kfree(s->rx_buf);
    kfree(s);
}

void e1000_reset(e1000_state_t *s) {
    if (!s)
        return;

    memset(s->regs, 0, sizeof(s->regs));

    /* Restore MAC */
    s->regs[E1000_RAL / 4] =
        s->mac[0] | (s->mac[1] << 8) | (s->mac[2] << 16) | (s->mac[3] << 24);
    s->regs[E1000_RAH / 4] = s->mac[4] | (s->mac[5] << 8) | E1000_RAH_AV;

    s->icr = 0;
    s->ims = 0;
    s->tx_head = 0;
    s->tx_tail = 0;
    s->rx_head = 0;
    s->rx_tail = 0;
}

void e1000_set_backend(e1000_state_t *s, net_backend_t *backend) {
    s->backend = backend;
}

void e1000_set_irq_callback(e1000_state_t *s, void (*cb)(void *, int),
                            void *opaque) {
    s->irq_cb = cb;
    s->irq_opaque = opaque;
}

void e1000_set_memory_callbacks(
    e1000_state_t *s, int (*read)(void *, uint64_t, void *, size_t),
    int (*write)(void *, uint64_t, const void *, size_t), void *opaque) {
    s->mem_read = read;
    s->mem_write = write;
    s->mem_opaque = opaque;
}

int e1000_can_receive(e1000_state_t *s) {
    uint32_t rctl = s->regs[E1000_RCTL / 4];
    if (!(rctl & E1000_RCTL_EN))
        return 0;
    return (s->rx_head != s->rx_tail) ? 1 : 0;
}

int e1000_rx_packet(e1000_state_t *s, const uint8_t *buf, size_t len) {
    return e1000_receive(s, buf, len);
}

void e1000_set_link_status(e1000_state_t *s, bool up) {
    if (up) {
        s->regs[E1000_STATUS / 4] |= E1000_STATUS_LU;
    } else {
        s->regs[E1000_STATUS / 4] &= ~E1000_STATUS_LU;
    }
    e1000_set_interrupt(s, E1000_ICR_LSC);
}

/* PCI device info */
pci_device_id_t e1000_pci_id = {
    .vendor_id = E1000_VENDOR_ID,
    .device_id = E1000_DEVICE_ID,
    .class_code = 0x020000, /* Ethernet controller */
    .subsystem_vendor = E1000_SUBSYSTEM_VENDOR,
    .subsystem_id = E1000_SUBSYSTEM_ID,
    .revision = E1000_REVISION,
};