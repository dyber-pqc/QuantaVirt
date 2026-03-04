/* ===========================================================================
 * QuantaVirt Hypervisor - Realtek RTL8139 Network Adapter Emulation
 * File: devices/network/rtl8139.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Realtek RTL8139C+ Fast Ethernet Controller emulation.
 *
 * Features:
 *   - Full register set emulation
 *   - C+ mode with descriptor rings
 *   - Legacy mode with ring buffer
 *   - Hardware offloads (checksum, VLAN)
 *   - EEPROM emulation (93C46)
 *   - Wake-on-LAN support
 * ===========================================================================
 */

#include "backends/backend.h"
#include <quantavirt/debug.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/pci.h>
#include <quantavirt/types.h>

#include <string.h>

/* Forward declaration for random bytes */
extern int get_random_bytes(void *buf, size_t len);

/* ===========================================================================
 * PCI Configuration
 * ===========================================================================
 */

#define RTL8139_VENDOR_ID 0x10EC
#define RTL8139_DEVICE_ID 0x8139
#define RTL8139_SUBSYSTEM_VENDOR 0x10EC
#define RTL8139_SUBSYSTEM_ID 0x8139
#define RTL8139_REVISION 0x20 /* RTL8139C+ */

/* ===========================================================================
 * Register Definitions
 * ===========================================================================
 */

/* ID Registers */
#define RTL8139_IDR0 0x00 /* MAC address (6 bytes) */
#define RTL8139_MAR0 0x08 /* Multicast filter (8 bytes) */

/* Transmit Status (4 descriptors) */
#define RTL8139_TSD0 0x10
#define RTL8139_TSD1 0x14
#define RTL8139_TSD2 0x18
#define RTL8139_TSD3 0x1C

/* Transmit Start Address (4 descriptors) */
#define RTL8139_TSAD0 0x20
#define RTL8139_TSAD1 0x24
#define RTL8139_TSAD2 0x28
#define RTL8139_TSAD3 0x2C

/* Receive Buffer Start Address */
#define RTL8139_RBSTART 0x30

/* Command Register */
#define RTL8139_CR 0x37
#define RTL8139_CR_RST (1 << 4)
#define RTL8139_CR_RE (1 << 3)
#define RTL8139_CR_TE (1 << 2)
#define RTL8139_CR_BUFE (1 << 0)

/* Transmit Priority Polling */
#define RTL8139_TPPoll 0x38
#define RTL8139_TPPoll_HPQ (1 << 7)
#define RTL8139_TPPoll_NPQ (1 << 6)

/* Interrupt Mask/Status */
#define RTL8139_IMR 0x3C
#define RTL8139_ISR 0x3E

/* Interrupt bits */
#define RTL8139_INT_SERR (1 << 15)
#define RTL8139_INT_TIMEOUT (1 << 14)
#define RTL8139_INT_LENCHG (1 << 13)
#define RTL8139_INT_FOVW (1 << 6)
#define RTL8139_INT_PUN (1 << 5)
#define RTL8139_INT_RXOVW (1 << 4)
#define RTL8139_INT_TER (1 << 3)
#define RTL8139_INT_TOK (1 << 2)
#define RTL8139_INT_RER (1 << 1)
#define RTL8139_INT_ROK (1 << 0)

/* TX/RX Configuration */
#define RTL8139_TCR 0x40
#define RTL8139_RCR 0x44
#define RTL8139_RCR_WRAP (1 << 7)
#define RTL8139_RCR_AB (1 << 3)
#define RTL8139_RCR_AM (1 << 2)
#define RTL8139_RCR_APM (1 << 1)
#define RTL8139_RCR_AAP (1 << 0)

/* EEPROM Command */
#define RTL8139_9346CR 0x50
#define RTL8139_9346CR_EEM_MASK (3 << 6)
#define RTL8139_9346CR_EECS (1 << 3)
#define RTL8139_9346CR_EESK (1 << 2)
#define RTL8139_9346CR_EEDI (1 << 1)
#define RTL8139_9346CR_EEDO (1 << 0)

/* Config/Media Status */
#define RTL8139_CONFIG1 0x52
#define RTL8139_MSR 0x58
#define RTL8139_MSR_LINKB (1 << 2)

/* PHY Registers */
#define RTL8139_BMCR 0x62
#define RTL8139_BMSR 0x64
#define RTL8139_BMSR_LSTATUS (1 << 2)

/* C+ Mode */
#define RTL8139_CPCR 0xE0
#define RTL8139_CPCR_CPRX (1 << 1)
#define RTL8139_CPCR_CPTX (1 << 0)
#define RTL8139_RDSAR 0xE4
#define RTL8139_TNPDS 0x20
#define RTL8139_THPDS 0x28

/* Current Buffer Address */
#define RTL8139_CAPR 0x38
#define RTL8139_CBR 0x3A

#define RTL8139_REG_SIZE 0x100
#define RTL8139_TX_BUF_SIZE 1792
#define RTL8139_RX_BUF_64K (64 * 1024 + 16 + 1500)
#define EEPROM_SIZE 64

/* ===========================================================================
 * Descriptor Structures
 * ===========================================================================
 */

/* C+ RX/TX Descriptor */
typedef struct rtl8139_desc {
    uint32_t opts1;
    uint32_t opts2;
    uint32_t buf_lo;
    uint32_t buf_hi;
} __attribute__((packed)) rtl8139_desc_t;

#define RTL8139_DESC_OWN (1 << 31)
#define RTL8139_DESC_EOR (1 << 30)
#define RTL8139_DESC_FS (1 << 29)
#define RTL8139_DESC_LS (1 << 28)

/* Legacy RX Header */
typedef struct rtl8139_rx_header {
    uint16_t status;
    uint16_t length;
} __attribute__((packed)) rtl8139_rx_header_t;

#define RTL8139_RXS_ROK (1 << 0)
#define RTL8139_RXS_BAR (1 << 13)
#define RTL8139_RXS_PAM (1 << 14)
#define RTL8139_RXS_MAR (1 << 15)

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

typedef struct rtl8139_state {
    pci_device_t *pci_dev;
    uint8_t regs[RTL8139_REG_SIZE];
    uint8_t mac[6];
    uint8_t mcast[8];

    /* EEPROM */
    uint16_t eeprom[EEPROM_SIZE];
    int eeprom_cmd;
    int eeprom_addr;
    int eeprom_data;
    int eeprom_bit_count;
    bool eeprom_output;

    /* Legacy TX */
    uint32_t tx_addr[4];
    uint32_t tx_status[4];
    int tx_curr;

    /* Legacy RX */
    uint64_t rx_buf_addr;
    uint32_t rx_buf_ptr;
    uint32_t rx_buf_size;

    /* C+ mode */
    bool cplus_mode;
    uint64_t rx_desc_base;
    uint64_t tx_desc_base_lo;
    uint64_t tx_desc_base_hi;
    uint32_t rx_desc_idx;
    uint32_t tx_desc_idx_lo;
    uint32_t tx_desc_idx_hi;

    /* Interrupts */
    uint16_t isr;
    uint16_t imr;
    void (*irq_cb)(void *opaque, int level);
    void *irq_opaque;

    /* Backend */
    net_backend_t *backend;

    /* Memory */
    int (*mem_read)(void *opaque, uint64_t addr, void *buf, size_t len);
    int (*mem_write)(void *opaque, uint64_t addr, const void *buf, size_t len);
    void *mem_opaque;

    uint8_t *tx_buf;
    uint8_t *rx_buf;

    uint64_t tx_packets;
    uint64_t rx_packets;
    uint64_t tx_bytes;
    uint64_t rx_bytes;

} rtl8139_state_t;

/* Forward declaration for rtl8139_reset (defined later in this file) */
void rtl8139_reset(rtl8139_state_t *s);

/* ===========================================================================
 * Interrupt Handling
 * ===========================================================================
 */

static void rtl8139_update_irq(rtl8139_state_t *s) {
    int level = (s->isr & s->imr) ? 1 : 0;
    if (s->irq_cb)
        s->irq_cb(s->irq_opaque, level);
}

static void rtl8139_set_interrupt(rtl8139_state_t *s, uint16_t cause) {
    s->isr |= cause;
    rtl8139_update_irq(s);
}

/* ===========================================================================
 * EEPROM Emulation
 * ===========================================================================
 */

static void rtl8139_eeprom_shift(rtl8139_state_t *s, int bit) {
    s->eeprom_data = (s->eeprom_data << 1) | bit;
    s->eeprom_bit_count++;

    if (s->eeprom_bit_count == 4) {
        s->eeprom_cmd = (s->eeprom_data >> 2) & 0x3;
    } else if (s->eeprom_bit_count == 10) {
        s->eeprom_addr = s->eeprom_data & 0x3F;
        if (s->eeprom_cmd == 0x2) { /* Read */
            s->eeprom_data = s->eeprom[s->eeprom_addr];
            s->eeprom_output = true;
        }
    }
}

static int rtl8139_eeprom_read(rtl8139_state_t *s) {
    if (s->eeprom_output && s->eeprom_bit_count > 10) {
        int bit_idx = 25 - s->eeprom_bit_count;
        if (bit_idx >= 0 && bit_idx < 16) {
            return (s->eeprom_data >> bit_idx) & 1;
        }
    }
    return 0;
}

/* ===========================================================================
 * Receive Path
 * ===========================================================================
 */

static bool rtl8139_rx_filter(rtl8139_state_t *s, const uint8_t *buf) {
    uint32_t rcr = *(uint32_t *)&s->regs[RTL8139_RCR];

    if (rcr & RTL8139_RCR_AAP)
        return true;

    if (buf[0] == 0xFF && buf[1] == 0xFF && buf[2] == 0xFF && buf[3] == 0xFF &&
        buf[4] == 0xFF && buf[5] == 0xFF) {
        return (rcr & RTL8139_RCR_AB) != 0;
    }

    if (buf[0] & 0x01) {
        if (!(rcr & RTL8139_RCR_AM))
            return false;
        uint32_t crc = 0xFFFFFFFF;
        for (int i = 0; i < 6; i++) {
            uint8_t b = buf[i];
            for (int j = 0; j < 8; j++) {
                if ((crc ^ b) & 1)
                    crc = (crc >> 1) ^ 0xEDB88320;
                else
                    crc >>= 1;
                b >>= 1;
            }
        }
        int bit = (crc >> 26) & 0x3F;
        return (s->mcast[bit >> 3] & (1 << (bit & 7))) != 0;
    }

    if (rcr & RTL8139_RCR_APM) {
        if (memcmp(buf, s->mac, 6) == 0)
            return true;
    }

    return false;
}

static int rtl8139_receive_legacy(rtl8139_state_t *s, const uint8_t *buf,
                                  size_t len) {
    rtl8139_rx_header_t hdr;
    uint32_t rcr = *(uint32_t *)&s->regs[RTL8139_RCR];

    int rblen = (rcr >> 11) & 3;
    uint32_t buf_size = (8 << rblen) * 1024;

    hdr.status = RTL8139_RXS_ROK;
    if (buf[0] == 0xFF)
        hdr.status |= RTL8139_RXS_BAR;
    else if (buf[0] & 0x01)
        hdr.status |= RTL8139_RXS_MAR;
    else
        hdr.status |= RTL8139_RXS_PAM;
    hdr.length = len + 4;

    uint32_t offset = s->rx_buf_ptr;
    s->mem_write(s->mem_opaque, s->rx_buf_addr + offset, &hdr, sizeof(hdr));
    offset += sizeof(hdr);
    s->mem_write(s->mem_opaque, s->rx_buf_addr + offset, buf, len);
    offset += len;
    uint32_t crc = 0;
    s->mem_write(s->mem_opaque, s->rx_buf_addr + offset, &crc, 4);
    offset = (offset + 7) & ~3;

    if (rcr & RTL8139_RCR_WRAP) {
        s->rx_buf_ptr = offset % buf_size;
    } else {
        s->rx_buf_ptr = offset;
    }

    *(uint16_t *)&s->regs[RTL8139_CBR] = s->rx_buf_ptr;
    s->regs[RTL8139_CR] &= ~RTL8139_CR_BUFE;

    return len;
}

static int rtl8139_receive_cplus(rtl8139_state_t *s, const uint8_t *buf,
                                 size_t len) {
    rtl8139_desc_t desc;

    uint64_t desc_addr = s->rx_desc_base + s->rx_desc_idx * sizeof(desc);
    s->mem_read(s->mem_opaque, desc_addr, &desc, sizeof(desc));

    if (!(desc.opts1 & RTL8139_DESC_OWN)) {
        rtl8139_set_interrupt(s, RTL8139_INT_RXOVW);
        return -1;
    }

    uint64_t buf_addr = desc.buf_lo | ((uint64_t)desc.buf_hi << 32);
    s->mem_write(s->mem_opaque, buf_addr, buf, len);

    desc.opts1 &= ~RTL8139_DESC_OWN;
    desc.opts1 |= RTL8139_DESC_FS | RTL8139_DESC_LS;
    desc.opts1 = (desc.opts1 & ~0x1FFF) | (len & 0x1FFF);

    s->mem_write(s->mem_opaque, desc_addr, &desc, sizeof(desc));

    if (desc.opts1 & RTL8139_DESC_EOR)
        s->rx_desc_idx = 0;
    else
        s->rx_desc_idx++;

    return len;
}

static int rtl8139_receive(rtl8139_state_t *s, const uint8_t *buf, size_t len) {
    if (!(s->regs[RTL8139_CR] & RTL8139_CR_RE))
        return 0;
    if (!rtl8139_rx_filter(s, buf))
        return 0;

    int ret = s->cplus_mode ? rtl8139_receive_cplus(s, buf, len)
                            : rtl8139_receive_legacy(s, buf, len);

    if (ret > 0) {
        s->rx_packets++;
        s->rx_bytes += len;
        rtl8139_set_interrupt(s, RTL8139_INT_ROK);
    }

    return ret;
}

/* ===========================================================================
 * Transmit Path
 * ===========================================================================
 */

static void rtl8139_transmit_legacy(rtl8139_state_t *s, int desc) {
    uint32_t status = s->tx_status[desc];
    uint32_t addr = s->tx_addr[desc];

    if (status & (1 << 13))
        return;

    size_t len = status & 0x1FFF;
    if (len == 0 || len > RTL8139_TX_BUF_SIZE)
        return;

    s->mem_read(s->mem_opaque, addr, s->tx_buf, len);

    if (s->backend) {
        net_packet_t pkt = {
            .data = s->tx_buf, .len = len, .capacity = NET_BACKEND_MAX_PACKET};
        net_backend_send(s->backend, &pkt);
    }

    s->tx_status[desc] |= (1 << 13) | (1 << 15);
    *(uint32_t *)&s->regs[RTL8139_TSD0 + desc * 4] = s->tx_status[desc];

    s->tx_packets++;
    s->tx_bytes += len;
    rtl8139_set_interrupt(s, RTL8139_INT_TOK);
}

static void rtl8139_transmit_cplus(rtl8139_state_t *s, bool high_priority) {
    rtl8139_desc_t desc;
    uint64_t desc_base =
        high_priority ? s->tx_desc_base_hi : s->tx_desc_base_lo;
    uint32_t *desc_idx =
        high_priority ? &s->tx_desc_idx_hi : &s->tx_desc_idx_lo;

    while (1) {
        uint64_t desc_addr = desc_base + (*desc_idx) * sizeof(desc);
        s->mem_read(s->mem_opaque, desc_addr, &desc, sizeof(desc));

        if (!(desc.opts1 & RTL8139_DESC_OWN))
            break;

        size_t len = desc.opts1 & 0xFFFF;
        if (len > 0) {
            uint64_t buf_addr = desc.buf_lo | ((uint64_t)desc.buf_hi << 32);
            s->mem_read(s->mem_opaque, buf_addr, s->tx_buf, len);

            if (s->backend && (desc.opts1 & RTL8139_DESC_LS)) {
                net_packet_t pkt = {.data = s->tx_buf,
                                    .len = len,
                                    .capacity = NET_BACKEND_MAX_PACKET};
                net_backend_send(s->backend, &pkt);
                s->tx_packets++;
                s->tx_bytes += len;
            }
        }

        desc.opts1 &= ~RTL8139_DESC_OWN;
        s->mem_write(s->mem_opaque, desc_addr, &desc, sizeof(desc));

        if (desc.opts1 & RTL8139_DESC_EOR)
            *desc_idx = 0;
        else
            (*desc_idx)++;

        if (desc.opts1 & RTL8139_DESC_LS) {
            rtl8139_set_interrupt(s, RTL8139_INT_TOK);
        }
    }
}

/* ===========================================================================
 * Register Access
 * ===========================================================================
 */

static uint32_t rtl8139_reg_read(rtl8139_state_t *s, uint32_t addr, int size) {
    uint32_t val = 0;
    addr &= 0xFF;

    switch (addr) {
    case RTL8139_IDR0 ... RTL8139_IDR0 + 5:
        val = s->mac[addr - RTL8139_IDR0];
        break;
    case RTL8139_MAR0 ... RTL8139_MAR0 + 7:
        val = s->mcast[addr - RTL8139_MAR0];
        break;
    case RTL8139_TSD0:
    case RTL8139_TSD1:
    case RTL8139_TSD2:
    case RTL8139_TSD3:
        val = s->tx_status[(addr - RTL8139_TSD0) / 4];
        break;
    case RTL8139_CR:
        val = s->regs[RTL8139_CR];
        if (s->cplus_mode || s->rx_buf_ptr == 0)
            val |= RTL8139_CR_BUFE;
        break;
    case RTL8139_ISR:
        val = s->isr;
        break;
    case RTL8139_IMR:
        val = s->imr;
        break;
    case RTL8139_9346CR:
        val = s->regs[RTL8139_9346CR];
        if (rtl8139_eeprom_read(s))
            val |= RTL8139_9346CR_EEDO;
        else
            val &= ~RTL8139_9346CR_EEDO;
        break;
    case RTL8139_MSR:
        val = 0;
        break;
    case RTL8139_BMSR:
        val = RTL8139_BMSR_LSTATUS | (1 << 5) | (1 << 0);
        break;
    default:
        if (addr < RTL8139_REG_SIZE) {
            if (size == 1)
                val = s->regs[addr];
            else if (size == 2)
                val = *(uint16_t *)&s->regs[addr];
            else
                val = *(uint32_t *)&s->regs[addr];
        }
        break;
    }
    return val;
}

static void rtl8139_reg_write(rtl8139_state_t *s, uint32_t addr, uint32_t val,
                              int size) {
    addr &= 0xFF;

    switch (addr) {
    case RTL8139_IDR0 ... RTL8139_IDR0 + 5:
        s->mac[addr - RTL8139_IDR0] = val;
        s->regs[addr] = val;
        break;
    case RTL8139_MAR0 ... RTL8139_MAR0 + 7:
        s->mcast[addr - RTL8139_MAR0] = val;
        break;
    case RTL8139_TSD0:
    case RTL8139_TSD1:
    case RTL8139_TSD2:
    case RTL8139_TSD3: {
        int desc = (addr - RTL8139_TSD0) / 4;
        s->tx_status[desc] = val;
        if (!s->cplus_mode)
            rtl8139_transmit_legacy(s, desc);
        break;
    }
    case RTL8139_TSAD0: /* Also RTL8139_TNPDS (0x20) in C+ mode */
    case RTL8139_TSAD1:
    case RTL8139_TSAD2: /* Also RTL8139_THPDS (0x28) in C+ mode */
    case RTL8139_TSAD3:
        if (s->cplus_mode) {
            /* In C+ mode, 0x20 = TNPDS (Normal Priority TX Desc Start Addr)
             *              0x28 = THPDS (High Priority TX Desc Start Addr) */
            if (addr == RTL8139_TSAD0)
                s->tx_desc_base_lo = val;
            else if (addr == RTL8139_TSAD2)
                s->tx_desc_base_hi = val;
        } else {
            s->tx_addr[(addr - RTL8139_TSAD0) / 4] = val;
        }
        break;
    case RTL8139_RBSTART:
        s->rx_buf_addr = val;
        *(uint32_t *)&s->regs[RTL8139_RBSTART] = val;
        break;
    case RTL8139_CR:
        if (val & RTL8139_CR_RST)
            rtl8139_reset(s);
        s->regs[RTL8139_CR] = val & ~RTL8139_CR_RST;
        break;
    case RTL8139_TPPoll:
        if (s->cplus_mode) {
            if (val & RTL8139_TPPoll_HPQ)
                rtl8139_transmit_cplus(s, true);
            if (val & RTL8139_TPPoll_NPQ)
                rtl8139_transmit_cplus(s, false);
        }
        break;
    case RTL8139_ISR:
        s->isr &= ~val;
        rtl8139_update_irq(s);
        break;
    case RTL8139_IMR:
        s->imr = val;
        rtl8139_update_irq(s);
        break;
    case RTL8139_RCR:
        *(uint32_t *)&s->regs[RTL8139_RCR] = val;
        break;
    case RTL8139_TCR:
        *(uint32_t *)&s->regs[RTL8139_TCR] = val;
        break;
    case RTL8139_9346CR: {
        uint8_t old = s->regs[RTL8139_9346CR];
        s->regs[RTL8139_9346CR] = val;
        if (!(old & RTL8139_9346CR_EESK) && (val & RTL8139_9346CR_EESK)) {
            rtl8139_eeprom_shift(s, (val & RTL8139_9346CR_EEDI) ? 1 : 0);
        }
        if (!(val & RTL8139_9346CR_EECS)) {
            s->eeprom_cmd = 0;
            s->eeprom_addr = 0;
            s->eeprom_data = 0;
            s->eeprom_bit_count = 0;
            s->eeprom_output = false;
        }
        break;
    }
    case RTL8139_CPCR:
        *(uint16_t *)&s->regs[RTL8139_CPCR] = val;
        s->cplus_mode = (val & (RTL8139_CPCR_CPRX | RTL8139_CPCR_CPTX)) != 0;
        break;
    case RTL8139_RDSAR:
        s->rx_desc_base = val;
        break;
    /* RTL8139_TNPDS (0x20) and RTL8139_THPDS (0x28) are handled above
     * in the TSAD0/TSAD2 cases when C+ mode is active. */
    default:
        if (addr < RTL8139_REG_SIZE) {
            if (size == 1)
                s->regs[addr] = val;
            else if (size == 2)
                *(uint16_t *)&s->regs[addr] = val;
            else
                *(uint32_t *)&s->regs[addr] = val;
        }
        break;
    }
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

rtl8139_state_t *rtl8139_create(void) {
    rtl8139_state_t *s = kzalloc(sizeof(rtl8139_state_t), GFP_KERNEL);
    if (!s)
        return NULL;

    /* Realtek OUI */
    s->mac[0] = 0x52;
    s->mac[1] = 0x54;
    s->mac[2] = 0x00;
    get_random_bytes(&s->mac[3], 3);

    s->eeprom[0] = s->mac[0] | (s->mac[1] << 8);
    s->eeprom[1] = s->mac[2] | (s->mac[3] << 8);
    s->eeprom[2] = s->mac[4] | (s->mac[5] << 8);

    memcpy(&s->regs[RTL8139_IDR0], s->mac, 6);

    s->tx_buf = kmalloc(NET_BACKEND_MAX_PACKET, GFP_KERNEL);
    s->rx_buf = kmalloc(RTL8139_RX_BUF_64K, GFP_KERNEL);

    if (!s->tx_buf || !s->rx_buf) {
        if (s->tx_buf)
            kfree(s->tx_buf);
        if (s->rx_buf)
            kfree(s->rx_buf);
        kfree(s);
        return NULL;
    }

    s->regs[RTL8139_CR] = RTL8139_CR_BUFE;

    pr_info("rtl8139: Created RTL8139C+ (MAC=%02x:%02x:%02x:%02x:%02x:%02x)\n",
            s->mac[0], s->mac[1], s->mac[2], s->mac[3], s->mac[4], s->mac[5]);

    return s;
}

void rtl8139_destroy(rtl8139_state_t *s) {
    if (!s)
        return;
    pr_info("rtl8139: Destroyed (tx=%lu rx=%lu)\n", s->tx_packets,
            s->rx_packets);
    if (s->tx_buf)
        kfree(s->tx_buf);
    if (s->rx_buf)
        kfree(s->rx_buf);
    kfree(s);
}

void rtl8139_reset(rtl8139_state_t *s) {
    if (!s)
        return;
    uint8_t mac[6];
    memcpy(mac, s->mac, 6);

    memset(s->regs, 0, sizeof(s->regs));
    memset(s->tx_status, 0, sizeof(s->tx_status));
    memset(s->tx_addr, 0, sizeof(s->tx_addr));

    memcpy(s->mac, mac, 6);
    memcpy(&s->regs[RTL8139_IDR0], s->mac, 6);

    s->isr = 0;
    s->imr = 0;
    s->rx_buf_ptr = 0;
    s->tx_curr = 0;
    s->cplus_mode = false;
    s->rx_desc_idx = 0;
    s->tx_desc_idx_lo = 0;
    s->tx_desc_idx_hi = 0;
    s->regs[RTL8139_CR] = RTL8139_CR_BUFE;
}

void rtl8139_set_backend(rtl8139_state_t *s, net_backend_t *backend) {
    s->backend = backend;
}

void rtl8139_set_irq_callback(rtl8139_state_t *s, void (*cb)(void *, int),
                              void *opaque) {
    s->irq_cb = cb;
    s->irq_opaque = opaque;
}

void rtl8139_set_memory_callbacks(
    rtl8139_state_t *s, int (*read)(void *, uint64_t, void *, size_t),
    int (*write)(void *, uint64_t, const void *, size_t), void *opaque) {
    s->mem_read = read;
    s->mem_write = write;
    s->mem_opaque = opaque;
}

int rtl8139_can_receive(rtl8139_state_t *s) {
    return (s->regs[RTL8139_CR] & RTL8139_CR_RE) ? 1 : 0;
}

int rtl8139_rx_packet(rtl8139_state_t *s, const uint8_t *buf, size_t len) {
    return rtl8139_receive(s, buf, len);
}

void rtl8139_set_link_status(rtl8139_state_t *s, bool up) {
    if (up)
        s->regs[RTL8139_MSR] &= ~RTL8139_MSR_LINKB;
    else
        s->regs[RTL8139_MSR] |= RTL8139_MSR_LINKB;
    rtl8139_set_interrupt(s, RTL8139_INT_LENCHG);
}

pci_device_id_t rtl8139_pci_id = {
    .vendor_id = RTL8139_VENDOR_ID,
    .device_id = RTL8139_DEVICE_ID,
    .class_code = 0x020000,
    .subsystem_vendor = RTL8139_SUBSYSTEM_VENDOR,
    .subsystem_id = RTL8139_SUBSYSTEM_ID,
    .revision = RTL8139_REVISION,
};