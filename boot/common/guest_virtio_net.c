/* ===========================================================================
 * QuantaVirt Hypervisor - Guest VirtIO Network Device
 * File: boot/common/guest_virtio_net.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Minimal VirtIO-net device for guest Linux networking.
 * Supports loopback mode: TX packets are echoed back to RX queue.
 * Provides a valid network device for guest Linux networking
 * and loopback testing of the VirtIO-net data path.
 *
 * Follows the VirtIO console/blk pattern (PIO BARs + PCI).
 * ===========================================================================
 */

#include <boot/guest_virtio_net.h>
#include <boot/guest_mem_window.h>
#include <boot/types.h>
#include <boot/print.h>
#include <boot/memory.h>
#include <quantavirt/pci.h>
#include <quantavirt/virtio.h>

/* PIO registration (boot/common/device_init.c) */
extern int pio_register_region(void *pio, uint16_t base, uint16_t size,
    uint32_t (*read)(void *opaque, uint16_t offset, int size),
    void (*write)(void *opaque, uint16_t offset, uint32_t val, int size),
    void *opaque, const char *name, int priority);

/* VirtIO PCI transport (devices/virtio/virtio_pci.c) — opaque type */
typedef struct virtio_pci virtio_pci_t;
extern virtio_pci_t *virtio_pci_create(virtio_device_t *vdev);
extern void virtio_pci_set_bar_addr(virtio_pci_t *pci, int bar, uint64_t addr);
extern uint32_t virtio_pci_common_read(virtio_pci_t *pci, uint32_t offset, int size);
extern void virtio_pci_common_write(virtio_pci_t *pci, uint32_t offset,
                                     uint32_t val, int size);
extern uint8_t  virtio_pci_isr_read(virtio_pci_t *pci);
extern void     virtio_pci_notify_write(virtio_pci_t *pci, uint32_t offset,
                                         uint32_t val);
extern uint32_t virtio_pci_device_read(virtio_pci_t *pci, uint32_t offset,
                                        int size);
extern void     virtio_pci_device_write(virtio_pci_t *pci, uint32_t offset,
                                         uint32_t val, int size);
extern void virtio_pci_set_irq_callback(virtio_pci_t *pci,
                void (*cb)(void *, int), void *opaque);

/* PCI host accessor from device_init.c */
extern pci_host_t *device_get_pci_host(void);

/* ===========================================================================
 * VirtIO-net PIO BAR Addresses
 * ===========================================================================
 * Console: 0xC000-0xC2FF, Block: 0xD000-0xD3FF, Net: 0xE000-0xE3FF
 */

#define VNET_BAR0_BASE  0xE000   /* Common config (64 bytes) */
#define VNET_BAR0_SIZE  64
#define VNET_BAR1_BASE  0xE040   /* ISR status (4 bytes) */
#define VNET_BAR1_SIZE  4
#define VNET_BAR2_BASE  0xE100   /* Notify (256 bytes) */
#define VNET_BAR2_SIZE  256
#define VNET_BAR3_BASE  0xE200   /* Device config (256 bytes) */
#define VNET_BAR3_SIZE  256

/* ===========================================================================
 * VirtIO-net Device Config
 * ===========================================================================
 * struct virtio_net_config {
 *   uint8_t  mac[6];       // offset 0
 *   uint16_t status;       // offset 6
 *   uint16_t max_virtqueue_pairs; // offset 8
 *   uint16_t mtu;          // offset 10
 * };
 */

#define VIRTIO_NET_HDR_SIZE  12  /* virtio_net_hdr_v1 (no mergeable) */

/* ===========================================================================
 * Network Device State
 * ===========================================================================
 */

typedef struct {
    /* MAC address */
    uint8_t mac[6];

    /* VirtIO transport */
    virtio_device_t *virtio_dev;
    virtio_pci_t    *virtio_pci;
    pci_device_t    *pci_dev;

    /* TX queue tracking (set via config snooping) */
    uint64_t tx_desc_addr;
    uint64_t tx_avail_addr;
    uint64_t tx_used_addr;
    uint16_t tx_queue_size;
    uint16_t tx_last_avail_idx;
    bool     tx_queue_ready;

    /* RX queue tracking (set via config snooping) */
    uint64_t rx_desc_addr;
    uint64_t rx_avail_addr;
    uint64_t rx_used_addr;
    uint16_t rx_queue_size;
    uint16_t rx_last_avail_idx;
    bool     rx_queue_ready;
    bool     loopback_enabled;

    /* Stats */
    uint64_t tx_packets;
    uint64_t tx_bytes;
    uint64_t rx_packets;
    uint64_t rx_bytes;
} guest_vnet_t;

static guest_vnet_t g_vnet;

/* ===========================================================================
 * Guest Memory Helpers
 * ===========================================================================
 */

static void vnet_mem_read(uint64_t gpa, void *buf, size_t len)
{
    /* SECURITY: never read outside guest RAM (chokepoint). */
    if (!guest_mem_window_valid(gpa, len)) {
        memset(buf, 0, len);
        return;
    }
    memcpy(buf, guest_mem_window_host(gpa), len);
}

static void vnet_mem_write(uint64_t gpa, const void *buf, size_t len)
{
    /* SECURITY: never write outside guest RAM (chokepoint). */
    if (!guest_mem_window_valid(gpa, len))
        return;
    memcpy(guest_mem_window_host(gpa), buf, len);
}

/* ===========================================================================
 * VirtIO Device Ops
 * ===========================================================================
 */

/* VirtIO descriptor (in guest memory) */
typedef struct __attribute__((packed)) {
    uint64_t addr;
    uint32_t len;
    uint16_t flags;
    uint16_t next;
} vnet_vring_desc_t;

static void vnet_queue_notify(void *opaque, uint16_t queue_idx)
{
    guest_vnet_t *vnet = (guest_vnet_t *)opaque;

    /* Queue 0 = RX (nothing to do on RX notify)
     * Queue 1 = TX (loopback or sink) */
    if (queue_idx != 1)
        return;

    if (!vnet->tx_queue_ready)
        return;

    uint64_t desc_addr  = vnet->tx_desc_addr;
    uint64_t avail_addr = vnet->tx_avail_addr;
    uint64_t used_addr  = vnet->tx_used_addr;
    uint16_t queue_size = vnet->tx_queue_size;

    if (!desc_addr || !avail_addr || !used_addr || queue_size == 0)
        return;

    /* Read available ring idx */
    uint16_t avail_idx;
    vnet_mem_read(avail_addr + 2, &avail_idx, 2);

    /* Consume all available TX descriptors */
    while (vnet->tx_last_avail_idx != avail_idx) {
        uint16_t ring_idx = vnet->tx_last_avail_idx % queue_size;
        uint16_t desc_idx;
        vnet_mem_read(avail_addr + 4 + ring_idx * 2, &desc_idx, 2);

        /* Walk the descriptor chain, collect packet into local buffer */
        uint8_t pkt_buf[2048];
        uint32_t total_len = 0;
        uint16_t cur_idx = desc_idx;
        for (int i = 0; i < 16; i++) {  /* Safety limit */
            /* SECURITY: bound the guest-controlled descriptor index. */
            if (cur_idx >= queue_size)
                break;
            vnet_vring_desc_t desc;
            vnet_mem_read(desc_addr + cur_idx * sizeof(desc), &desc, sizeof(desc));

            /* Clamp the copy to the space left in pkt_buf. total_len is always
             * <= sizeof(pkt_buf) (see below), so this never underflows. */
            uint32_t copy_len = desc.len;
            if (copy_len > sizeof(pkt_buf) - total_len)
                copy_len = sizeof(pkt_buf) - total_len;
            if (copy_len > 0)
                vnet_mem_read(desc.addr, pkt_buf + total_len, copy_len);

            /* SECURITY: advance by the CLAMPED length, not the raw guest
             * desc.len. Advancing by desc.len let total_len exceed pkt_buf, so
             * the next `sizeof(pkt_buf) - total_len` underflowed into a ~4 GB
             * copy — a host stack overflow. */
            total_len += copy_len;
            if (!(desc.flags & VIRTQ_DESC_F_NEXT))
                break;
            cur_idx = desc.next;
        }

        vnet->tx_packets++;
        vnet->tx_bytes += total_len;

        /* Loopback: inject TX packet into RX queue */
        if (vnet->loopback_enabled && vnet->rx_queue_ready &&
            vnet->rx_desc_addr && vnet->rx_avail_addr &&
            vnet->rx_used_addr && vnet->rx_queue_size > 0) {

            uint16_t rx_avail_idx;
            vnet_mem_read(vnet->rx_avail_addr + 2, &rx_avail_idx, 2);

            /* Check if guest has posted an available RX buffer */
            if (vnet->rx_last_avail_idx != rx_avail_idx) {
                uint16_t rx_ring_idx = vnet->rx_last_avail_idx % vnet->rx_queue_size;
                uint16_t rx_desc_idx;
                vnet_mem_read(vnet->rx_avail_addr + 4 + rx_ring_idx * 2,
                              &rx_desc_idx, 2);

                /* Read RX descriptor for buffer address/size */
                vnet_vring_desc_t rx_desc;
                vnet_mem_read(vnet->rx_desc_addr + rx_desc_idx * sizeof(rx_desc),
                              &rx_desc, sizeof(rx_desc));

                /* Copy TX packet into RX buffer */
                uint32_t inject_len = total_len;
                if (inject_len > rx_desc.len)
                    inject_len = rx_desc.len;
                if (inject_len > sizeof(pkt_buf))
                    inject_len = sizeof(pkt_buf);
                vnet_mem_write(rx_desc.addr, pkt_buf, inject_len);

                /* Update RX used ring */
                uint16_t rx_used_idx;
                vnet_mem_read(vnet->rx_used_addr + 2, &rx_used_idx, 2);
                uint16_t rx_used_ring = rx_used_idx % vnet->rx_queue_size;

                uint32_t rx_elem[2] = { rx_desc_idx, inject_len };
                vnet_mem_write(vnet->rx_used_addr + 4 + rx_used_ring * 8,
                               rx_elem, 8);

                rx_used_idx++;
                vnet_mem_write(vnet->rx_used_addr + 2, &rx_used_idx, 2);

                vnet->rx_last_avail_idx++;
                vnet->rx_packets++;
                vnet->rx_bytes += inject_len;
            }
        }

        /* Add to TX used ring */
        uint16_t used_idx;
        vnet_mem_read(used_addr + 2, &used_idx, 2);
        uint16_t used_ring_idx = used_idx % queue_size;

        uint32_t used_elem[2] = { desc_idx, total_len };
        vnet_mem_write(used_addr + 4 + used_ring_idx * 8, used_elem, 8);

        used_idx++;
        vnet_mem_write(used_addr + 2, &used_idx, 2);

        vnet->tx_last_avail_idx++;
    }
}

static int vnet_get_config(void *opaque, uint32_t offset, void *buf,
                            uint32_t len)
{
    guest_vnet_t *vnet = (guest_vnet_t *)opaque;

    uint8_t config[16];
    memset(config, 0, sizeof(config));

    /* MAC address at offset 0 */
    memcpy(config + 0, vnet->mac, 6);

    /* Status at offset 6: VIRTIO_NET_S_LINK_UP = 1 */
    uint16_t status = 1;
    memcpy(config + 6, &status, 2);

    /* max_virtqueue_pairs at offset 8 */
    uint16_t max_pairs = 1;
    memcpy(config + 8, &max_pairs, 2);

    /* MTU at offset 10 */
    uint16_t mtu = 1500;
    memcpy(config + 10, &mtu, 2);

    /* SECURITY: guest-controlled offset/len. Never index past config (the
     * old clamp underflowed for offset > sizeof(config)). */
    if (offset >= sizeof(config)) {
        memset(buf, 0, len);
        return 0;
    }
    if (len > sizeof(config) - offset) {
        memset(buf, 0, len);
        len = (uint32_t)(sizeof(config) - offset);
    }

    memcpy(buf, config + offset, len);
    return 0;
}

static uint32_t vnet_get_config_size(void *opaque)
{
    (void)opaque;
    return 16;
}

static uint64_t vnet_get_features(void *opaque)
{
    (void)opaque;
    /* VIRTIO_NET_F_MAC(5) | VIRTIO_NET_F_STATUS(16) |
     * VIRTIO_NET_F_MTU(3) */
    return (1ULL << 5) | (1ULL << 16) | (1ULL << 3);
}

static void vnet_status_changed(void *opaque, uint8_t status)
{
    guest_vnet_t *vnet = (guest_vnet_t *)opaque;
    if (status == 0) {
        /* Reset */
        vnet->tx_queue_ready = false;
        vnet->tx_last_avail_idx = 0;
        vnet->rx_queue_ready = false;
        vnet->rx_last_avail_idx = 0;
    }
}

static virtio_ops_t vnet_ops = {
    .get_features    = vnet_get_features,
    .set_features    = NULL,
    .get_config      = vnet_get_config,
    .set_config      = NULL,
    .get_config_size = vnet_get_config_size,
    .reset           = NULL,
    .status_changed  = vnet_status_changed,
    .queue_notify    = vnet_queue_notify,
};

/* ===========================================================================
 * PIO BAR Wrappers
 * ===========================================================================
 */

/* Track which queue is selected for queue config snooping */
static uint16_t g_vnet_queue_sel;

static uint32_t vnet_bar0_read(void *opaque, uint16_t offset, int size)
{
    return virtio_pci_common_read((virtio_pci_t *)opaque, offset, size);
}

static void vnet_bar0_write(void *opaque, uint16_t offset, uint32_t val, int size)
{
    virtio_pci_common_write((virtio_pci_t *)opaque, offset, val, size);

    /* Snoop queue configuration writes (VirtIO PCI common config offsets) */
    switch (offset) {
    case 0x16: /* queue_select */
        g_vnet_queue_sel = (uint16_t)val;
        break;
    case 0x20: /* queue_desc_lo */
        if (g_vnet_queue_sel == 0) /* RX queue */
            g_vnet.rx_desc_addr = (g_vnet.rx_desc_addr & 0xFFFFFFFF00000000ULL) | val;
        else if (g_vnet_queue_sel == 1) /* TX queue */
            g_vnet.tx_desc_addr = (g_vnet.tx_desc_addr & 0xFFFFFFFF00000000ULL) | val;
        break;
    case 0x24: /* queue_desc_hi */
        if (g_vnet_queue_sel == 0)
            g_vnet.rx_desc_addr = (g_vnet.rx_desc_addr & 0x00000000FFFFFFFFULL) | ((uint64_t)val << 32);
        else if (g_vnet_queue_sel == 1)
            g_vnet.tx_desc_addr = (g_vnet.tx_desc_addr & 0x00000000FFFFFFFFULL) | ((uint64_t)val << 32);
        break;
    case 0x28: /* queue_avail_lo */
        if (g_vnet_queue_sel == 0)
            g_vnet.rx_avail_addr = (g_vnet.rx_avail_addr & 0xFFFFFFFF00000000ULL) | val;
        else if (g_vnet_queue_sel == 1)
            g_vnet.tx_avail_addr = (g_vnet.tx_avail_addr & 0xFFFFFFFF00000000ULL) | val;
        break;
    case 0x2C: /* queue_avail_hi */
        if (g_vnet_queue_sel == 0)
            g_vnet.rx_avail_addr = (g_vnet.rx_avail_addr & 0x00000000FFFFFFFFULL) | ((uint64_t)val << 32);
        else if (g_vnet_queue_sel == 1)
            g_vnet.tx_avail_addr = (g_vnet.tx_avail_addr & 0x00000000FFFFFFFFULL) | ((uint64_t)val << 32);
        break;
    case 0x30: /* queue_used_lo */
        if (g_vnet_queue_sel == 0)
            g_vnet.rx_used_addr = (g_vnet.rx_used_addr & 0xFFFFFFFF00000000ULL) | val;
        else if (g_vnet_queue_sel == 1)
            g_vnet.tx_used_addr = (g_vnet.tx_used_addr & 0xFFFFFFFF00000000ULL) | val;
        break;
    case 0x34: /* queue_used_hi */
        if (g_vnet_queue_sel == 0)
            g_vnet.rx_used_addr = (g_vnet.rx_used_addr & 0x00000000FFFFFFFFULL) | ((uint64_t)val << 32);
        else if (g_vnet_queue_sel == 1)
            g_vnet.tx_used_addr = (g_vnet.tx_used_addr & 0x00000000FFFFFFFFULL) | ((uint64_t)val << 32);
        break;
    case 0x18: /* queue_size */
        if (g_vnet_queue_sel == 0)
            g_vnet.rx_queue_size = (uint16_t)val;
        else if (g_vnet_queue_sel == 1)
            g_vnet.tx_queue_size = (uint16_t)val;
        break;
    case 0x1C: /* queue_enable */
        if (val & 1) {
            if (g_vnet_queue_sel == 0) {
                g_vnet.rx_queue_ready = true;
                g_vnet.rx_last_avail_idx = 0;
            } else if (g_vnet_queue_sel == 1) {
                g_vnet.tx_queue_ready = true;
                g_vnet.tx_last_avail_idx = 0;
            }
        }
        break;
    }
}

static uint32_t vnet_bar1_read(void *opaque, uint16_t offset, int size)
{
    (void)offset; (void)size;
    return (uint32_t)virtio_pci_isr_read((virtio_pci_t *)opaque);
}

static void vnet_bar1_write(void *opaque, uint16_t offset, uint32_t val, int size)
{
    (void)opaque; (void)offset; (void)val; (void)size;
}

static uint32_t vnet_bar2_read(void *opaque, uint16_t offset, int size)
{
    (void)opaque; (void)offset; (void)size;
    return 0;
}

static void vnet_bar2_write(void *opaque, uint16_t offset, uint32_t val, int size)
{
    (void)size;
    virtio_pci_notify_write((virtio_pci_t *)opaque, offset, val);
}

static uint32_t vnet_bar3_read(void *opaque, uint16_t offset, int size)
{
    return virtio_pci_device_read((virtio_pci_t *)opaque, offset, size);
}

static void vnet_bar3_write(void *opaque, uint16_t offset, uint32_t val, int size)
{
    virtio_pci_device_write((virtio_pci_t *)opaque, offset, val, size);
}

/* Guest memory callbacks for VirtIO framework */
static int vnet_guest_mem_read(void *opaque, uint64_t addr, void *buf, size_t len)
{
    (void)opaque;
    if (!guest_mem_window_valid(addr, len)) {
        memset(buf, 0, len);
        return -1;
    }
    memcpy(buf, guest_mem_window_host(addr), len);
    return 0;
}

static int vnet_guest_mem_write(void *opaque, uint64_t addr, const void *buf, size_t len)
{
    (void)opaque;
    if (!guest_mem_window_valid(addr, len))
        return -1;
    memcpy(guest_mem_window_host(addr), buf, len);
    return 0;
}

static void vnet_irq_noop(void *opaque, int level)
{
    (void)opaque; (void)level;
}

static const pci_device_ops_t vnet_pci_ops = {
    .config_read  = NULL,
    .config_write = NULL,
    .bar_read     = NULL,
    .bar_write    = NULL,
    .init         = NULL,
    .reset        = NULL,
    .destroy      = NULL,
};

/* ===========================================================================
 * Initialization
 * ===========================================================================
 */

int guest_virtio_net_init(const uint8_t *mac)
{
    int ret;
    pci_host_t *pci_host;

    pci_host = device_get_pci_host();
    if (!pci_host) {
        kprintf("[VNET] No PCI host, skipping VirtIO-net\n");
        return -1;
    }

    /* Initialize state */
    memset(&g_vnet, 0, sizeof(g_vnet));
    g_vnet_queue_sel = 0;
    g_vnet.loopback_enabled = true;

    /* Set MAC address */
    if (mac) {
        memcpy(g_vnet.mac, mac, 6);
    } else {
        /* Default MAC: 52:54:00:QV:01:00 */
        g_vnet.mac[0] = 0x52;
        g_vnet.mac[1] = 0x54;
        g_vnet.mac[2] = 0x00;
        g_vnet.mac[3] = 0xAA;
        g_vnet.mac[4] = 0x01;
        g_vnet.mac[5] = 0x00;
    }

    /* Create VirtIO device (type 1 = network, 2 queues: RX + TX) */
    g_vnet.virtio_dev = virtio_device_create(1, 2);
    if (!g_vnet.virtio_dev) {
        kprintf("[VNET] Failed to create VirtIO device\n");
        return -1;
    }

    virtio_device_set_ops(g_vnet.virtio_dev, &vnet_ops, &g_vnet);
    virtio_device_set_memory_callbacks(g_vnet.virtio_dev,
        vnet_guest_mem_read, vnet_guest_mem_write, NULL);

    /* Create VirtIO PCI transport */
    g_vnet.virtio_pci = virtio_pci_create(g_vnet.virtio_dev);
    if (!g_vnet.virtio_pci) {
        kprintf("[VNET] Failed to create VirtIO PCI transport\n");
        return -1;
    }

    /* Set BAR addresses */
    virtio_pci_set_bar_addr(g_vnet.virtio_pci, 0, VNET_BAR0_BASE);
    virtio_pci_set_bar_addr(g_vnet.virtio_pci, 1, VNET_BAR1_BASE);
    virtio_pci_set_bar_addr(g_vnet.virtio_pci, 2, VNET_BAR2_BASE);
    virtio_pci_set_bar_addr(g_vnet.virtio_pci, 3, VNET_BAR3_BASE);

    /* Register PIO regions */
    ret = pio_register_region(NULL, VNET_BAR0_BASE, VNET_BAR0_SIZE,
        vnet_bar0_read, vnet_bar0_write, g_vnet.virtio_pci, "vnet-common", 0);
    if (ret < 0) return ret;

    ret = pio_register_region(NULL, VNET_BAR1_BASE, VNET_BAR1_SIZE,
        vnet_bar1_read, vnet_bar1_write, g_vnet.virtio_pci, "vnet-isr", 0);
    if (ret < 0) return ret;

    ret = pio_register_region(NULL, VNET_BAR2_BASE, VNET_BAR2_SIZE,
        vnet_bar2_read, vnet_bar2_write, g_vnet.virtio_pci, "vnet-notify", 0);
    if (ret < 0) return ret;

    ret = pio_register_region(NULL, VNET_BAR3_BASE, VNET_BAR3_SIZE,
        vnet_bar3_read, vnet_bar3_write, g_vnet.virtio_pci, "vnet-devcfg", 0);
    if (ret < 0) return ret;

    /* Allocate PCI device at slot 3 */
    g_vnet.pci_dev = pci_device_alloc("virtio-net",
        0x1AF4, 0x1041, 0x02, 0x00, &vnet_pci_ops);
    if (!g_vnet.pci_dev) {
        kprintf("[VNET] Failed to allocate PCI device\n");
        return -1;
    }

    g_vnet.pci_dev->priv = g_vnet.virtio_pci;

    /* Set up I/O BAR entries */
    g_vnet.pci_dev->bars[0].base = VNET_BAR0_BASE;
    g_vnet.pci_dev->bars[0].size = VNET_BAR0_SIZE;
    g_vnet.pci_dev->bars[0].type = 1;
    g_vnet.pci_dev->bars[0].enabled = true;

    g_vnet.pci_dev->bars[1].base = VNET_BAR1_BASE;
    g_vnet.pci_dev->bars[1].size = VNET_BAR1_SIZE;
    g_vnet.pci_dev->bars[1].type = 1;
    g_vnet.pci_dev->bars[1].enabled = true;

    g_vnet.pci_dev->bars[2].base = VNET_BAR2_BASE;
    g_vnet.pci_dev->bars[2].size = VNET_BAR2_SIZE;
    g_vnet.pci_dev->bars[2].type = 1;
    g_vnet.pci_dev->bars[2].enabled = true;

    g_vnet.pci_dev->bars[3].base = VNET_BAR3_BASE;
    g_vnet.pci_dev->bars[3].size = VNET_BAR3_SIZE;
    g_vnet.pci_dev->bars[3].type = 1;
    g_vnet.pci_dev->bars[3].enabled = true;

    /* Write BAR values + sizing masks into raw PCI config space */
    uint32_t *cfg32 = (uint32_t *)g_vnet.pci_dev->config;
    uint32_t *wmk32 = (uint32_t *)g_vnet.pci_dev->wmask;
    cfg32[0x10/4] = (VNET_BAR0_BASE & 0xFFFC) | 0x01;
    wmk32[0x10/4] = ~(VNET_BAR0_SIZE - 1) & 0xFFFFFFFC;
    cfg32[0x14/4] = (VNET_BAR1_BASE & 0xFFFC) | 0x01;
    wmk32[0x14/4] = ~(VNET_BAR1_SIZE - 1) & 0xFFFFFFFC;
    cfg32[0x18/4] = (VNET_BAR2_BASE & 0xFFFC) | 0x01;
    wmk32[0x18/4] = ~(VNET_BAR2_SIZE - 1) & 0xFFFFFFFC;
    cfg32[0x1C/4] = (VNET_BAR3_BASE & 0xFFFC) | 0x01;
    wmk32[0x1C/4] = ~(VNET_BAR3_SIZE - 1) & 0xFFFFFFFC;

    /* Subsystem: vendor=0x1AF4, id=1 (net) */
    cfg32[0x2C/4] = 0x00011AF4;

    /* Add VirtIO PCI capability structures for modern driver */
    extern void virtio_pci_setup_caps(pci_device_t *dev,
                                      uint32_t bar0_size, uint32_t bar1_size,
                                      uint32_t bar2_size, uint32_t bar3_size);
    virtio_pci_setup_caps(g_vnet.pci_dev,
                          VNET_BAR0_SIZE, VNET_BAR1_SIZE,
                          VNET_BAR2_SIZE, VNET_BAR3_SIZE);

    /* Set interrupt line for PCI IRQ routing (IRQ 5, level-triggered) */
    g_vnet.pci_dev->config[PCI_INTERRUPT_LINE] = 5;

    /* Register on PCI bus slot 3 */
    ret = pci_device_register(pci_host->root_bus, g_vnet.pci_dev, 3, 0);
    if (ret < 0) {
        kprintf("[VNET] Failed to register PCI device: %d\n", ret);
        return ret;
    }

    kprintf("[VNET] VirtIO-net at PCI slot 3 (vendor=0x1AF4 device=0x1041)\n");
    kprintf("[VNET] MAC: %02x:%02x:%02x:%02x:%02x:%02x (loopback mode)\n",
            g_vnet.mac[0], g_vnet.mac[1], g_vnet.mac[2],
            g_vnet.mac[3], g_vnet.mac[4], g_vnet.mac[5]);
    kprintf("[VNET]   BAR0: I/O 0x%x  BAR1: I/O 0x%x  "
            "BAR2: I/O 0x%x  BAR3: I/O 0x%x\n",
            VNET_BAR0_BASE, VNET_BAR1_BASE, VNET_BAR2_BASE, VNET_BAR3_BASE);

    return 0;
}
