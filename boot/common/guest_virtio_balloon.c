/* ===========================================================================
 * QuantaVirt Hypervisor - Guest VirtIO Balloon Device
 * File: boot/common/guest_virtio_balloon.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * VirtIO balloon device for dynamic guest memory management.
 * Provides inflate (reclaim), deflate (return), and stats queues.
 *
 * Follows the VirtIO console/blk/net pattern (PIO BARs + PCI).
 * PCI slot 4, BARs at 0xF000-0xF3FF.
 *
 * VirtIO device type 5 (traditional balloon).
 * Config space: num_pages (target), actual (current).
 * Queues: 0=inflate, 1=deflate, 2=stats.
 * ===========================================================================
 */

#include <boot/guest_virtio_balloon.h>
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
 * VirtIO Balloon PIO BAR Addresses
 * ===========================================================================
 * Console: 0xC000-0xC2FF, Block: 0xD000-0xD3FF,
 * Net: 0xE000-0xE3FF, Balloon: 0xF000-0xF3FF
 */

#define VBAL_BAR0_BASE  0xF000   /* Common config (64 bytes) */
#define VBAL_BAR0_SIZE  64
#define VBAL_BAR1_BASE  0xF040   /* ISR status (4 bytes) */
#define VBAL_BAR1_SIZE  4
#define VBAL_BAR2_BASE  0xF100   /* Notify (256 bytes) */
#define VBAL_BAR2_SIZE  256
#define VBAL_BAR3_BASE  0xF200   /* Device config (256 bytes) */
#define VBAL_BAR3_SIZE  256

/* ===========================================================================
 * VirtIO Balloon Feature Bits
 * ===========================================================================
 */
#define VIRTIO_BALLOON_F_MUST_TELL_HOST   0  /* Must tell host before freeing */
#define VIRTIO_BALLOON_F_STATS_VQ         1  /* Statistics virtqueue */
#define VIRTIO_BALLOON_F_DEFLATE_ON_OOM   2  /* Deflate on guest OOM */

/* ===========================================================================
 * VirtIO Balloon Config Space
 * ===========================================================================
 * struct virtio_balloon_config {
 *   uint32_t num_pages;   // offset 0: Target number of pages in balloon
 *   uint32_t actual;      // offset 4: Actual number of pages in balloon
 * };
 */

/* ===========================================================================
 * Balloon Device State
 * ===========================================================================
 */

/* Maximum tracked inflate page frame numbers */
#define BALLOON_MAX_PAGES  4096

typedef struct {
    /* Balloon state */
    uint32_t num_pages;     /* Target (host sets this) */
    uint32_t actual;        /* Current inflation level */

    /* VirtIO transport */
    virtio_device_t *virtio_dev;
    virtio_pci_t    *virtio_pci;
    pci_device_t    *pci_dev;

    /* Inflate queue (0) tracking */
    uint64_t inflate_desc_addr;
    uint64_t inflate_avail_addr;
    uint64_t inflate_used_addr;
    uint16_t inflate_queue_size;
    uint16_t inflate_last_avail_idx;
    bool     inflate_queue_ready;

    /* Deflate queue (1) tracking */
    uint64_t deflate_desc_addr;
    uint64_t deflate_avail_addr;
    uint64_t deflate_used_addr;
    uint16_t deflate_queue_size;
    uint16_t deflate_last_avail_idx;
    bool     deflate_queue_ready;

    /* Page tracking */
    uint32_t inflated_pfns[BALLOON_MAX_PAGES];
    uint32_t inflated_count;

    /* Stats */
    uint64_t inflate_ops;
    uint64_t deflate_ops;
    uint64_t pages_inflated;
    uint64_t pages_deflated;
} guest_vbal_t;

static guest_vbal_t g_vbal;

/* ===========================================================================
 * Guest Memory Helpers
 * ===========================================================================
 */

static void vbal_mem_read(uint64_t gpa, void *buf, size_t len)
{
    /* SECURITY: never read outside guest RAM (chokepoint). */
    if (!guest_mem_window_valid(gpa, len)) {
        memset(buf, 0, len);
        return;
    }
    memcpy(buf, guest_mem_window_host(gpa), len);
}

static void vbal_mem_write(uint64_t gpa, const void *buf, size_t len)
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
} vbal_vring_desc_t;

/**
 * Process inflate/deflate queue notifications.
 *
 * Inflate queue (0): Guest sends page frame numbers (PFNs) as uint32_t
 *   arrays. Each PFN represents a 4KB page the guest is returning to
 *   the hypervisor. We track these and increment the actual count.
 *
 * Deflate queue (1): Guest sends PFNs it is reclaiming. We remove
 *   from tracking and decrement the actual count.
 */
static void vbal_queue_notify(void *opaque, uint16_t queue_idx)
{
    guest_vbal_t *vbal = (guest_vbal_t *)opaque;
    uint64_t desc_addr, avail_addr, used_addr;
    uint16_t queue_size, *last_avail;
    bool *queue_ready;
    bool is_inflate;

    /* Select which queue */
    if (queue_idx == 0) {
        /* Inflate queue */
        desc_addr  = vbal->inflate_desc_addr;
        avail_addr = vbal->inflate_avail_addr;
        used_addr  = vbal->inflate_used_addr;
        queue_size = vbal->inflate_queue_size;
        last_avail = &vbal->inflate_last_avail_idx;
        queue_ready = &vbal->inflate_queue_ready;
        is_inflate = true;
    } else if (queue_idx == 1) {
        /* Deflate queue */
        desc_addr  = vbal->deflate_desc_addr;
        avail_addr = vbal->deflate_avail_addr;
        used_addr  = vbal->deflate_used_addr;
        queue_size = vbal->deflate_queue_size;
        last_avail = &vbal->deflate_last_avail_idx;
        queue_ready = &vbal->deflate_queue_ready;
        is_inflate = false;
    } else {
        /* Stats queue (2) — not processed yet */
        return;
    }

    if (!*queue_ready)
        return;
    if (!desc_addr || !avail_addr || !used_addr || queue_size == 0)
        return;

    /* Read available ring idx */
    uint16_t avail_idx;
    vbal_mem_read(avail_addr + 2, &avail_idx, 2);

    /* Process all available descriptors */
    while (*last_avail != avail_idx) {
        uint16_t ring_idx = *last_avail % queue_size;
        uint16_t desc_idx;
        vbal_mem_read(avail_addr + 4 + ring_idx * 2, &desc_idx, 2);

        /* Walk the descriptor chain, collecting PFNs */
        uint32_t total_len = 0;
        uint16_t cur_idx = desc_idx;
        for (int i = 0; i < 16; i++) {  /* Safety limit */
            /* SECURITY: bound the guest-controlled descriptor index. */
            if (cur_idx >= queue_size)
                break;
            vbal_vring_desc_t desc;
            vbal_mem_read(desc_addr + cur_idx * sizeof(desc), &desc, sizeof(desc));

            /* Each descriptor contains an array of uint32_t PFNs.
             * SECURITY: cap the count (guest desc.len can be up to 4 GB) so we
             * neither loop ~1 billion times (DoS) nor walk desc.addr off the
             * end of guest memory. No more than BALLOON_MAX_PAGES are tracked. */
            uint32_t num_pfns = desc.len / sizeof(uint32_t);
            if (num_pfns > BALLOON_MAX_PAGES)
                num_pfns = BALLOON_MAX_PAGES;
            for (uint32_t p = 0; p < num_pfns; p++) {
                uint32_t pfn;
                vbal_mem_read(desc.addr + p * sizeof(uint32_t), &pfn, sizeof(pfn));

                if (is_inflate) {
                    /* Track inflated page */
                    if (vbal->inflated_count < BALLOON_MAX_PAGES) {
                        vbal->inflated_pfns[vbal->inflated_count++] = pfn;
                    }
                    vbal->actual++;
                    vbal->pages_inflated++;
                } else {
                    /* Remove deflated page from tracking */
                    for (uint32_t t = 0; t < vbal->inflated_count; t++) {
                        if (vbal->inflated_pfns[t] == pfn) {
                            vbal->inflated_pfns[t] =
                                vbal->inflated_pfns[--vbal->inflated_count];
                            break;
                        }
                    }
                    if (vbal->actual > 0)
                        vbal->actual--;
                    vbal->pages_deflated++;
                }
            }

            total_len += desc.len;
            if (!(desc.flags & VIRTQ_DESC_F_NEXT))
                break;
            cur_idx = desc.next;
        }

        if (is_inflate)
            vbal->inflate_ops++;
        else
            vbal->deflate_ops++;

        /* Add to used ring */
        uint16_t used_idx;
        vbal_mem_read(used_addr + 2, &used_idx, 2);
        uint16_t used_ring_idx = used_idx % queue_size;

        uint32_t used_elem[2] = { desc_idx, total_len };
        vbal_mem_write(used_addr + 4 + used_ring_idx * 8, used_elem, 8);

        used_idx++;
        vbal_mem_write(used_addr + 2, &used_idx, 2);

        (*last_avail)++;
    }
}

static int vbal_get_config(void *opaque, uint32_t offset, void *buf,
                            uint32_t len)
{
    guest_vbal_t *vbal = (guest_vbal_t *)opaque;

    /* Config space: { uint32_t num_pages; uint32_t actual; } = 8 bytes */
    uint8_t config[8];
    memcpy(config + 0, &vbal->num_pages, 4);
    memcpy(config + 4, &vbal->actual, 4);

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

static int vbal_set_config(void *opaque, uint32_t offset, const void *buf,
                            uint32_t len)
{
    guest_vbal_t *vbal = (guest_vbal_t *)opaque;

    /* Guest can write 'actual' at offset 4 */
    if (offset == 4 && len == 4) {
        memcpy(&vbal->actual, buf, 4);
    }
    return 0;
}

static uint32_t vbal_get_config_size(void *opaque)
{
    (void)opaque;
    return 8;
}

static uint64_t vbal_get_features(void *opaque)
{
    (void)opaque;
    return (1ULL << VIRTIO_BALLOON_F_MUST_TELL_HOST) |
           (1ULL << VIRTIO_BALLOON_F_STATS_VQ) |
           (1ULL << VIRTIO_BALLOON_F_DEFLATE_ON_OOM);
}

static void vbal_status_changed(void *opaque, uint8_t status)
{
    guest_vbal_t *vbal = (guest_vbal_t *)opaque;
    if (status == 0) {
        /* Reset */
        vbal->inflate_queue_ready = false;
        vbal->deflate_queue_ready = false;
        vbal->inflate_last_avail_idx = 0;
        vbal->deflate_last_avail_idx = 0;
    }
}

static virtio_ops_t vbal_ops = {
    .get_features    = vbal_get_features,
    .set_features    = NULL,
    .get_config      = vbal_get_config,
    .set_config      = vbal_set_config,
    .get_config_size = vbal_get_config_size,
    .reset           = NULL,
    .status_changed  = vbal_status_changed,
    .queue_notify    = vbal_queue_notify,
};

/* ===========================================================================
 * PIO BAR Wrappers
 * ===========================================================================
 */

/* Track which queue is selected for queue config snooping */
static uint16_t g_vbal_queue_sel;

static uint32_t vbal_bar0_read(void *opaque, uint16_t offset, int size)
{
    return virtio_pci_common_read((virtio_pci_t *)opaque, offset, size);
}

static void vbal_bar0_write(void *opaque, uint16_t offset, uint32_t val, int size)
{
    virtio_pci_common_write((virtio_pci_t *)opaque, offset, val, size);

    /* Snoop queue configuration writes (VirtIO PCI common config offsets) */
    switch (offset) {
    case 0x16: /* queue_select */
        g_vbal_queue_sel = (uint16_t)val;
        break;
    case 0x20: /* queue_desc_lo */
        if (g_vbal_queue_sel == 0)
            g_vbal.inflate_desc_addr = (g_vbal.inflate_desc_addr & 0xFFFFFFFF00000000ULL) | val;
        else if (g_vbal_queue_sel == 1)
            g_vbal.deflate_desc_addr = (g_vbal.deflate_desc_addr & 0xFFFFFFFF00000000ULL) | val;
        break;
    case 0x24: /* queue_desc_hi */
        if (g_vbal_queue_sel == 0)
            g_vbal.inflate_desc_addr = (g_vbal.inflate_desc_addr & 0x00000000FFFFFFFFULL) | ((uint64_t)val << 32);
        else if (g_vbal_queue_sel == 1)
            g_vbal.deflate_desc_addr = (g_vbal.deflate_desc_addr & 0x00000000FFFFFFFFULL) | ((uint64_t)val << 32);
        break;
    case 0x28: /* queue_avail_lo */
        if (g_vbal_queue_sel == 0)
            g_vbal.inflate_avail_addr = (g_vbal.inflate_avail_addr & 0xFFFFFFFF00000000ULL) | val;
        else if (g_vbal_queue_sel == 1)
            g_vbal.deflate_avail_addr = (g_vbal.deflate_avail_addr & 0xFFFFFFFF00000000ULL) | val;
        break;
    case 0x2C: /* queue_avail_hi */
        if (g_vbal_queue_sel == 0)
            g_vbal.inflate_avail_addr = (g_vbal.inflate_avail_addr & 0x00000000FFFFFFFFULL) | ((uint64_t)val << 32);
        else if (g_vbal_queue_sel == 1)
            g_vbal.deflate_avail_addr = (g_vbal.deflate_avail_addr & 0x00000000FFFFFFFFULL) | ((uint64_t)val << 32);
        break;
    case 0x30: /* queue_used_lo */
        if (g_vbal_queue_sel == 0)
            g_vbal.inflate_used_addr = (g_vbal.inflate_used_addr & 0xFFFFFFFF00000000ULL) | val;
        else if (g_vbal_queue_sel == 1)
            g_vbal.deflate_used_addr = (g_vbal.deflate_used_addr & 0xFFFFFFFF00000000ULL) | val;
        break;
    case 0x34: /* queue_used_hi */
        if (g_vbal_queue_sel == 0)
            g_vbal.inflate_used_addr = (g_vbal.inflate_used_addr & 0x00000000FFFFFFFFULL) | ((uint64_t)val << 32);
        else if (g_vbal_queue_sel == 1)
            g_vbal.deflate_used_addr = (g_vbal.deflate_used_addr & 0x00000000FFFFFFFFULL) | ((uint64_t)val << 32);
        break;
    case 0x18: /* queue_size */
        if (g_vbal_queue_sel == 0)
            g_vbal.inflate_queue_size = (uint16_t)val;
        else if (g_vbal_queue_sel == 1)
            g_vbal.deflate_queue_size = (uint16_t)val;
        break;
    case 0x1C: /* queue_enable */
        if (val & 1) {
            if (g_vbal_queue_sel == 0) {
                g_vbal.inflate_queue_ready = true;
                g_vbal.inflate_last_avail_idx = 0;
            } else if (g_vbal_queue_sel == 1) {
                g_vbal.deflate_queue_ready = true;
                g_vbal.deflate_last_avail_idx = 0;
            }
        }
        break;
    }
}

static uint32_t vbal_bar1_read(void *opaque, uint16_t offset, int size)
{
    (void)offset; (void)size;
    return (uint32_t)virtio_pci_isr_read((virtio_pci_t *)opaque);
}

static void vbal_bar1_write(void *opaque, uint16_t offset, uint32_t val, int size)
{
    (void)opaque; (void)offset; (void)val; (void)size;
}

static uint32_t vbal_bar2_read(void *opaque, uint16_t offset, int size)
{
    (void)opaque; (void)offset; (void)size;
    return 0;
}

static void vbal_bar2_write(void *opaque, uint16_t offset, uint32_t val, int size)
{
    (void)size;
    virtio_pci_notify_write((virtio_pci_t *)opaque, offset, val);
}

static uint32_t vbal_bar3_read(void *opaque, uint16_t offset, int size)
{
    return virtio_pci_device_read((virtio_pci_t *)opaque, offset, size);
}

static void vbal_bar3_write(void *opaque, uint16_t offset, uint32_t val, int size)
{
    virtio_pci_device_write((virtio_pci_t *)opaque, offset, val, size);
}

/* Guest memory callbacks for VirtIO framework */
static int vbal_guest_mem_read(void *opaque, uint64_t addr, void *buf, size_t len)
{
    (void)opaque;
    if (!guest_mem_window_valid(addr, len)) {
        memset(buf, 0, len);
        return -1;
    }
    memcpy(buf, guest_mem_window_host(addr), len);
    return 0;
}

static int vbal_guest_mem_write(void *opaque, uint64_t addr, const void *buf, size_t len)
{
    (void)opaque;
    if (!guest_mem_window_valid(addr, len))
        return -1;
    memcpy(guest_mem_window_host(addr), buf, len);
    return 0;
}

static void vbal_irq_noop(void *opaque, int level)
{
    (void)opaque; (void)level;
}

static const pci_device_ops_t vbal_pci_ops = {
    .config_read  = NULL,
    .config_write = NULL,
    .bar_read     = NULL,
    .bar_write    = NULL,
    .init         = NULL,
    .reset        = NULL,
    .destroy      = NULL,
};

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

void guest_virtio_balloon_set_target(uint32_t num_pages)
{
    g_vbal.num_pages = num_pages;
}

uint32_t guest_virtio_balloon_get_actual(void)
{
    return g_vbal.actual;
}

/* ===========================================================================
 * Initialization
 * ===========================================================================
 */

int guest_virtio_balloon_init(void)
{
    int ret;
    pci_host_t *pci_host;

    pci_host = device_get_pci_host();
    if (!pci_host) {
        kprintf("[VBAL] No PCI host, skipping VirtIO-balloon\n");
        return -1;
    }

    /* Initialize state */
    memset(&g_vbal, 0, sizeof(g_vbal));
    g_vbal_queue_sel = 0;

    /* Create VirtIO device (type 5 = balloon, 3 queues: inflate + deflate + stats) */
    g_vbal.virtio_dev = virtio_device_create(5, 3);
    if (!g_vbal.virtio_dev) {
        kprintf("[VBAL] Failed to create VirtIO device\n");
        return -1;
    }

    virtio_device_set_ops(g_vbal.virtio_dev, &vbal_ops, &g_vbal);
    virtio_device_set_memory_callbacks(g_vbal.virtio_dev,
        vbal_guest_mem_read, vbal_guest_mem_write, NULL);

    /* Create VirtIO PCI transport */
    g_vbal.virtio_pci = virtio_pci_create(g_vbal.virtio_dev);
    if (!g_vbal.virtio_pci) {
        kprintf("[VBAL] Failed to create VirtIO PCI transport\n");
        return -1;
    }

    virtio_pci_set_irq_callback(g_vbal.virtio_pci, vbal_irq_noop, NULL);
    virtio_pci_set_bar_addr(g_vbal.virtio_pci, 0, VBAL_BAR0_BASE);
    virtio_pci_set_bar_addr(g_vbal.virtio_pci, 1, VBAL_BAR1_BASE);
    virtio_pci_set_bar_addr(g_vbal.virtio_pci, 2, VBAL_BAR2_BASE);
    virtio_pci_set_bar_addr(g_vbal.virtio_pci, 3, VBAL_BAR3_BASE);

    /* Register PIO regions */
    ret = pio_register_region(NULL, VBAL_BAR0_BASE, VBAL_BAR0_SIZE,
        vbal_bar0_read, vbal_bar0_write, g_vbal.virtio_pci, "vbal-common", 0);
    if (ret < 0) return ret;

    ret = pio_register_region(NULL, VBAL_BAR1_BASE, VBAL_BAR1_SIZE,
        vbal_bar1_read, vbal_bar1_write, g_vbal.virtio_pci, "vbal-isr", 0);
    if (ret < 0) return ret;

    ret = pio_register_region(NULL, VBAL_BAR2_BASE, VBAL_BAR2_SIZE,
        vbal_bar2_read, vbal_bar2_write, g_vbal.virtio_pci, "vbal-notify", 0);
    if (ret < 0) return ret;

    ret = pio_register_region(NULL, VBAL_BAR3_BASE, VBAL_BAR3_SIZE,
        vbal_bar3_read, vbal_bar3_write, g_vbal.virtio_pci, "vbal-devcfg", 0);
    if (ret < 0) return ret;

    /* Allocate PCI device at slot 4
     * Vendor: 0x1AF4 (Red Hat / VirtIO)
     * Device: 0x1045 (VirtIO balloon, modern PCI)
     * Class: 0x05 (Memory controller), Subclass: 0x00 */
    g_vbal.pci_dev = pci_device_alloc("virtio-balloon",
        0x1AF4, 0x1045, 0x05, 0x00, &vbal_pci_ops);
    if (!g_vbal.pci_dev) {
        kprintf("[VBAL] Failed to allocate PCI device\n");
        return -1;
    }

    g_vbal.pci_dev->priv = g_vbal.virtio_pci;

    /* Set up I/O BAR entries */
    g_vbal.pci_dev->bars[0].base = VBAL_BAR0_BASE;
    g_vbal.pci_dev->bars[0].size = VBAL_BAR0_SIZE;
    g_vbal.pci_dev->bars[0].type = 1;
    g_vbal.pci_dev->bars[0].enabled = true;

    g_vbal.pci_dev->bars[1].base = VBAL_BAR1_BASE;
    g_vbal.pci_dev->bars[1].size = VBAL_BAR1_SIZE;
    g_vbal.pci_dev->bars[1].type = 1;
    g_vbal.pci_dev->bars[1].enabled = true;

    g_vbal.pci_dev->bars[2].base = VBAL_BAR2_BASE;
    g_vbal.pci_dev->bars[2].size = VBAL_BAR2_SIZE;
    g_vbal.pci_dev->bars[2].type = 1;
    g_vbal.pci_dev->bars[2].enabled = true;

    g_vbal.pci_dev->bars[3].base = VBAL_BAR3_BASE;
    g_vbal.pci_dev->bars[3].size = VBAL_BAR3_SIZE;
    g_vbal.pci_dev->bars[3].type = 1;
    g_vbal.pci_dev->bars[3].enabled = true;

    /* Write BAR values + sizing masks into raw PCI config space */
    uint32_t *cfg32 = (uint32_t *)g_vbal.pci_dev->config;
    uint32_t *wmk32 = (uint32_t *)g_vbal.pci_dev->wmask;
    cfg32[0x10/4] = (VBAL_BAR0_BASE & 0xFFFC) | 0x01;
    wmk32[0x10/4] = ~(VBAL_BAR0_SIZE - 1) & 0xFFFFFFFC;
    cfg32[0x14/4] = (VBAL_BAR1_BASE & 0xFFFC) | 0x01;
    wmk32[0x14/4] = ~(VBAL_BAR1_SIZE - 1) & 0xFFFFFFFC;
    cfg32[0x18/4] = (VBAL_BAR2_BASE & 0xFFFC) | 0x01;
    wmk32[0x18/4] = ~(VBAL_BAR2_SIZE - 1) & 0xFFFFFFFC;
    cfg32[0x1C/4] = (VBAL_BAR3_BASE & 0xFFFC) | 0x01;
    wmk32[0x1C/4] = ~(VBAL_BAR3_SIZE - 1) & 0xFFFFFFFC;

    /* Subsystem: vendor=0x1AF4, id=5 (balloon) */
    cfg32[0x2C/4] = 0x00051AF4;

    /* Add VirtIO PCI capability structures for modern driver */
    extern void virtio_pci_setup_caps(pci_device_t *dev,
                                      uint32_t bar0_size, uint32_t bar1_size,
                                      uint32_t bar2_size, uint32_t bar3_size);
    virtio_pci_setup_caps(g_vbal.pci_dev,
                          VBAL_BAR0_SIZE, VBAL_BAR1_SIZE,
                          VBAL_BAR2_SIZE, VBAL_BAR3_SIZE);

    /* Set interrupt line for PCI IRQ routing (IRQ 6, level-triggered) */
    g_vbal.pci_dev->config[PCI_INTERRUPT_LINE] = 6;

    /* Register on PCI bus slot 4 */
    ret = pci_device_register(pci_host->root_bus, g_vbal.pci_dev, 4, 0);
    if (ret < 0) {
        kprintf("[VBAL] Failed to register PCI device: %d\n", ret);
        return ret;
    }

    kprintf("[VBAL] VirtIO-balloon at PCI slot 4 (vendor=0x1AF4 device=0x1045)\n");
    kprintf("[VBAL]   BAR0: I/O 0x%x  BAR1: I/O 0x%x  "
            "BAR2: I/O 0x%x  BAR3: I/O 0x%x\n",
            VBAL_BAR0_BASE, VBAL_BAR1_BASE, VBAL_BAR2_BASE, VBAL_BAR3_BASE);
    kprintf("[VBAL]   Target: %u pages, Actual: %u pages\n",
            g_vbal.num_pages, g_vbal.actual);

    return 0;
}
