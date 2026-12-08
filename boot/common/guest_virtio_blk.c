/* ===========================================================================
 * QuantaVirt Hypervisor - Guest VirtIO Block Device
 * File: boot/common/guest_virtio_blk.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Minimal VirtIO-blk device for guest Linux boot.
 * Serves a raw disk image loaded as a multiboot2 module via PIO transport.
 *
 * Follows the VirtIO console pattern from device_init.c (PIO BARs + PCI).
 * ===========================================================================
 */

#include <boot/guest_virtio_blk.h>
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
 * VirtIO-blk PIO BAR Addresses
 * ===========================================================================
 * Console uses 0xC000-0xC2FF, we use 0xD000-0xD3FF
 */

#define VBLK_BAR0_BASE  0xD000   /* Common config (64 bytes) */
#define VBLK_BAR0_SIZE  64
#define VBLK_BAR1_BASE  0xD040   /* ISR status (4 bytes) */
#define VBLK_BAR1_SIZE  4
#define VBLK_BAR2_BASE  0xD100   /* Notify (256 bytes) */
#define VBLK_BAR2_SIZE  256
#define VBLK_BAR3_BASE  0xD200   /* Device config (256 bytes) */
#define VBLK_BAR3_SIZE  256

/* ===========================================================================
 * VirtIO Block Device Constants
 * ===========================================================================
 */

#define VIRTIO_BLK_SECTOR_SIZE  512

/* VirtIO block request types */
#define VIRTIO_BLK_T_IN         0   /* Read */
#define VIRTIO_BLK_T_OUT        1   /* Write */
#define VIRTIO_BLK_T_FLUSH      4   /* Flush */
#define VIRTIO_BLK_T_GET_ID     8   /* Get device ID */

/* VirtIO block status codes */
#define VIRTIO_BLK_S_OK         0
#define VIRTIO_BLK_S_IOERR      1
#define VIRTIO_BLK_S_UNSUPP     2

/* ===========================================================================
 * Block Device State
 * ===========================================================================
 */

typedef struct {
    /* Backing store */
    uint8_t *disk_data;
    size_t   disk_size;
    uint64_t capacity;      /* In 512-byte sectors */

    /* VirtIO transport */
    virtio_device_t *virtio_dev;
    virtio_pci_t    *virtio_pci;
    pci_device_t    *pci_dev;

    /* Stats */
    uint64_t reads;
    uint64_t writes;
    uint64_t errors;
} guest_vblk_t;

static guest_vblk_t g_vblk;

/* Queue tracking (set via device config snooping) */
static uint64_t g_vblk_desc_addr;
static uint64_t g_vblk_avail_addr;
static uint64_t g_vblk_used_addr;
static uint16_t g_vblk_queue_size;
static uint16_t g_vblk_last_avail_idx;
static bool     g_vblk_queue_ready;

/* ===========================================================================
 * Guest Memory Helpers (GPA -> host via the guest-RAM window, bounds-checked)
 * ===========================================================================
 */

static void vblk_mem_read(uint64_t gpa, void *buf, size_t len)
{
    /* SECURITY: never read outside guest RAM (chokepoint). */
    if (!guest_mem_window_valid(gpa, len)) {
        memset(buf, 0, len);
        return;
    }
    memcpy(buf, guest_mem_window_host(gpa), len);
}

static void vblk_mem_write(uint64_t gpa, const void *buf, size_t len)
{
    /* SECURITY: never write outside guest RAM (chokepoint). */
    if (!guest_mem_window_valid(gpa, len))
        return;
    memcpy(guest_mem_window_host(gpa), buf, len);
}

/* ===========================================================================
 * VirtIO Block Request Header (in guest memory)
 * ===========================================================================
 */

typedef struct __attribute__((packed)) {
    uint32_t type;
    uint32_t reserved;
    uint64_t sector;
} virtio_blk_req_t;

/* ===========================================================================
 * Block Request Processing
 * ===========================================================================
 */

/* VirtIO descriptor (in guest memory) */
typedef struct __attribute__((packed)) {
    uint64_t addr;
    uint32_t len;
    uint16_t flags;
    uint16_t next;
} vring_desc_t;

static void vblk_process_request(guest_vblk_t *vblk,
                                  uint64_t desc_addr, uint16_t desc_idx)
{
    /* VirtIO-blk request is a 3-descriptor chain:
     *   [0] header (virtio_blk_req_t) - device-readable
     *   [1] data buffer - device-readable (write) or device-writable (read)
     *   [2] status byte - device-writable */

    /* SECURITY: bound the head index (from the avail ring) to the descriptor
     * table before using it to offset into guest memory. Every desc.next hop
     * below is likewise bounded against the queue size. */
    if (desc_idx >= g_vblk_queue_size)
        return;

    vring_desc_t desc;
    vblk_mem_read(desc_addr + desc_idx * sizeof(vring_desc_t),
                  &desc, sizeof(desc));

    /* Read request header */
    virtio_blk_req_t req;
    vblk_mem_read(desc.addr, &req, sizeof(req));

    uint8_t status = VIRTIO_BLK_S_OK;
    /* Zero-init: the write_status path is reachable via goto before this is
     * filled, so it must never read an uninitialized descriptor. */
    vring_desc_t data_desc = {0};

    /* Follow chain to data descriptor */
    if (!(desc.flags & VIRTQ_DESC_F_NEXT)) {
        status = VIRTIO_BLK_S_IOERR;
        goto write_status;
    }

    uint16_t data_idx = desc.next;
    if (data_idx >= g_vblk_queue_size) {
        status = VIRTIO_BLK_S_IOERR;
        goto write_status;
    }
    vblk_mem_read(desc_addr + data_idx * sizeof(vring_desc_t),
                  &data_desc, sizeof(data_desc));

    uint64_t offset = req.sector * VIRTIO_BLK_SECTOR_SIZE;

    switch (req.type) {
    case VIRTIO_BLK_T_IN:  /* Read */
        if (data_desc.len > vblk->disk_size ||
            offset > vblk->disk_size - data_desc.len) {
            status = VIRTIO_BLK_S_IOERR;
            vblk->errors++;
        } else {
            vblk_mem_write(data_desc.addr, vblk->disk_data + offset,
                           data_desc.len);
            vblk->reads++;
        }
        break;

    case VIRTIO_BLK_T_OUT:  /* Write */
        if (data_desc.len > vblk->disk_size ||
            offset > vblk->disk_size - data_desc.len) {
            status = VIRTIO_BLK_S_IOERR;
            vblk->errors++;
        } else {
            vblk_mem_read(data_desc.addr, vblk->disk_data + offset,
                          data_desc.len);
            vblk->writes++;
        }
        break;

    case VIRTIO_BLK_T_FLUSH:
        /* No-op for in-memory backing */
        break;

    case VIRTIO_BLK_T_GET_ID: {
        const char *id = "quantavirt-vblk0";
        size_t id_len = 17;
        if (data_desc.len < id_len) id_len = data_desc.len;
        vblk_mem_write(data_desc.addr, id, id_len);
        break;
    }

    default:
        status = VIRTIO_BLK_S_UNSUPP;
        break;
    }

write_status:
    /* Follow chain to status descriptor */
    if (data_desc.flags & VIRTQ_DESC_F_NEXT) {
        uint16_t status_idx = data_desc.next;
        /* SECURITY: bound the guest-controlled status index. */
        if (status_idx >= g_vblk_queue_size)
            return;
        vring_desc_t status_desc;
        vblk_mem_read(desc_addr + status_idx * sizeof(vring_desc_t),
                      &status_desc, sizeof(status_desc));
        vblk_mem_write(status_desc.addr, &status, 1);
    }
}

/* ===========================================================================
 * VirtIO Device Ops — Block-specific config and queue handling
 * ===========================================================================
 */

static void vblk_queue_notify(void *opaque, uint16_t queue_idx)
{
    guest_vblk_t *vblk = (guest_vblk_t *)opaque;
    (void)queue_idx;

    if (!g_vblk_queue_ready)
        return;

    uint64_t desc_addr  = g_vblk_desc_addr;
    uint64_t avail_addr = g_vblk_avail_addr;
    uint64_t used_addr  = g_vblk_used_addr;
    uint16_t queue_size = g_vblk_queue_size;

    if (!desc_addr || !avail_addr || !used_addr || queue_size == 0)
        return;

    /* Read available ring idx */
    uint16_t avail_idx;
    vblk_mem_read(avail_addr + 2, &avail_idx, 2);

    /* Process all available descriptors */
    while (g_vblk_last_avail_idx != avail_idx) {
        uint16_t ring_idx = g_vblk_last_avail_idx % queue_size;
        uint16_t desc_idx;
        vblk_mem_read(avail_addr + 4 + ring_idx * 2, &desc_idx, 2);

        vblk_process_request(vblk, desc_addr, desc_idx);

        /* Add to used ring */
        uint16_t used_idx;
        vblk_mem_read(used_addr + 2, &used_idx, 2);
        uint16_t used_ring_idx = used_idx % queue_size;

        /* Write used element: {id=desc_idx, len=1} */
        uint32_t used_elem[2] = { desc_idx, 1 };
        vblk_mem_write(used_addr + 4 + used_ring_idx * 8,
                       used_elem, 8);

        /* Increment used index */
        used_idx++;
        vblk_mem_write(used_addr + 2, &used_idx, 2);

        g_vblk_last_avail_idx++;
    }
}

static int vblk_get_config(void *opaque, uint32_t offset, void *buf,
                            uint32_t len)
{
    guest_vblk_t *vblk = (guest_vblk_t *)opaque;

    /* VirtIO block config layout:
     * Offset 0:  capacity (uint64_t) — sectors
     * Offset 8:  size_max (uint32_t)
     * Offset 12: seg_max  (uint32_t)
     * Offset 20: blk_size (uint32_t) */
    uint8_t config[64];
    memset(config, 0, sizeof(config));

    uint64_t cap = vblk->capacity;
    memcpy(config + 0, &cap, 8);

    uint32_t size_max = 1024 * 1024;
    memcpy(config + 8, &size_max, 4);

    uint32_t seg_max = 128;
    memcpy(config + 12, &seg_max, 4);

    uint32_t blk_size = VIRTIO_BLK_SECTOR_SIZE;
    memcpy(config + 20, &blk_size, 4);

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

static uint32_t vblk_get_config_size(void *opaque)
{
    (void)opaque;
    return 64;
}

static uint64_t vblk_get_features(void *opaque)
{
    (void)opaque;
    /* VIRTIO_BLK_F_SIZE_MAX(1) | VIRTIO_BLK_F_SEG_MAX(2) |
     * VIRTIO_BLK_F_BLK_SIZE(6) | VIRTIO_BLK_F_FLUSH(9) */
    return (1ULL << 1) | (1ULL << 2) | (1ULL << 6) | (1ULL << 9);
}

static void vblk_status_changed(void *opaque, uint8_t status)
{
    (void)opaque;
    if (status == 0) {
        /* Reset */
        g_vblk_queue_ready = false;
        g_vblk_last_avail_idx = 0;
    }
}

static virtio_ops_t vblk_ops = {
    .get_features   = vblk_get_features,
    .set_features   = NULL,
    .get_config     = vblk_get_config,
    .set_config     = NULL,
    .get_config_size = vblk_get_config_size,
    .reset          = NULL,
    .status_changed = vblk_status_changed,
    .queue_notify   = vblk_queue_notify,
};

/* ===========================================================================
 * PIO BAR Wrappers (same pattern as VirtIO console in device_init.c)
 * ===========================================================================
 */

static uint32_t vblk_bar0_read(void *opaque, uint16_t offset, int size)
{
    return virtio_pci_common_read((virtio_pci_t *)opaque, offset, size);
}

static void vblk_bar0_write(void *opaque, uint16_t offset, uint32_t val, int size)
{
    virtio_pci_common_write((virtio_pci_t *)opaque, offset, val, size);

    /* Snoop queue configuration writes (VirtIO PCI common config offsets) */
    switch (offset) {
    case 0x20: g_vblk_desc_addr = (g_vblk_desc_addr & 0xFFFFFFFF00000000ULL) | val; break;
    case 0x24: g_vblk_desc_addr = (g_vblk_desc_addr & 0x00000000FFFFFFFFULL) | ((uint64_t)val << 32); break;
    case 0x28: g_vblk_avail_addr = (g_vblk_avail_addr & 0xFFFFFFFF00000000ULL) | val; break;
    case 0x2C: g_vblk_avail_addr = (g_vblk_avail_addr & 0x00000000FFFFFFFFULL) | ((uint64_t)val << 32); break;
    case 0x30: g_vblk_used_addr = (g_vblk_used_addr & 0xFFFFFFFF00000000ULL) | val; break;
    case 0x34: g_vblk_used_addr = (g_vblk_used_addr & 0x00000000FFFFFFFFULL) | ((uint64_t)val << 32); break;
    case 0x18: g_vblk_queue_size = (uint16_t)val; break;
    case 0x1C:
        if (val & 1) {
            g_vblk_queue_ready = true;
            g_vblk_last_avail_idx = 0;
        }
        break;
    }
}

static uint32_t vblk_bar1_read(void *opaque, uint16_t offset, int size)
{
    (void)offset; (void)size;
    return (uint32_t)virtio_pci_isr_read((virtio_pci_t *)opaque);
}

static void vblk_bar1_write(void *opaque, uint16_t offset, uint32_t val, int size)
{
    (void)opaque; (void)offset; (void)val; (void)size;
}

static uint32_t vblk_bar2_read(void *opaque, uint16_t offset, int size)
{
    (void)opaque; (void)offset; (void)size;
    return 0;
}

static void vblk_bar2_write(void *opaque, uint16_t offset, uint32_t val, int size)
{
    (void)size;
    virtio_pci_notify_write((virtio_pci_t *)opaque, offset, val);
}

static uint32_t vblk_bar3_read(void *opaque, uint16_t offset, int size)
{
    return virtio_pci_device_read((virtio_pci_t *)opaque, offset, size);
}

static void vblk_bar3_write(void *opaque, uint16_t offset, uint32_t val, int size)
{
    virtio_pci_device_write((virtio_pci_t *)opaque, offset, val, size);
}

/* Guest memory callbacks for VirtIO framework (identity mapped) */
static int vblk_guest_mem_read(void *opaque, uint64_t addr, void *buf, size_t len)
{
    (void)opaque;
    if (!guest_mem_window_valid(addr, len)) {
        memset(buf, 0, len);
        return -1;
    }
    memcpy(buf, guest_mem_window_host(addr), len);
    return 0;
}

static int vblk_guest_mem_write(void *opaque, uint64_t addr, const void *buf, size_t len)
{
    (void)opaque;
    if (!guest_mem_window_valid(addr, len))
        return -1;
    memcpy(guest_mem_window_host(addr), buf, len);
    return 0;
}

static void vblk_irq_noop(void *opaque, int level)
{
    (void)opaque; (void)level;
}

/* PCI device ops (no-op — BARs handled via PIO dispatch) */
static const pci_device_ops_t vblk_pci_ops = {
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

int guest_virtio_blk_init(void *disk_data, size_t disk_size)
{
    int ret;
    pci_host_t *pci_host;

    if (!disk_data || disk_size == 0) {
        kprintf("[VBLK] No disk image provided\n");
        return -1;
    }

    pci_host = device_get_pci_host();
    if (!pci_host) {
        kprintf("[VBLK] No PCI host, skipping VirtIO-blk\n");
        return -1;
    }

    /* Initialize state */
    memset(&g_vblk, 0, sizeof(g_vblk));
    g_vblk.disk_data = (uint8_t *)disk_data;
    g_vblk.disk_size = disk_size;
    g_vblk.capacity = disk_size / VIRTIO_BLK_SECTOR_SIZE;

    g_vblk_desc_addr = 0;
    g_vblk_avail_addr = 0;
    g_vblk_used_addr = 0;
    g_vblk_queue_size = 0;
    g_vblk_last_avail_idx = 0;
    g_vblk_queue_ready = false;

    /* Create VirtIO device (type 2 = block, 1 queue: request) */
    g_vblk.virtio_dev = virtio_device_create(2, 1);
    if (!g_vblk.virtio_dev) {
        kprintf("[VBLK] Failed to create VirtIO device\n");
        return -1;
    }

    /* Set device ops */
    virtio_device_set_ops(g_vblk.virtio_dev, &vblk_ops, &g_vblk);

    /* Set guest memory callbacks */
    virtio_device_set_memory_callbacks(g_vblk.virtio_dev,
        vblk_guest_mem_read, vblk_guest_mem_write, NULL);

    /* Create VirtIO PCI transport */
    g_vblk.virtio_pci = virtio_pci_create(g_vblk.virtio_dev);
    if (!g_vblk.virtio_pci) {
        kprintf("[VBLK] Failed to create VirtIO PCI transport\n");
        return -1;
    }

    virtio_pci_set_irq_callback(g_vblk.virtio_pci, vblk_irq_noop, NULL);
    virtio_pci_set_bar_addr(g_vblk.virtio_pci, 0, VBLK_BAR0_BASE);
    virtio_pci_set_bar_addr(g_vblk.virtio_pci, 1, VBLK_BAR1_BASE);
    virtio_pci_set_bar_addr(g_vblk.virtio_pci, 2, VBLK_BAR2_BASE);
    virtio_pci_set_bar_addr(g_vblk.virtio_pci, 3, VBLK_BAR3_BASE);

    /* Register PIO regions */
    ret = pio_register_region(NULL, VBLK_BAR0_BASE, VBLK_BAR0_SIZE,
        vblk_bar0_read, vblk_bar0_write, g_vblk.virtio_pci, "vblk-common", 0);
    if (ret < 0) return ret;

    ret = pio_register_region(NULL, VBLK_BAR1_BASE, VBLK_BAR1_SIZE,
        vblk_bar1_read, vblk_bar1_write, g_vblk.virtio_pci, "vblk-isr", 0);
    if (ret < 0) return ret;

    ret = pio_register_region(NULL, VBLK_BAR2_BASE, VBLK_BAR2_SIZE,
        vblk_bar2_read, vblk_bar2_write, g_vblk.virtio_pci, "vblk-notify", 0);
    if (ret < 0) return ret;

    ret = pio_register_region(NULL, VBLK_BAR3_BASE, VBLK_BAR3_SIZE,
        vblk_bar3_read, vblk_bar3_write, g_vblk.virtio_pci, "vblk-devcfg", 0);
    if (ret < 0) return ret;

    /* Allocate PCI device at slot 2 */
    g_vblk.pci_dev = pci_device_alloc("virtio-blk",
        0x1AF4, 0x1042, 0x01, 0x00, &vblk_pci_ops);
    if (!g_vblk.pci_dev) {
        kprintf("[VBLK] Failed to allocate PCI device\n");
        return -1;
    }

    /* Store VirtIO PCI as private data */
    g_vblk.pci_dev->priv = g_vblk.virtio_pci;

    /* Set up I/O BAR entries (same pattern as console in device_init.c) */
    g_vblk.pci_dev->bars[0].base = VBLK_BAR0_BASE;
    g_vblk.pci_dev->bars[0].size = VBLK_BAR0_SIZE;
    g_vblk.pci_dev->bars[0].type = 1;  /* I/O space */
    g_vblk.pci_dev->bars[0].enabled = true;

    g_vblk.pci_dev->bars[1].base = VBLK_BAR1_BASE;
    g_vblk.pci_dev->bars[1].size = VBLK_BAR1_SIZE;
    g_vblk.pci_dev->bars[1].type = 1;
    g_vblk.pci_dev->bars[1].enabled = true;

    g_vblk.pci_dev->bars[2].base = VBLK_BAR2_BASE;
    g_vblk.pci_dev->bars[2].size = VBLK_BAR2_SIZE;
    g_vblk.pci_dev->bars[2].type = 1;
    g_vblk.pci_dev->bars[2].enabled = true;

    g_vblk.pci_dev->bars[3].base = VBLK_BAR3_BASE;
    g_vblk.pci_dev->bars[3].size = VBLK_BAR3_SIZE;
    g_vblk.pci_dev->bars[3].type = 1;
    g_vblk.pci_dev->bars[3].enabled = true;

    /* Write BAR values + sizing masks into raw PCI config space */
    uint32_t *cfg32 = (uint32_t *)g_vblk.pci_dev->config;
    uint32_t *wmk32 = (uint32_t *)g_vblk.pci_dev->wmask;
    cfg32[0x10/4] = (VBLK_BAR0_BASE & 0xFFFC) | 0x01;
    wmk32[0x10/4] = ~(VBLK_BAR0_SIZE - 1) & 0xFFFFFFFC;
    cfg32[0x14/4] = (VBLK_BAR1_BASE & 0xFFFC) | 0x01;
    wmk32[0x14/4] = ~(VBLK_BAR1_SIZE - 1) & 0xFFFFFFFC;
    cfg32[0x18/4] = (VBLK_BAR2_BASE & 0xFFFC) | 0x01;
    wmk32[0x18/4] = ~(VBLK_BAR2_SIZE - 1) & 0xFFFFFFFC;
    cfg32[0x1C/4] = (VBLK_BAR3_BASE & 0xFFFC) | 0x01;
    wmk32[0x1C/4] = ~(VBLK_BAR3_SIZE - 1) & 0xFFFFFFFC;

    /* Set subsystem vendor/device in config space */
    cfg32[0x2C/4] = 0x00021AF4;  /* subsys_vendor=0x1AF4, subsys_id=2 (block) */

    /* Add VirtIO PCI capability structures for modern driver */
    extern void virtio_pci_setup_caps(pci_device_t *dev,
                                      uint32_t bar0_size, uint32_t bar1_size,
                                      uint32_t bar2_size, uint32_t bar3_size);
    virtio_pci_setup_caps(g_vblk.pci_dev,
                          VBLK_BAR0_SIZE, VBLK_BAR1_SIZE,
                          VBLK_BAR2_SIZE, VBLK_BAR3_SIZE);

    /* Set interrupt line for PCI IRQ routing (IRQ 11, level-triggered) */
    g_vblk.pci_dev->config[PCI_INTERRUPT_LINE] = 11;

    /* Register device on PCI bus slot 2 */
    ret = pci_device_register(pci_host->root_bus, g_vblk.pci_dev, 2, 0);
    if (ret < 0) {
        kprintf("[VBLK] Failed to register PCI device: %d\n", ret);
        return ret;
    }

    kprintf("[VBLK] VirtIO-blk at PCI slot 2 (vendor=0x1AF4 device=0x1042)\n");
    kprintf("[VBLK] Disk: %llu bytes (%llu sectors)\n",
            (unsigned long long)disk_size,
            (unsigned long long)g_vblk.capacity);
    kprintf("[VBLK]   BAR0: I/O 0x%x  BAR1: I/O 0x%x  "
            "BAR2: I/O 0x%x  BAR3: I/O 0x%x\n",
            VBLK_BAR0_BASE, VBLK_BAR1_BASE, VBLK_BAR2_BASE, VBLK_BAR3_BASE);

    return 0;
}
