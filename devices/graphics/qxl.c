/* ===========================================================================
 * QuantaVirt Hypervisor - QXL Display Device
 * File: devices/graphics/qxl.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * QXL paravirtualized display adapter for SPICE protocol.
 *
 * Features:
 *   - 2D acceleration with command rings
 *   - Hardware cursor
 *   - Multiple display heads
 *   - SPICE display channel integration
 *   - Memory-efficient rendering
 *
 * Architecture:
 *   - Command ring: Guest submits draw commands
 *   - Release ring: Host returns completed command buffers
 *   - Cursor ring: Cursor updates
 *   - Surface cache: Offscreen rendering surfaces
 *
 * PCI Configuration:
 *   - BAR0: I/O ports
 *   - BAR1: Framebuffer (VRAM)
 *   - BAR2: ROM (VGA BIOS)
 *   - BAR3: MMIO (QXL RAM)
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/debug.h>
#include <quantavirt/pci.h>

#include <stdlib.h>

/* ===========================================================================
 * QXL Constants
 * ===========================================================================
 */

/* PCI IDs */
#define QXL_PCI_VENDOR_ID           0x1B36  /* Red Hat */
#define QXL_PCI_DEVICE_ID           0x0100  /* QXL */
#define QXL_PCI_REVISION            0x05

/* I/O Port offsets */
#define QXL_IO_NOTIFY_CMD           0x00
#define QXL_IO_NOTIFY_CURSOR        0x01
#define QXL_IO_UPDATE_AREA          0x02
#define QXL_IO_UPDATE_IRQ           0x03
#define QXL_IO_NOTIFY_OOM           0x04
#define QXL_IO_RESET                0x05
#define QXL_IO_SET_MODE             0x06
#define QXL_IO_LOG                  0x07
#define QXL_IO_MEMSLOT_ADD          0x08
#define QXL_IO_MEMSLOT_DEL          0x09
#define QXL_IO_DETACH_PRIMARY       0x0A
#define QXL_IO_ATTACH_PRIMARY       0x0B
#define QXL_IO_CREATE_PRIMARY       0x0C
#define QXL_IO_DESTROY_PRIMARY      0x0D
#define QXL_IO_DESTROY_SURFACE_WAIT 0x0E
#define QXL_IO_DESTROY_ALL_SURFACES 0x0F
#define QXL_IO_UPDATE_AREA_ASYNC    0x10
#define QXL_IO_MEMSLOT_ADD_ASYNC    0x11
#define QXL_IO_CREATE_PRIMARY_ASYNC 0x12
#define QXL_IO_DESTROY_PRIMARY_ASYNC 0x13
#define QXL_IO_DESTROY_SURFACE_ASYNC 0x14
#define QXL_IO_FLUSH_SURFACES_ASYNC 0x15
#define QXL_IO_FLUSH_RELEASE        0x16
#define QXL_IO_MONITORS_CONFIG_ASYNC 0x17

/* Interrupt bits */
#define QXL_INTERRUPT_DISPLAY       (1 << 0)
#define QXL_INTERRUPT_CURSOR        (1 << 1)
#define QXL_INTERRUPT_IO_CMD        (1 << 2)
#define QXL_INTERRUPT_ERROR         (1 << 3)
#define QXL_INTERRUPT_CLIENT        (1 << 4)
#define QXL_INTERRUPT_CLIENT_MONITORS (1 << 5)

/* RAM header offsets */
#define QXL_RAM_MAGIC               0x00
#define QXL_RAM_INT_PENDING         0x04
#define QXL_RAM_INT_MASK            0x08
#define QXL_RAM_LOG_BUF             0x0C
#define QXL_RAM_CMD_RING_HDR        0x14
#define QXL_RAM_CURSOR_RING_HDR     0x34
#define QXL_RAM_RELEASE_RING_HDR    0x54
#define QXL_RAM_UPDATE_SURFACE      0x74

/* QXL modes */
#define QXL_MODE_UNDEFINED          0
#define QXL_MODE_VGA                1
#define QXL_MODE_NATIVE             2

/* Surface formats */
#define QXL_SURFACE_FMT_INVALID     0
#define QXL_SURFACE_FMT_1_A         1
#define QXL_SURFACE_FMT_8_A         2
#define QXL_SURFACE_FMT_16_555      3
#define QXL_SURFACE_FMT_16_565      4
#define QXL_SURFACE_FMT_32_xRGB     5
#define QXL_SURFACE_FMT_32_ARGB     6

/* Cursor types */
#define QXL_CURSOR_TYPE_ALPHA       0
#define QXL_CURSOR_TYPE_MONO        1
#define QXL_CURSOR_TYPE_COLOR4      2
#define QXL_CURSOR_TYPE_COLOR8      3
#define QXL_CURSOR_TYPE_COLOR16     4
#define QXL_CURSOR_TYPE_COLOR24     5
#define QXL_CURSOR_TYPE_COLOR32     6

/* Command types */
#define QXL_CMD_NOP                 0
#define QXL_CMD_DRAW                1
#define QXL_CMD_UPDATE              2
#define QXL_CMD_CURSOR              3
#define QXL_CMD_MESSAGE             4
#define QXL_CMD_SURFACE             5

/* Draw types */
#define QXL_DRAW_NOP                0
#define QXL_DRAW_FILL               1
#define QXL_DRAW_OPAQUE             2
#define QXL_DRAW_COPY               3
#define QXL_DRAW_BLEND              4
#define QXL_DRAW_BLACKNESS          5
#define QXL_DRAW_WHITENESS          6
#define QXL_DRAW_INVERS             7
#define QXL_DRAW_ROP3               8
#define QXL_DRAW_STROKE             9
#define QXL_DRAW_TEXT               10
#define QXL_DRAW_TRANSPARENT        11
#define QXL_DRAW_ALPHA_BLEND        12
#define QXL_DRAW_COMPOSITE          13

/* Limits */
#define QXL_NUM_SURFACES            1024
#define QXL_MAX_RES                 16
#define QXL_MEMSLOT_COUNT           8
#define QXL_DEFAULT_VRAM_SIZE       (64 * 1024 * 1024)
#define QXL_RAM_SIZE                (4 * 1024 * 1024)

/* ===========================================================================
 * QXL Structures
 * ===========================================================================
 */

/* Ring header */
typedef struct qxl_ring_header {
    uint32_t    num_items;
    uint32_t    prod;
    uint32_t    notify_on_prod;
    uint32_t    cons;
    uint32_t    notify_on_cons;
} __attribute__((packed)) qxl_ring_header_t;

/* Command */
typedef struct qxl_command {
    uint64_t    data;
    uint32_t    type;
    uint32_t    padding;
} __attribute__((packed)) qxl_command_t;

/* Release info */
typedef struct qxl_release_info {
    uint64_t    id;
    uint64_t    next;
} __attribute__((packed)) qxl_release_info_t;

/* Rectangle */
typedef struct qxl_rect {
    int32_t     top;
    int32_t     left;
    int32_t     bottom;
    int32_t     right;
} __attribute__((packed)) qxl_rect_t;

/* Point */
typedef struct qxl_point {
    int32_t     x;
    int32_t     y;
} __attribute__((packed)) qxl_point_t;

/* Surface create */
typedef struct qxl_surface_create {
    uint32_t    width;
    uint32_t    height;
    int32_t     stride;
    uint32_t    format;
    uint64_t    data;
} __attribute__((packed)) qxl_surface_create_t;

/* Surface */
typedef struct qxl_surface {
    uint32_t        id;
    uint32_t        width;
    uint32_t        height;
    int32_t         stride;
    uint32_t        format;
    uint8_t         *data;
    bool            valid;
} qxl_surface_t;

/* Mode */
typedef struct qxl_mode {
    uint32_t    x_res;
    uint32_t    y_res;
    uint32_t    bits;
    uint32_t    stride;
    uint32_t    x_mili;
    uint32_t    y_mili;
    uint32_t    orientation;
} __attribute__((packed)) qxl_mode_t;

/* Cursor */
typedef struct qxl_cursor_state {
    bool        visible;
    int         x;
    int         y;
    int         hot_x;
    int         hot_y;
    int         width;
    int         height;
    uint8_t     type;
    uint8_t     *data;
} qxl_cursor_state_t;

/* Memslot */
typedef struct qxl_memslot {
    uint64_t    start;
    uint64_t    end;
    bool        valid;
} qxl_memslot_t;

/* ===========================================================================
 * QXL Device State
 * ===========================================================================
 */

typedef struct qxl_state {
    /* PCI device */
    pci_device_t    *pci_dev;
    
    /* Memory regions */
    uint8_t         *vram;
    uint32_t        vram_size;
    uint8_t         *ram;           /* QXL RAM with rings */
    uint32_t        ram_size;
    
    /* Rings (pointers into RAM) */
    qxl_ring_header_t   *cmd_ring;
    qxl_ring_header_t   *cursor_ring;
    qxl_ring_header_t   *release_ring;
    
    /* Interrupt state */
    uint32_t        int_pending;
    uint32_t        int_mask;
    
    /* Mode */
    uint8_t         mode;
    int             current_mode_index;
    qxl_mode_t      modes[QXL_MAX_RES];
    int             num_modes;
    
    /* Primary surface */
    qxl_surface_t   primary;
    bool            primary_active;
    
    /* Surfaces */
    qxl_surface_t   surfaces[QXL_NUM_SURFACES];
    int             surface_count;
    
    /* Memslots */
    qxl_memslot_t   memslots[QXL_MEMSLOT_COUNT];
    
    /* Cursor */
    qxl_cursor_state_t cursor;
    
    /* Guest memory access */
    int (*mem_read)(void *opaque, uint64_t addr, void *buf, size_t len);
    int (*mem_write)(void *opaque, uint64_t addr, const void *buf, size_t len);
    void            *mem_opaque;
    
    /* Render callback */
    void (*render_cb)(void *opaque, qxl_rect_t *rect, uint8_t *data, int stride);
    void            *render_opaque;
    
    /* IRQ callback */
    void (*irq_cb)(void *opaque, int level);
    void            *irq_opaque;
    
    /* Statistics */
    uint64_t        cmd_count;
    uint64_t        draw_count;
    uint64_t        cursor_count;
    uint64_t        update_count;
    
} qxl_state_t;

/* Forward declaration for qxl_reset (defined later in this file) */
void qxl_reset(qxl_state_t *qxl);

/* ===========================================================================
 * Helper Functions
 * ===========================================================================
 */

static void qxl_raise_irq(qxl_state_t *qxl, uint32_t bits)
{
    qxl->int_pending |= bits;
    
    if ((qxl->int_pending & qxl->int_mask) && qxl->irq_cb) {
        qxl->irq_cb(qxl->irq_opaque, 1);
    }
}

static void qxl_update_irq(qxl_state_t *qxl)
{
    if ((qxl->int_pending & qxl->int_mask) && qxl->irq_cb) {
        qxl->irq_cb(qxl->irq_opaque, 1);
    } else if (qxl->irq_cb) {
        qxl->irq_cb(qxl->irq_opaque, 0);
    }
}

static int qxl_format_bpp(uint32_t format)
{
    switch (format) {
    case QXL_SURFACE_FMT_1_A: return 1;
    case QXL_SURFACE_FMT_8_A: return 8;
    case QXL_SURFACE_FMT_16_555:
    case QXL_SURFACE_FMT_16_565: return 16;
    case QXL_SURFACE_FMT_32_xRGB:
    case QXL_SURFACE_FMT_32_ARGB: return 32;
    default: return 32;
    }
}

/* ===========================================================================
 * Mode Management
 * ===========================================================================
 */

static void qxl_init_modes(qxl_state_t *qxl)
{
    static const struct { int w, h; } mode_list[] = {
        { 640, 480 }, { 800, 600 }, { 1024, 768 }, { 1152, 864 },
        { 1280, 720 }, { 1280, 800 }, { 1280, 1024 }, { 1366, 768 },
        { 1440, 900 }, { 1600, 900 }, { 1680, 1050 }, { 1920, 1080 },
        { 1920, 1200 }, { 2560, 1440 }, { 2560, 1600 }, { 3840, 2160 }
    };
    
    qxl->num_modes = 0;
    
    for (size_t i = 0; i < sizeof(mode_list) / sizeof(mode_list[0]) && qxl->num_modes < QXL_MAX_RES; i++) {
        uint32_t stride = mode_list[i].w * 4;
        uint32_t size = stride * mode_list[i].h;
        
        if (size <= qxl->vram_size) {
            qxl_mode_t *m = &qxl->modes[qxl->num_modes];
            m->x_res = mode_list[i].w;
            m->y_res = mode_list[i].h;
            m->bits = 32;
            m->stride = stride;
            m->x_mili = 320;  /* 320mm width */
            m->y_mili = 240;  /* 240mm height */
            m->orientation = 0;
            qxl->num_modes++;
        }
    }
}

/* ===========================================================================
 * Surface Management
 * ===========================================================================
 */

static qxl_surface_t *qxl_find_surface(qxl_state_t *qxl, uint32_t id)
{
    if (id == 0) return qxl->primary_active ? &qxl->primary : NULL;
    if (id >= QXL_NUM_SURFACES) return NULL;
    
    return qxl->surfaces[id].valid ? &qxl->surfaces[id] : NULL;
}

static int qxl_create_surface(qxl_state_t *qxl, uint32_t id, 
                              qxl_surface_create_t *create)
{
    qxl_surface_t *surf;
    uint32_t size;
    
    if (id == 0) {
        surf = &qxl->primary;
    } else {
        if (id >= QXL_NUM_SURFACES) return -EINVAL;
        surf = &qxl->surfaces[id];
    }
    
    if (surf->valid && surf->data) {
        kfree(surf->data);
    }
    
    size = abs(create->stride) * create->height;
    surf->data = kzalloc(size, GFP_KERNEL);
    if (!surf->data) return -ENOMEM;
    
    surf->id = id;
    surf->width = create->width;
    surf->height = create->height;
    surf->stride = create->stride;
    surf->format = create->format;
    surf->valid = true;
    
    if (id == 0) {
        qxl->primary_active = true;
    } else {
        qxl->surface_count++;
    }
    
    return 0;
}

static void qxl_destroy_surface(qxl_state_t *qxl, uint32_t id)
{
    qxl_surface_t *surf = qxl_find_surface(qxl, id);
    
    if (!surf) return;
    
    if (surf->data) {
        kfree(surf->data);
        surf->data = NULL;
    }
    
    surf->valid = false;
    
    if (id == 0) {
        qxl->primary_active = false;
    } else {
        qxl->surface_count--;
    }
}

/* ===========================================================================
 * I/O Port Handlers
 * ===========================================================================
 */

uint32_t qxl_pio_read(void *opaque, uint16_t port, int size)
{
    qxl_state_t *qxl = opaque;
    
    /* Most reads are not meaningful for QXL */
    return 0;
}

void qxl_pio_write(void *opaque, uint16_t port, uint32_t val, int size)
{
    qxl_state_t *qxl = opaque;
    
    switch (port & 0xFF) {
    case QXL_IO_NOTIFY_CMD:
        /* Process command ring */
        qxl->cmd_count++;
        break;
        
    case QXL_IO_NOTIFY_CURSOR:
        /* Process cursor ring */
        qxl->cursor_count++;
        break;
        
    case QXL_IO_UPDATE_AREA:
        /* Trigger display update */
        qxl->update_count++;
        if (qxl->render_cb && qxl->primary_active) {
            qxl_rect_t rect = { 0, 0, qxl->primary.height, qxl->primary.width };
            qxl->render_cb(qxl->render_opaque, &rect,
                          qxl->primary.data, qxl->primary.stride);
        }
        break;
        
    case QXL_IO_UPDATE_IRQ:
        qxl_update_irq(qxl);
        break;
        
    case QXL_IO_RESET:
        qxl_reset(qxl);
        break;
        
    case QXL_IO_SET_MODE:
        if (val < (uint32_t)qxl->num_modes) {
            qxl->current_mode_index = val;
            qxl->mode = QXL_MODE_NATIVE;
        }
        break;
        
    case QXL_IO_CREATE_PRIMARY: {
        qxl_surface_create_t create;
        create.width = qxl->modes[qxl->current_mode_index].x_res;
        create.height = qxl->modes[qxl->current_mode_index].y_res;
        create.stride = qxl->modes[qxl->current_mode_index].stride;
        create.format = QXL_SURFACE_FMT_32_xRGB;
        create.data = 0;
        qxl_create_surface(qxl, 0, &create);
        break;
    }
        
    case QXL_IO_DESTROY_PRIMARY:
        qxl_destroy_surface(qxl, 0);
        break;
        
    case QXL_IO_DESTROY_ALL_SURFACES:
        for (int i = 1; i < QXL_NUM_SURFACES; i++) {
            qxl_destroy_surface(qxl, i);
        }
        break;
        
    case QXL_IO_MEMSLOT_ADD:
        /* Memslot configuration handled via RAM */
        break;
        
    case QXL_IO_MEMSLOT_DEL:
        if (val < QXL_MEMSLOT_COUNT) {
            qxl->memslots[val].valid = false;
        }
        break;
        
    case QXL_IO_LOG:
        /* Guest log message - would read from RAM log buffer */
        break;
    }
}

/* ===========================================================================
 * RAM Access
 * ===========================================================================
 */

uint64_t qxl_ram_read(void *opaque, uint64_t offset, int size)
{
    qxl_state_t *qxl = opaque;
    uint64_t val = 0;
    
    if (offset + size <= qxl->ram_size) {
        memcpy(&val, qxl->ram + offset, size);
    }
    
    return val;
}

void qxl_ram_write(void *opaque, uint64_t offset, uint64_t val, int size)
{
    qxl_state_t *qxl = opaque;
    
    if (offset + size <= qxl->ram_size) {
        memcpy(qxl->ram + offset, &val, size);
    }
    
    /* Handle special locations */
    if (offset == QXL_RAM_INT_MASK) {
        qxl->int_mask = val;
        qxl_update_irq(qxl);
    }
}

/* ===========================================================================
 * VRAM Access
 * ===========================================================================
 */

uint64_t qxl_vram_read(void *opaque, uint64_t offset, int size)
{
    qxl_state_t *qxl = opaque;
    uint64_t val = 0;
    
    if (offset + size <= qxl->vram_size) {
        memcpy(&val, qxl->vram + offset, size);
    }
    
    return val;
}

void qxl_vram_write(void *opaque, uint64_t offset, uint64_t val, int size)
{
    qxl_state_t *qxl = opaque;
    
    if (offset + size <= qxl->vram_size) {
        memcpy(qxl->vram + offset, &val, size);
    }
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

qxl_state_t *qxl_create(uint32_t vram_size_mb)
{
    qxl_state_t *qxl;
    uint32_t vram_size;
    
    qxl = kzalloc(sizeof(qxl_state_t), GFP_KERNEL);
    if (!qxl) return NULL;
    
    vram_size = vram_size_mb * 1024 * 1024;
    if (vram_size < 8 * 1024 * 1024) vram_size = QXL_DEFAULT_VRAM_SIZE;
    
    qxl->vram = kzalloc(vram_size, GFP_KERNEL);
    if (!qxl->vram) {
        kfree(qxl);
        return NULL;
    }
    
    qxl->ram = kzalloc(QXL_RAM_SIZE, GFP_KERNEL);
    if (!qxl->ram) {
        kfree(qxl->vram);
        kfree(qxl);
        return NULL;
    }
    
    qxl->vram_size = vram_size;
    qxl->ram_size = QXL_RAM_SIZE;
    
    /* Set up ring pointers */
    qxl->cmd_ring = (qxl_ring_header_t *)(qxl->ram + QXL_RAM_CMD_RING_HDR);
    qxl->cursor_ring = (qxl_ring_header_t *)(qxl->ram + QXL_RAM_CURSOR_RING_HDR);
    qxl->release_ring = (qxl_ring_header_t *)(qxl->ram + QXL_RAM_RELEASE_RING_HDR);
    
    /* Write magic */
    *(uint32_t *)(qxl->ram + QXL_RAM_MAGIC) = 0x51584C20;  /* "QXL " */
    
    qxl_init_modes(qxl);
    
    qxl->mode = QXL_MODE_UNDEFINED;
    qxl->int_mask = 0;
    
    pr_info("qxl: Created (%dMB VRAM, %d modes)\n",
            vram_size / (1024 * 1024), qxl->num_modes);
    
    return qxl;
}

void qxl_destroy(qxl_state_t *qxl)
{
    if (!qxl) return;
    
    /* Free surfaces */
    if (qxl->primary.data) kfree(qxl->primary.data);
    for (int i = 0; i < QXL_NUM_SURFACES; i++) {
        if (qxl->surfaces[i].data) kfree(qxl->surfaces[i].data);
    }
    if (qxl->cursor.data) kfree(qxl->cursor.data);
    
    if (qxl->ram) kfree(qxl->ram);
    if (qxl->vram) kfree(qxl->vram);
    
    pr_info("qxl: Destroyed (cmds=%lu draws=%lu updates=%lu)\n",
            qxl->cmd_count, qxl->draw_count, qxl->update_count);
    
    kfree(qxl);
}

void qxl_reset(qxl_state_t *qxl)
{
    if (!qxl) return;
    
    /* Destroy all surfaces */
    qxl_destroy_surface(qxl, 0);
    for (int i = 1; i < QXL_NUM_SURFACES; i++) {
        qxl_destroy_surface(qxl, i);
    }
    
    /* Reset memslots */
    for (int i = 0; i < QXL_MEMSLOT_COUNT; i++) {
        qxl->memslots[i].valid = false;
    }
    
    /* Reset interrupt state */
    qxl->int_pending = 0;
    qxl->int_mask = 0;
    
    /* Reset rings */
    memset(qxl->cmd_ring, 0, sizeof(*qxl->cmd_ring));
    memset(qxl->cursor_ring, 0, sizeof(*qxl->cursor_ring));
    memset(qxl->release_ring, 0, sizeof(*qxl->release_ring));
    
    qxl->mode = QXL_MODE_UNDEFINED;
    qxl->current_mode_index = 0;
}

void qxl_set_render_callback(qxl_state_t *qxl,
                             void (*cb)(void*, qxl_rect_t*, uint8_t*, int),
                             void *opaque)
{
    qxl->render_cb = cb;
    qxl->render_opaque = opaque;
}

void qxl_set_irq_callback(qxl_state_t *qxl,
                          void (*cb)(void*, int),
                          void *opaque)
{
    qxl->irq_cb = cb;
    qxl->irq_opaque = opaque;
}

void qxl_get_resolution(qxl_state_t *qxl, int *width, int *height)
{
    if (qxl->primary_active) {
        *width = qxl->primary.width;
        *height = qxl->primary.height;
    } else if (qxl->num_modes > 0) {
        *width = qxl->modes[0].x_res;
        *height = qxl->modes[0].y_res;
    } else {
        *width = 1024;
        *height = 768;
    }
}

uint8_t *qxl_get_framebuffer(qxl_state_t *qxl)
{
    return qxl->primary_active ? qxl->primary.data : NULL;
}
