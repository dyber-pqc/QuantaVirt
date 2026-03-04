/* ===========================================================================
 * QuantaVirt Hypervisor - Bochs VBE (VESA BIOS Extensions) Emulation
 * File: devices/graphics/bochs_vbe.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Bochs VGA BIOS Extensions for high-resolution graphics modes.
 *
 * VBE Features:
 *   - Resolutions up to 2560x1600
 *   - Color depths: 8, 15, 16, 24, 32 bpp
 *   - Linear framebuffer access
 *   - Bank switching for legacy software
 *   - Hardware cursor support
 *
 * I/O Ports:
 *   0x01CE: VBE Index Register
 *   0x01CF: VBE Data Register
 *
 * MMIO Regions:
 *   PCI BAR0: Linear framebuffer (typically at 0xE0000000)
 *   PCI BAR2: MMIO registers (EDID, extensions)
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/debug.h>
#include <quantavirt/device.h>
#include <quantavirt/pci.h>

/* ===========================================================================
 * VBE Constants
 * ===========================================================================
 */

/* I/O Ports */
#define VBE_DISPI_IOPORT_INDEX      0x01CE
#define VBE_DISPI_IOPORT_DATA       0x01CF

/* VBE Registers */
#define VBE_DISPI_INDEX_ID          0x00
#define VBE_DISPI_INDEX_XRES        0x01
#define VBE_DISPI_INDEX_YRES        0x02
#define VBE_DISPI_INDEX_BPP         0x03
#define VBE_DISPI_INDEX_ENABLE      0x04
#define VBE_DISPI_INDEX_BANK        0x05
#define VBE_DISPI_INDEX_VIRT_WIDTH  0x06
#define VBE_DISPI_INDEX_VIRT_HEIGHT 0x07
#define VBE_DISPI_INDEX_X_OFFSET    0x08
#define VBE_DISPI_INDEX_Y_OFFSET    0x09
#define VBE_DISPI_INDEX_VIDEO_MEM   0x0A
#define VBE_DISPI_INDEX_DDC         0x0B
#define VBE_DISPI_INDEX_NB          0x0C

/* VBE IDs */
#define VBE_DISPI_ID0               0xB0C0
#define VBE_DISPI_ID1               0xB0C1
#define VBE_DISPI_ID2               0xB0C2
#define VBE_DISPI_ID3               0xB0C3
#define VBE_DISPI_ID4               0xB0C4
#define VBE_DISPI_ID5               0xB0C5

/* Enable flags */
#define VBE_DISPI_DISABLED          0x00
#define VBE_DISPI_ENABLED           0x01
#define VBE_DISPI_GETCAPS           0x02
#define VBE_DISPI_8BIT_DAC          0x20
#define VBE_DISPI_LFB_ENABLED       0x40
#define VBE_DISPI_NOCLEARMEM        0x80

/* Limits */
#define VBE_DISPI_MAX_XRES          2560
#define VBE_DISPI_MAX_YRES          1600
#define VBE_DISPI_MAX_BPP           32

/* Default VRAM size */
#define VBE_DEFAULT_VRAM_SIZE       (16 * 1024 * 1024)  /* 16MB */
#define VBE_MAX_VRAM_SIZE           (256 * 1024 * 1024) /* 256MB */

/* Bank size */
#define VBE_DISPI_BANK_SIZE         (64 * 1024)

/* PCI IDs */
#define VBE_PCI_VENDOR_ID           0x1234
#define VBE_PCI_DEVICE_ID           0x1111
#define VBE_PCI_CLASS               0x030000  /* VGA compatible */

/* ===========================================================================
 * EDID Data
 * ===========================================================================
 */

/* Standard EDID for a generic monitor */
static const uint8_t vbe_edid_data[128] = {
    0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00,  /* Header */
    0x44, 0x59,  /* Manufacturer ID: "DY" (Dyber) */
    0x01, 0x00,  /* Product code */
    0x01, 0x00, 0x00, 0x00,  /* Serial number */
    0x01, 0x1E,  /* Week 1, Year 2024 */
    0x01, 0x04,  /* EDID version 1.4 */
    0xA5,        /* Digital input, 8 bits/color */
    0x34, 0x1D,  /* 52cm x 29cm (24" diagonal) */
    0x78,        /* Gamma 2.2 */
    0x3A,        /* Features: RGB, preferred timing */
    /* Chromaticity */
    0xFC, 0x81, 0xA4, 0x55, 0x4D, 0x9D, 0x25, 0x12, 0x50, 0x54,
    /* Established timings */
    0x21, 0x08, 0x00,
    /* Standard timings */
    0x81, 0x80,  /* 1280x1024 @ 60Hz */
    0x81, 0x8F,  /* 1280x1024 @ 75Hz */
    0xA9, 0xC0,  /* 1600x900 @ 60Hz */
    0xD1, 0xC0,  /* 1920x1080 @ 60Hz */
    0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
    /* Detailed timing: 1920x1080 @ 60Hz */
    0x02, 0x3A, 0x80, 0x18, 0x71, 0x38, 0x2D, 0x40,
    0x58, 0x2C, 0x45, 0x00, 0xC4, 0x8E, 0x21, 0x00, 0x00, 0x1E,
    /* Monitor name */
    0x00, 0x00, 0x00, 0xFC, 0x00,
    'Q', 'u', 'a', 'n', 't', 'a', 'V', 'i', 'r', 't', ' ', 'V', 0x0A,
    /* Monitor range */
    0x00, 0x00, 0x00, 0xFD, 0x00,
    0x32, 0x4C, 0x1E, 0x51, 0x11, 0x00, 0x0A, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
    /* Unused */
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00,        /* Extension count */
    0x00,        /* Checksum (computed at runtime) */
};

/* ===========================================================================
 * VBE State
 * ===========================================================================
 */

typedef struct bochs_vbe_state {
    /* VBE registers */
    uint16_t        index;
    uint16_t        regs[VBE_DISPI_INDEX_NB];
    
    /* Display configuration */
    int             xres;
    int             yres;
    int             bpp;
    int             virt_width;
    int             virt_height;
    int             x_offset;
    int             y_offset;
    uint16_t        bank;
    bool            enabled;
    bool            lfb_enabled;
    
    /* Video memory */
    uint8_t         *vram;
    uint32_t        vram_size;
    uint64_t        lfb_base;
    
    /* Legacy VGA state (for compatibility) */
    void            *vga_state;
    
    /* EDID */
    uint8_t         edid[128];
    int             edid_read_pos;
    
    /* Dirty tracking */
    bool            dirty;
    uint32_t        dirty_y_start;
    uint32_t        dirty_y_end;
    
    /* PCI device */
    pci_device_t    *pci_dev;
    
    /* Render callback */
    void (*render_cb)(void *opaque, int x, int y, int w, int h,
                      uint8_t *data, int stride);
    void            *render_opaque;
    
    /* Statistics */
    uint64_t        pio_reads;
    uint64_t        pio_writes;
    uint64_t        lfb_reads;
    uint64_t        lfb_writes;
    uint64_t        mode_changes;
    
} bochs_vbe_state_t;

/* ===========================================================================
 * Helper Functions
 * ===========================================================================
 */

/**
 * Calculate bytes per pixel
 */
static int vbe_bytes_per_pixel(int bpp)
{
    switch (bpp) {
    case 8:  return 1;
    case 15:
    case 16: return 2;
    case 24: return 3;
    case 32: return 4;
    default: return 4;
    }
}

/**
 * Calculate line stride
 */
static int vbe_line_stride(bochs_vbe_state_t *vbe)
{
    return vbe->virt_width * vbe_bytes_per_pixel(vbe->bpp);
}

/**
 * Calculate framebuffer size
 */
static uint32_t vbe_fb_size(bochs_vbe_state_t *vbe)
{
    return vbe->virt_height * vbe_line_stride(vbe);
}

/**
 * Validate mode parameters
 */
static bool vbe_validate_mode(bochs_vbe_state_t *vbe, int xres, int yres, int bpp)
{
    uint32_t fb_size;
    
    if (xres < 1 || xres > VBE_DISPI_MAX_XRES) return false;
    if (yres < 1 || yres > VBE_DISPI_MAX_YRES) return false;
    if (bpp != 8 && bpp != 15 && bpp != 16 && bpp != 24 && bpp != 32) return false;
    
    fb_size = xres * yres * vbe_bytes_per_pixel(bpp);
    if (fb_size > vbe->vram_size) return false;
    
    return true;
}

/**
 * Mark region as dirty
 */
static void vbe_mark_dirty(bochs_vbe_state_t *vbe, uint32_t offset, uint32_t len)
{
    int stride = vbe_line_stride(vbe);
    uint32_t y_start, y_end;
    
    if (stride == 0) return;
    
    y_start = offset / stride;
    y_end = (offset + len + stride - 1) / stride;
    
    if (!vbe->dirty) {
        vbe->dirty = true;
        vbe->dirty_y_start = y_start;
        vbe->dirty_y_end = y_end;
    } else {
        if (y_start < vbe->dirty_y_start) vbe->dirty_y_start = y_start;
        if (y_end > vbe->dirty_y_end) vbe->dirty_y_end = y_end;
    }
}

/**
 * Compute EDID checksum
 */
static void vbe_compute_edid_checksum(uint8_t *edid)
{
    uint8_t sum = 0;
    for (int i = 0; i < 127; i++) {
        sum += edid[i];
    }
    edid[127] = 256 - sum;
}

/* ===========================================================================
 * VBE Register Access
 * ===========================================================================
 */

/**
 * Read VBE register
 */
static uint16_t vbe_read_reg(bochs_vbe_state_t *vbe, uint16_t index)
{
    uint16_t val = 0;
    
    switch (index) {
    case VBE_DISPI_INDEX_ID:
        val = VBE_DISPI_ID5;
        break;
        
    case VBE_DISPI_INDEX_XRES:
        val = vbe->xres;
        break;
        
    case VBE_DISPI_INDEX_YRES:
        val = vbe->yres;
        break;
        
    case VBE_DISPI_INDEX_BPP:
        val = vbe->bpp;
        break;
        
    case VBE_DISPI_INDEX_ENABLE:
        val = vbe->enabled ? VBE_DISPI_ENABLED : VBE_DISPI_DISABLED;
        if (vbe->lfb_enabled) val |= VBE_DISPI_LFB_ENABLED;
        break;
        
    case VBE_DISPI_INDEX_BANK:
        val = vbe->bank;
        break;
        
    case VBE_DISPI_INDEX_VIRT_WIDTH:
        val = vbe->virt_width;
        break;
        
    case VBE_DISPI_INDEX_VIRT_HEIGHT:
        val = vbe->virt_height;
        break;
        
    case VBE_DISPI_INDEX_X_OFFSET:
        val = vbe->x_offset;
        break;
        
    case VBE_DISPI_INDEX_Y_OFFSET:
        val = vbe->y_offset;
        break;
        
    case VBE_DISPI_INDEX_VIDEO_MEM:
        val = vbe->vram_size / (64 * 1024);  /* In 64KB units */
        break;
        
    case VBE_DISPI_INDEX_DDC:
        /* DDC/EDID read */
        if (vbe->edid_read_pos < 128) {
            val = vbe->edid[vbe->edid_read_pos++];
        }
        break;
        
    default:
        if (index < VBE_DISPI_INDEX_NB) {
            val = vbe->regs[index];
        }
        break;
    }
    
    return val;
}

/**
 * Write VBE register
 */
static void vbe_write_reg(bochs_vbe_state_t *vbe, uint16_t index, uint16_t val)
{
    switch (index) {
    case VBE_DISPI_INDEX_ID:
        /* Read-only, but store for compatibility check */
        break;
        
    case VBE_DISPI_INDEX_XRES:
        if (val <= VBE_DISPI_MAX_XRES) {
            vbe->regs[index] = val;
        }
        break;
        
    case VBE_DISPI_INDEX_YRES:
        if (val <= VBE_DISPI_MAX_YRES) {
            vbe->regs[index] = val;
        }
        break;
        
    case VBE_DISPI_INDEX_BPP:
        if (val == 8 || val == 15 || val == 16 || val == 24 || val == 32) {
            vbe->regs[index] = val;
        }
        break;
        
    case VBE_DISPI_INDEX_ENABLE:
        if (val & VBE_DISPI_GETCAPS) {
            /* Return capabilities */
            vbe->regs[VBE_DISPI_INDEX_XRES] = VBE_DISPI_MAX_XRES;
            vbe->regs[VBE_DISPI_INDEX_YRES] = VBE_DISPI_MAX_YRES;
            vbe->regs[VBE_DISPI_INDEX_BPP] = VBE_DISPI_MAX_BPP;
        } else if (val & VBE_DISPI_ENABLED) {
            /* Enable VBE mode */
            int xres = vbe->regs[VBE_DISPI_INDEX_XRES];
            int yres = vbe->regs[VBE_DISPI_INDEX_YRES];
            int bpp = vbe->regs[VBE_DISPI_INDEX_BPP];
            
            if (vbe_validate_mode(vbe, xres, yres, bpp)) {
                vbe->xres = xres;
                vbe->yres = yres;
                vbe->bpp = bpp;
                vbe->virt_width = xres;
                vbe->virt_height = yres;
                vbe->x_offset = 0;
                vbe->y_offset = 0;
                vbe->enabled = true;
                vbe->lfb_enabled = (val & VBE_DISPI_LFB_ENABLED) != 0;
                vbe->mode_changes++;
                
                if (!(val & VBE_DISPI_NOCLEARMEM)) {
                    memset(vbe->vram, 0, vbe_fb_size(vbe));
                }
                
                vbe->dirty = true;
                vbe->dirty_y_start = 0;
                vbe->dirty_y_end = vbe->yres;
                
                pr_info("vbe: Mode set %dx%d @ %d bpp (LFB=%s)\n",
                        xres, yres, bpp, vbe->lfb_enabled ? "yes" : "no");
            }
        } else {
            /* Disable VBE mode (return to VGA) */
            vbe->enabled = false;
            vbe->lfb_enabled = false;
            pr_debug("vbe: Disabled, returning to VGA mode\n");
        }
        break;
        
    case VBE_DISPI_INDEX_BANK:
        if (val < vbe->vram_size / VBE_DISPI_BANK_SIZE) {
            vbe->bank = val;
        }
        break;
        
    case VBE_DISPI_INDEX_VIRT_WIDTH:
        if (val >= vbe->xres) {
            int max_height = vbe->vram_size / (val * vbe_bytes_per_pixel(vbe->bpp));
            if (max_height >= vbe->yres) {
                vbe->virt_width = val;
                vbe->virt_height = max_height;
            }
        }
        break;
        
    case VBE_DISPI_INDEX_VIRT_HEIGHT:
        /* Usually read-only, but allow setting for compatibility */
        break;
        
    case VBE_DISPI_INDEX_X_OFFSET:
        if (val + vbe->xres <= vbe->virt_width) {
            vbe->x_offset = val;
            vbe->dirty = true;
        }
        break;
        
    case VBE_DISPI_INDEX_Y_OFFSET:
        if (val + vbe->yres <= vbe->virt_height) {
            vbe->y_offset = val;
            vbe->dirty = true;
        }
        break;
        
    case VBE_DISPI_INDEX_DDC:
        /* Reset EDID read position */
        vbe->edid_read_pos = 0;
        break;
        
    default:
        if (index < VBE_DISPI_INDEX_NB) {
            vbe->regs[index] = val;
        }
        break;
    }
}

/* ===========================================================================
 * I/O Port Handlers
 * ===========================================================================
 */

uint32_t bochs_vbe_pio_read(void *opaque, uint16_t port, int size)
{
    bochs_vbe_state_t *vbe = opaque;
    uint32_t val = 0;
    
    vbe->pio_reads++;
    
    switch (port) {
    case VBE_DISPI_IOPORT_INDEX:
        val = vbe->index;
        break;
        
    case VBE_DISPI_IOPORT_DATA:
        val = vbe_read_reg(vbe, vbe->index);
        break;
    }
    
    return val;
}

void bochs_vbe_pio_write(void *opaque, uint16_t port, uint32_t val, int size)
{
    bochs_vbe_state_t *vbe = opaque;
    
    vbe->pio_writes++;
    
    switch (port) {
    case VBE_DISPI_IOPORT_INDEX:
        vbe->index = val & 0xFF;
        break;
        
    case VBE_DISPI_IOPORT_DATA:
        vbe_write_reg(vbe, vbe->index, val);
        break;
    }
}

/* ===========================================================================
 * Linear Framebuffer Access
 * ===========================================================================
 */

uint64_t bochs_vbe_lfb_read(void *opaque, uint64_t offset, int size)
{
    bochs_vbe_state_t *vbe = opaque;
    uint64_t val = 0;
    
    vbe->lfb_reads++;
    
    if (offset + size <= vbe->vram_size) {
        memcpy(&val, vbe->vram + offset, size);
    }
    
    return val;
}

void bochs_vbe_lfb_write(void *opaque, uint64_t offset, uint64_t val, int size)
{
    bochs_vbe_state_t *vbe = opaque;
    
    vbe->lfb_writes++;
    
    if (offset + size <= vbe->vram_size) {
        memcpy(vbe->vram + offset, &val, size);
        vbe_mark_dirty(vbe, offset, size);
    }
}

/* ===========================================================================
 * Bank-Switched Memory Access (Legacy)
 * ===========================================================================
 */

uint64_t bochs_vbe_bank_read(void *opaque, uint64_t offset, int size)
{
    bochs_vbe_state_t *vbe = opaque;
    uint64_t bank_offset;
    uint64_t val = 0;
    
    bank_offset = (uint64_t)vbe->bank * VBE_DISPI_BANK_SIZE + offset;
    
    if (bank_offset + size <= vbe->vram_size) {
        memcpy(&val, vbe->vram + bank_offset, size);
    }
    
    return val;
}

void bochs_vbe_bank_write(void *opaque, uint64_t offset, uint64_t val, int size)
{
    bochs_vbe_state_t *vbe = opaque;
    uint64_t bank_offset;
    
    bank_offset = (uint64_t)vbe->bank * VBE_DISPI_BANK_SIZE + offset;
    
    if (bank_offset + size <= vbe->vram_size) {
        memcpy(vbe->vram + bank_offset, &val, size);
        vbe_mark_dirty(vbe, bank_offset, size);
    }
}

/* ===========================================================================
 * Display Update
 * ===========================================================================
 */

/**
 * Get current display parameters
 */
void bochs_vbe_get_params(bochs_vbe_state_t *vbe, int *width, int *height,
                          int *bpp, int *stride)
{
    if (vbe->enabled) {
        *width = vbe->xres;
        *height = vbe->yres;
        *bpp = vbe->bpp;
        *stride = vbe_line_stride(vbe);
    } else {
        /* VGA mode defaults */
        *width = 640;
        *height = 480;
        *bpp = 8;
        *stride = 640;
    }
}

/**
 * Get pointer to visible framebuffer
 */
uint8_t *bochs_vbe_get_framebuffer(bochs_vbe_state_t *vbe)
{
    int stride = vbe_line_stride(vbe);
    uint32_t offset = vbe->y_offset * stride + vbe->x_offset * vbe_bytes_per_pixel(vbe->bpp);
    
    if (offset < vbe->vram_size) {
        return vbe->vram + offset;
    }
    return vbe->vram;
}

/**
 * Check if display needs update
 */
bool bochs_vbe_is_dirty(bochs_vbe_state_t *vbe)
{
    return vbe->dirty;
}

/**
 * Clear dirty flag
 */
void bochs_vbe_clear_dirty(bochs_vbe_state_t *vbe)
{
    vbe->dirty = false;
    vbe->dirty_y_start = 0;
    vbe->dirty_y_end = 0;
}

/* ===========================================================================
 * PCI Interface
 * ===========================================================================
 */

static uint32_t vbe_pci_config_read(pci_device_t *dev, uint32_t reg, int size)
{
    /* Standard PCI config handled by PCI core */
    (void)dev; (void)reg; (void)size;
    return 0;
}

static void vbe_pci_config_write(pci_device_t *dev, uint32_t reg, uint32_t val, int size)
{
    /* BAR updates handled by PCI core */
    (void)dev; (void)reg; (void)val; (void)size;
}

static pci_device_ops_t vbe_pci_ops = {
    .config_read = vbe_pci_config_read,
    .config_write = vbe_pci_config_write,
};

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

/**
 * Create Bochs VBE device
 */
bochs_vbe_state_t *bochs_vbe_create(uint32_t vram_size_mb)
{
    bochs_vbe_state_t *vbe;
    uint32_t vram_size;
    
    vbe = kzalloc(sizeof(bochs_vbe_state_t), GFP_KERNEL);
    if (!vbe) return NULL;
    
    vram_size = vram_size_mb * 1024 * 1024;
    if (vram_size < 1024 * 1024) vram_size = VBE_DEFAULT_VRAM_SIZE;
    if (vram_size > VBE_MAX_VRAM_SIZE) vram_size = VBE_MAX_VRAM_SIZE;
    
    vbe->vram = kzalloc(vram_size, GFP_KERNEL);
    if (!vbe->vram) {
        kfree(vbe);
        return NULL;
    }
    
    vbe->vram_size = vram_size;
    
    /* Initialize EDID */
    memcpy(vbe->edid, vbe_edid_data, sizeof(vbe_edid_data));
    vbe_compute_edid_checksum(vbe->edid);
    
    /* Default mode */
    vbe->xres = 1024;
    vbe->yres = 768;
    vbe->bpp = 32;
    vbe->virt_width = vbe->xres;
    vbe->virt_height = vbe->yres;
    
    pr_info("vbe: Created Bochs VBE adapter (%dMB VRAM)\n", vram_size / (1024 * 1024));
    
    return vbe;
}

/**
 * Destroy Bochs VBE device
 */
void bochs_vbe_destroy(bochs_vbe_state_t *vbe)
{
    if (!vbe) return;
    
    if (vbe->vram) kfree(vbe->vram);
    
    pr_info("vbe: Destroyed (modes=%lu pio=%lu/%lu lfb=%lu/%lu)\n",
            vbe->mode_changes, vbe->pio_reads, vbe->pio_writes,
            vbe->lfb_reads, vbe->lfb_writes);
    
    kfree(vbe);
}

/**
 * Reset Bochs VBE device
 */
void bochs_vbe_reset(bochs_vbe_state_t *vbe)
{
    if (!vbe) return;
    
    memset(vbe->regs, 0, sizeof(vbe->regs));
    vbe->index = 0;
    vbe->bank = 0;
    vbe->enabled = false;
    vbe->lfb_enabled = false;
    vbe->xres = 640;
    vbe->yres = 480;
    vbe->bpp = 8;
    vbe->virt_width = 640;
    vbe->virt_height = 480;
    vbe->x_offset = 0;
    vbe->y_offset = 0;
    vbe->edid_read_pos = 0;
    vbe->dirty = true;
}

/**
 * Set render callback
 */
void bochs_vbe_set_render_callback(bochs_vbe_state_t *vbe,
                                   void (*cb)(void*, int, int, int, int, uint8_t*, int),
                                   void *opaque)
{
    vbe->render_cb = cb;
    vbe->render_opaque = opaque;
}

/**
 * Get linear framebuffer base address
 */
uint64_t bochs_vbe_get_lfb_base(bochs_vbe_state_t *vbe)
{
    return vbe->lfb_base;
}

/**
 * Set linear framebuffer base address
 */
void bochs_vbe_set_lfb_base(bochs_vbe_state_t *vbe, uint64_t base)
{
    vbe->lfb_base = base;
}

/**
 * Get VRAM size
 */
uint32_t bochs_vbe_get_vram_size(bochs_vbe_state_t *vbe)
{
    return vbe->vram_size;
}

/**
 * Check if VBE mode is enabled
 */
bool bochs_vbe_is_enabled(bochs_vbe_state_t *vbe)
{
    return vbe->enabled;
}

/**
 * Dump VBE state
 */
void bochs_vbe_dump(bochs_vbe_state_t *vbe)
{
    if (!vbe) return;
    
    pr_info("Bochs VBE State:\n");
    pr_info("  Enabled: %s (LFB: %s)\n",
            vbe->enabled ? "yes" : "no",
            vbe->lfb_enabled ? "yes" : "no");
    pr_info("  Resolution: %dx%d @ %d bpp\n", vbe->xres, vbe->yres, vbe->bpp);
    pr_info("  Virtual: %dx%d, Offset: %d,%d\n",
            vbe->virt_width, vbe->virt_height, vbe->x_offset, vbe->y_offset);
    pr_info("  Bank: %d, VRAM: %dMB\n",
            vbe->bank, vbe->vram_size / (1024 * 1024));
    pr_info("  LFB Base: 0x%lx\n", vbe->lfb_base);
}
