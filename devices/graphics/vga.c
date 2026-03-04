/* ===========================================================================
 * QuantaVirt Hypervisor - VGA Emulation
 * File: devices/graphics/vga.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Standard VGA (Video Graphics Array) adapter emulation.
 *
 * VGA Architecture:
 *   - Sequencer: Controls memory access timing
 *   - Graphics Controller: Handles read/write modes
 *   - CRT Controller: Display timing and cursor
 *   - Attribute Controller: Color and display attributes
 *   - DAC: Digital-to-Analog Converter (palette)
 *
 * Memory Map:
 *   0xA0000-0xAFFFF: VGA graphics memory (64KB window)
 *   0xB0000-0xB7FFF: MDA text buffer
 *   0xB8000-0xBFFFF: CGA/VGA text buffer
 *   0xC0000-0xC7FFF: VGA BIOS ROM
 *
 * I/O Ports:
 *   0x3C0-0x3CF: Attribute, Sequencer, DAC, Graphics
 *   0x3D4-0x3D5: CRT Controller (color)
 *   0x3DA: Input Status 1 (color)
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/debug.h>
#include <quantavirt/device.h>

/* ===========================================================================
 * VGA Constants
 * ===========================================================================
 */

/* I/O Ports */
#define VGA_AC_INDEX            0x3C0
#define VGA_AC_WRITE            0x3C0
#define VGA_AC_READ             0x3C1
#define VGA_MISC_WRITE          0x3C2
#define VGA_SEQ_INDEX           0x3C4
#define VGA_SEQ_DATA            0x3C5
#define VGA_DAC_MASK            0x3C6
#define VGA_DAC_READ_INDEX      0x3C7
#define VGA_DAC_WRITE_INDEX     0x3C8
#define VGA_DAC_DATA            0x3C9
#define VGA_FEATURE_READ        0x3CA
#define VGA_MISC_READ           0x3CC
#define VGA_GC_INDEX            0x3CE
#define VGA_GC_DATA             0x3CF
#define VGA_CRTC_INDEX          0x3D4
#define VGA_CRTC_DATA           0x3D5
#define VGA_INSTAT1_READ        0x3DA
#define VGA_FEATURE_WRITE       0x3DA

/* Sequencer Registers */
#define VGA_SEQ_RESET           0x00
#define VGA_SEQ_CLOCK           0x01
#define VGA_SEQ_PLANE_MASK      0x02
#define VGA_SEQ_CHAR_MAP        0x03
#define VGA_SEQ_MEMORY_MODE     0x04

/* Graphics Controller Registers */
#define VGA_GC_SET_RESET        0x00
#define VGA_GC_ENABLE_SET_RESET 0x01
#define VGA_GC_COLOR_COMPARE    0x02
#define VGA_GC_DATA_ROTATE      0x03
#define VGA_GC_READ_MAP         0x04
#define VGA_GC_MODE             0x05
#define VGA_GC_MISC             0x06
#define VGA_GC_COLOR_DONT_CARE  0x07
#define VGA_GC_BIT_MASK         0x08

/* CRT Controller Registers */
#define VGA_CRTC_H_TOTAL        0x00
#define VGA_CRTC_H_DISP_END     0x01
#define VGA_CRTC_H_BLANK_START  0x02
#define VGA_CRTC_H_BLANK_END    0x03
#define VGA_CRTC_H_SYNC_START   0x04
#define VGA_CRTC_H_SYNC_END     0x05
#define VGA_CRTC_V_TOTAL        0x06
#define VGA_CRTC_OVERFLOW       0x07
#define VGA_CRTC_PRESET_ROW     0x08
#define VGA_CRTC_MAX_SCAN       0x09
#define VGA_CRTC_CURSOR_START   0x0A
#define VGA_CRTC_CURSOR_END     0x0B
#define VGA_CRTC_START_ADDR_HI  0x0C
#define VGA_CRTC_START_ADDR_LO  0x0D
#define VGA_CRTC_CURSOR_LOC_HI  0x0E
#define VGA_CRTC_CURSOR_LOC_LO  0x0F
#define VGA_CRTC_V_SYNC_START   0x10
#define VGA_CRTC_V_SYNC_END     0x11
#define VGA_CRTC_V_DISP_END     0x12
#define VGA_CRTC_OFFSET         0x13
#define VGA_CRTC_UNDERLINE      0x14
#define VGA_CRTC_V_BLANK_START  0x15
#define VGA_CRTC_V_BLANK_END    0x16
#define VGA_CRTC_MODE_CTRL      0x17
#define VGA_CRTC_LINE_COMPARE   0x18

/* Attribute Controller Registers */
#define VGA_AC_PALETTE_0        0x00
#define VGA_AC_MODE             0x10
#define VGA_AC_OVERSCAN         0x11
#define VGA_AC_COLOR_PLANE_EN   0x12
#define VGA_AC_H_PEL_PAN        0x13
#define VGA_AC_COLOR_SELECT     0x14

/* Memory sizes */
#define VGA_VRAM_SIZE           (256 * 1024)
#define VGA_TEXT_COLS           80
#define VGA_TEXT_ROWS           25
#define VGA_FONT_HEIGHT         16

/* Memory regions */
#define VGA_MEM_A0000           0xA0000
#define VGA_MEM_B0000           0xB0000
#define VGA_MEM_B8000           0xB8000

/* ===========================================================================
 * VGA State
 * ===========================================================================
 */

typedef struct vga_state {
    /* Video RAM */
    uint8_t         *vram;
    uint32_t        vram_size;
    
    /* Latch for planar reads */
    uint8_t         latch[4];
    
    /* Sequencer */
    uint8_t         seq_index;
    uint8_t         seq[8];
    
    /* Graphics Controller */
    uint8_t         gc_index;
    uint8_t         gc[16];
    
    /* CRT Controller */
    uint8_t         crtc_index;
    uint8_t         crtc[32];
    
    /* Attribute Controller */
    uint8_t         ac_index;
    uint8_t         ac[32];
    bool            ac_flip_flop;
    
    /* DAC */
    uint8_t         dac_read_index;
    uint8_t         dac_write_index;
    uint8_t         dac_state;
    uint8_t         dac_mask;
    uint8_t         dac[768];
    
    /* Miscellaneous */
    uint8_t         misc_output;
    uint8_t         feature_ctrl;
    uint8_t         input_status_0;
    uint8_t         input_status_1;
    
    /* Display state */
    int             width;
    int             height;
    int             bpp;
    bool            text_mode;
    
    /* Cursor */
    uint16_t        cursor_pos;
    uint8_t         cursor_start;
    uint8_t         cursor_end;
    bool            cursor_visible;
    
    /* Dirty tracking */
    bool            dirty;
    uint32_t        dirty_start;
    uint32_t        dirty_end;
    
    /* Render callback */
    void (*render_cb)(void *opaque, int x, int y, int w, int h);
    void            *render_opaque;
    
    /* Statistics */
    uint64_t        pio_reads;
    uint64_t        pio_writes;
    uint64_t        mmio_reads;
    uint64_t        mmio_writes;
    
} vga_state_t;

/* Forward declaration for vga_reset (defined later in this file) */
void vga_reset(vga_state_t *vga);

/* ===========================================================================
 * Default VGA Palette
 * ===========================================================================
 */

static const uint8_t vga_default_palette[48] = {
    0x00, 0x00, 0x00,  0x00, 0x00, 0x2A,  0x00, 0x2A, 0x00,  0x00, 0x2A, 0x2A,
    0x2A, 0x00, 0x00,  0x2A, 0x00, 0x2A,  0x2A, 0x15, 0x00,  0x2A, 0x2A, 0x2A,
    0x15, 0x15, 0x15,  0x15, 0x15, 0x3F,  0x15, 0x3F, 0x15,  0x15, 0x3F, 0x3F,
    0x3F, 0x15, 0x15,  0x3F, 0x15, 0x3F,  0x3F, 0x3F, 0x15,  0x3F, 0x3F, 0x3F,
};

/* ===========================================================================
 * Helper Functions
 * ===========================================================================
 */

static int vga_get_memory_mode(vga_state_t *vga)
{
    return (vga->gc[VGA_GC_MISC] >> 2) & 0x03;
}

static int vga_get_write_mode(vga_state_t *vga)
{
    return vga->gc[VGA_GC_MODE] & 0x03;
}

static int vga_get_read_mode(vga_state_t *vga)
{
    return (vga->gc[VGA_GC_MODE] >> 3) & 0x01;
}

static void vga_mark_dirty(vga_state_t *vga, uint32_t offset, uint32_t len)
{
    if (!vga->dirty) {
        vga->dirty = true;
        vga->dirty_start = offset;
        vga->dirty_end = offset + len;
    } else {
        if (offset < vga->dirty_start) vga->dirty_start = offset;
        if (offset + len > vga->dirty_end) vga->dirty_end = offset + len;
    }
}

static uint8_t vga_apply_logical_op(vga_state_t *vga, uint8_t val, uint8_t latch)
{
    int op = (vga->gc[VGA_GC_DATA_ROTATE] >> 3) & 0x03;
    switch (op) {
    case 0: return val;
    case 1: return val & latch;
    case 2: return val | latch;
    case 3: return val ^ latch;
    }
    return val;
}

static uint8_t vga_apply_bit_mask(uint8_t val, uint8_t latch, uint8_t mask)
{
    return (val & mask) | (latch & ~mask);
}

/* ===========================================================================
 * VGA Memory Access
 * ===========================================================================
 */

static uint32_t vga_mem_offset(vga_state_t *vga, uint32_t addr)
{
    int mem_mode = vga_get_memory_mode(vga);
    uint32_t offset;
    
    switch (mem_mode) {
    case 0: offset = addr - VGA_MEM_A0000; break;
    case 1: offset = addr - VGA_MEM_A0000; if (offset >= 0x10000) return 0xFFFFFFFF; break;
    case 2: offset = addr - VGA_MEM_B0000; if (offset >= 0x8000) return 0xFFFFFFFF; break;
    case 3: offset = addr - VGA_MEM_B8000; if (offset >= 0x8000) return 0xFFFFFFFF; break;
    default: return 0xFFFFFFFF;
    }
    return offset;
}

static uint8_t vga_mem_read(vga_state_t *vga, uint32_t addr)
{
    uint32_t offset;
    int plane;
    uint8_t val;
    
    vga->mmio_reads++;
    offset = vga_mem_offset(vga, addr);
    if (offset == 0xFFFFFFFF) return 0xFF;
    
    /* Chain-4 mode */
    if (vga->seq[VGA_SEQ_MEMORY_MODE] & 0x08) {
        plane = offset & 0x03;
        offset = (offset & ~0x03) | (plane << 16);
        if (offset < vga->vram_size) return vga->vram[offset];
        return 0xFF;
    }
    
    /* Odd/Even or planar */
    if (!(vga->seq[VGA_SEQ_MEMORY_MODE] & 0x04)) {
        plane = offset & 0x01;
        offset &= ~0x01;
    } else {
        plane = vga->gc[VGA_GC_READ_MAP] & 0x03;
    }
    
    /* Load latch */
    for (int p = 0; p < 4; p++) {
        uint32_t po = offset + (p << 16);
        if (po < vga->vram_size) vga->latch[p] = vga->vram[po];
    }
    
    if (vga_get_read_mode(vga) == 0) {
        val = vga->latch[plane];
    } else {
        uint8_t cc = vga->gc[VGA_GC_COLOR_COMPARE];
        uint8_t cdc = vga->gc[VGA_GC_COLOR_DONT_CARE];
        val = 0xFF;
        for (int bit = 0; bit < 8; bit++) {
            for (int p = 0; p < 4; p++) {
                if (cdc & (1 << p)) continue;
                if (((cc >> p) & 1) != ((vga->latch[p] >> bit) & 1)) {
                    val &= ~(1 << bit);
                    break;
                }
            }
        }
    }
    return val;
}

static void vga_mem_write(vga_state_t *vga, uint32_t addr, uint8_t val)
{
    uint32_t offset;
    uint8_t plane_mask, bit_mask, set_reset, enable_sr;
    uint8_t data[4];
    int rotate;
    
    vga->mmio_writes++;
    offset = vga_mem_offset(vga, addr);
    if (offset == 0xFFFFFFFF) return;
    
    /* Chain-4 mode */
    if (vga->seq[VGA_SEQ_MEMORY_MODE] & 0x08) {
        int plane = offset & 0x03;
        uint32_t po = (offset & ~0x03) | (plane << 16);
        if (po < vga->vram_size) {
            vga->vram[po] = val;
            vga_mark_dirty(vga, po, 1);
        }
        return;
    }
    
    /* Odd/Even mode */
    if (!(vga->seq[VGA_SEQ_MEMORY_MODE] & 0x04)) {
        int plane = offset & 0x01;
        offset &= ~0x01;
        uint32_t po = offset + (plane << 16);
        if (po < vga->vram_size) {
            vga->vram[po] = val;
            vga_mark_dirty(vga, po, 1);
        }
        return;
    }
    
    /* Planar mode */
    plane_mask = vga->seq[VGA_SEQ_PLANE_MASK] & 0x0F;
    bit_mask = vga->gc[VGA_GC_BIT_MASK];
    set_reset = vga->gc[VGA_GC_SET_RESET];
    enable_sr = vga->gc[VGA_GC_ENABLE_SET_RESET];
    rotate = vga->gc[VGA_GC_DATA_ROTATE] & 0x07;
    
    if (rotate) val = (val >> rotate) | (val << (8 - rotate));
    
    switch (vga_get_write_mode(vga)) {
    case 0:
        for (int p = 0; p < 4; p++) {
            data[p] = (enable_sr & (1 << p)) ? ((set_reset & (1 << p)) ? 0xFF : 0x00) : val;
            data[p] = vga_apply_logical_op(vga, data[p], vga->latch[p]);
            data[p] = vga_apply_bit_mask(data[p], vga->latch[p], bit_mask);
        }
        break;
    case 1:
        for (int p = 0; p < 4; p++) data[p] = vga->latch[p];
        break;
    case 2:
        for (int p = 0; p < 4; p++) {
            data[p] = (val & (1 << p)) ? 0xFF : 0x00;
            data[p] = vga_apply_logical_op(vga, data[p], vga->latch[p]);
            data[p] = vga_apply_bit_mask(data[p], vga->latch[p], bit_mask);
        }
        break;
    case 3:
        bit_mask &= val;
        for (int p = 0; p < 4; p++) {
            data[p] = (set_reset & (1 << p)) ? 0xFF : 0x00;
            data[p] = vga_apply_bit_mask(data[p], vga->latch[p], bit_mask);
        }
        break;
    }
    
    for (int p = 0; p < 4; p++) {
        if (plane_mask & (1 << p)) {
            uint32_t po = offset + (p << 16);
            if (po < vga->vram_size) {
                vga->vram[po] = data[p];
                vga_mark_dirty(vga, po, 1);
            }
        }
    }
}

/* ===========================================================================
 * VGA Register Access
 * ===========================================================================
 */

static uint8_t vga_seq_read(vga_state_t *vga, uint8_t idx)
{
    return (idx < 8) ? vga->seq[idx] : 0xFF;
}

static void vga_seq_write(vga_state_t *vga, uint8_t idx, uint8_t val)
{
    if (idx < 8) {
        vga->seq[idx] = val;
        if (idx == VGA_SEQ_MEMORY_MODE) vga->dirty = true;
    }
}

static uint8_t vga_gc_read(vga_state_t *vga, uint8_t idx)
{
    return (idx < 16) ? vga->gc[idx] : 0xFF;
}

static void vga_gc_write(vga_state_t *vga, uint8_t idx, uint8_t val)
{
    if (idx < 16) {
        vga->gc[idx] = val;
        if (idx == VGA_GC_MODE || idx == VGA_GC_MISC) vga->dirty = true;
    }
}

static uint8_t vga_crtc_read(vga_state_t *vga, uint8_t idx)
{
    return (idx < 32) ? vga->crtc[idx] : 0xFF;
}

static void vga_crtc_write(vga_state_t *vga, uint8_t idx, uint8_t val)
{
    if (idx < 32) {
        vga->crtc[idx] = val;
        if (idx == VGA_CRTC_CURSOR_START) {
            vga->cursor_start = val & 0x1F;
            vga->cursor_visible = !(val & 0x20);
        } else if (idx == VGA_CRTC_CURSOR_END) {
            vga->cursor_end = val & 0x1F;
        } else if (idx == VGA_CRTC_CURSOR_LOC_HI) {
            vga->cursor_pos = (vga->cursor_pos & 0x00FF) | (val << 8);
        } else if (idx == VGA_CRTC_CURSOR_LOC_LO) {
            vga->cursor_pos = (vga->cursor_pos & 0xFF00) | val;
        }
        if (idx <= VGA_CRTC_V_BLANK_END) vga->dirty = true;
    }
}

static uint8_t vga_ac_read(vga_state_t *vga, uint8_t idx)
{
    return (idx < 32) ? vga->ac[idx] : 0xFF;
}

static void vga_ac_write(vga_state_t *vga, uint8_t idx, uint8_t val)
{
    if (idx < 32) { vga->ac[idx] = val; vga->dirty = true; }
}

/* ===========================================================================
 * VGA I/O Port Handlers
 * ===========================================================================
 */

uint32_t vga_pio_read(void *opaque, uint16_t port, int size)
{
    vga_state_t *vga = opaque;
    uint32_t val = 0xFF;
    
    vga->pio_reads++;
    
    switch (port) {
    case VGA_AC_READ: val = vga_ac_read(vga, vga->ac_index); break;
    case VGA_MISC_READ: val = vga->misc_output; break;
    case VGA_SEQ_INDEX: val = vga->seq_index; break;
    case VGA_SEQ_DATA: val = vga_seq_read(vga, vga->seq_index); break;
    case VGA_DAC_MASK: val = vga->dac_mask; break;
    case VGA_DAC_READ_INDEX: val = vga->dac_state; break;
    case VGA_DAC_DATA:
        val = vga->dac[vga->dac_read_index * 3 + vga->dac_state];
        if (++vga->dac_state >= 3) { vga->dac_state = 0; vga->dac_read_index++; }
        break;
    case VGA_FEATURE_READ: val = vga->feature_ctrl; break;
    case VGA_GC_INDEX: val = vga->gc_index; break;
    case VGA_GC_DATA: val = vga_gc_read(vga, vga->gc_index); break;
    case VGA_CRTC_INDEX: val = vga->crtc_index; break;
    case VGA_CRTC_DATA: val = vga_crtc_read(vga, vga->crtc_index); break;
    case VGA_INSTAT1_READ:
        vga->ac_flip_flop = false;
        vga->input_status_1 ^= 0x08;
        val = vga->input_status_1;
        break;
    }
    return val;
}

void vga_pio_write(void *opaque, uint16_t port, uint32_t val, int size)
{
    vga_state_t *vga = opaque;
    
    vga->pio_writes++;
    
    switch (port) {
    case VGA_AC_INDEX:
        if (!vga->ac_flip_flop) vga->ac_index = val & 0x3F;
        else vga_ac_write(vga, vga->ac_index & 0x1F, val);
        vga->ac_flip_flop = !vga->ac_flip_flop;
        break;
    case VGA_MISC_WRITE: vga->misc_output = val; break;
    case VGA_SEQ_INDEX: vga->seq_index = val & 0x07; break;
    case VGA_SEQ_DATA: vga_seq_write(vga, vga->seq_index, val); break;
    case VGA_DAC_MASK: vga->dac_mask = val; break;
    case VGA_DAC_READ_INDEX: vga->dac_read_index = val; vga->dac_state = 0; break;
    case VGA_DAC_WRITE_INDEX: vga->dac_write_index = val; vga->dac_state = 0; break;
    case VGA_DAC_DATA:
        vga->dac[vga->dac_write_index * 3 + vga->dac_state] = val & 0x3F;
        if (++vga->dac_state >= 3) { vga->dac_state = 0; vga->dac_write_index++; vga->dirty = true; }
        break;
    case VGA_GC_INDEX: vga->gc_index = val & 0x0F; break;
    case VGA_GC_DATA: vga_gc_write(vga, vga->gc_index, val); break;
    case VGA_CRTC_INDEX: vga->crtc_index = val & 0x3F; break;
    case VGA_CRTC_DATA: vga_crtc_write(vga, vga->crtc_index, val); break;
    case VGA_FEATURE_WRITE: vga->feature_ctrl = val; break;
    }
}

/* ===========================================================================
 * VGA MMIO Handlers
 * ===========================================================================
 */

uint64_t vga_mmio_read(void *opaque, uint64_t addr, int size)
{
    vga_state_t *vga = opaque;
    uint64_t val = 0;
    for (int i = 0; i < size; i++)
        val |= (uint64_t)vga_mem_read(vga, addr + i) << (i * 8);
    return val;
}

void vga_mmio_write(void *opaque, uint64_t addr, uint64_t val, int size)
{
    vga_state_t *vga = opaque;
    for (int i = 0; i < size; i++)
        vga_mem_write(vga, addr + i, (val >> (i * 8)) & 0xFF);
}

/* ===========================================================================
 * Display Functions
 * ===========================================================================
 */

void vga_get_resolution(vga_state_t *vga, int *width, int *height)
{
    int h_disp = vga->crtc[VGA_CRTC_H_DISP_END] + 1;
    int v_disp = vga->crtc[VGA_CRTC_V_DISP_END];
    
    if (vga->crtc[VGA_CRTC_OVERFLOW] & 0x02) v_disp |= 0x100;
    if (vga->crtc[VGA_CRTC_OVERFLOW] & 0x40) v_disp |= 0x200;
    v_disp++;
    
    if (vga->crtc[VGA_CRTC_MAX_SCAN] & 0x80) v_disp *= 2;
    h_disp *= (vga->seq[VGA_SEQ_CLOCK] & 0x08) ? 9 : 8;
    
    *width = h_disp;
    *height = v_disp;
}

bool vga_is_text_mode(vga_state_t *vga)
{
    return !(vga->gc[VGA_GC_MISC] & 0x01);
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

vga_state_t *vga_create(void)
{
    vga_state_t *vga = kzalloc(sizeof(vga_state_t), GFP_KERNEL);
    if (!vga) return NULL;
    
    vga->vram = kzalloc(VGA_VRAM_SIZE, GFP_KERNEL);
    if (!vga->vram) { kfree(vga); return NULL; }
    
    vga->vram_size = VGA_VRAM_SIZE;
    vga_reset(vga);
    
    pr_info("vga: Created VGA adapter (%dKB VRAM)\n", VGA_VRAM_SIZE / 1024);
    return vga;
}

void vga_destroy(vga_state_t *vga)
{
    if (!vga) return;
    if (vga->vram) kfree(vga->vram);
    pr_info("vga: Destroyed (pio=%lu/%lu mmio=%lu/%lu)\n",
            vga->pio_reads, vga->pio_writes, vga->mmio_reads, vga->mmio_writes);
    kfree(vga);
}

void vga_reset(vga_state_t *vga)
{
    if (!vga) return;
    
    memset(vga->seq, 0, sizeof(vga->seq));
    memset(vga->gc, 0, sizeof(vga->gc));
    memset(vga->crtc, 0, sizeof(vga->crtc));
    memset(vga->ac, 0, sizeof(vga->ac));
    memset(vga->latch, 0, sizeof(vga->latch));
    
    vga->seq[VGA_SEQ_PLANE_MASK] = 0x0F;
    vga->seq[VGA_SEQ_MEMORY_MODE] = 0x02;
    vga->gc[VGA_GC_MISC] = 0x0E;
    
    vga->crtc[VGA_CRTC_H_TOTAL] = 0x5F;
    vga->crtc[VGA_CRTC_H_DISP_END] = 0x4F;
    vga->crtc[VGA_CRTC_V_TOTAL] = 0xBF;
    vga->crtc[VGA_CRTC_V_DISP_END] = 0x8F;
    vga->crtc[VGA_CRTC_MAX_SCAN] = 0x4F;
    vga->crtc[VGA_CRTC_CURSOR_START] = 0x0E;
    vga->crtc[VGA_CRTC_CURSOR_END] = 0x0F;
    
    vga->dac_mask = 0xFF;
    memcpy(vga->dac, vga_default_palette, sizeof(vga_default_palette));
    vga->misc_output = 0x67;
    vga->ac_flip_flop = false;
    vga->cursor_visible = true;
    vga->dirty = true;
    vga->width = 640;
    vga->height = 400;
    vga->text_mode = true;
}

void vga_set_render_callback(vga_state_t *vga, void (*cb)(void*, int, int, int, int), void *opaque)
{
    vga->render_cb = cb;
    vga->render_opaque = opaque;
}

uint8_t *vga_get_vram(vga_state_t *vga) { return vga->vram; }
