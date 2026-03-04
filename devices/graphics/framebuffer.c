/* ===========================================================================
 * QuantaVirt Hypervisor - Framebuffer Management
 * File: devices/graphics/framebuffer.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Generic framebuffer abstraction layer for display output.
 *
 * Features:
 *   - Format conversion (RGB/BGR, various depths)
 *   - Dirty rectangle tracking
 *   - Double buffering support
 *   - Hardware cursor overlay
 *   - Display scaling
 *   - Screen capture
 *
 * Supported Formats:
 *   - 8-bit indexed color (palette)
 *   - 15-bit RGB (5-5-5)
 *   - 16-bit RGB (5-6-5)
 *   - 24-bit RGB/BGR
 *   - 32-bit RGBA/BGRA/ARGB/ABGR
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/debug.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

/* Pixel formats */
#define FB_FORMAT_INDEXED8      0x01
#define FB_FORMAT_RGB555        0x02
#define FB_FORMAT_RGB565        0x03
#define FB_FORMAT_RGB888        0x04
#define FB_FORMAT_BGR888        0x05
#define FB_FORMAT_RGBX8888      0x06
#define FB_FORMAT_BGRX8888      0x07
#define FB_FORMAT_XRGB8888      0x08
#define FB_FORMAT_XBGR8888      0x09
#define FB_FORMAT_RGBA8888      0x0A
#define FB_FORMAT_BGRA8888      0x0B
#define FB_FORMAT_ARGB8888      0x0C
#define FB_FORMAT_ABGR8888      0x0D

/* Framebuffer flags */
#define FB_FLAG_DOUBLE_BUFFER   (1 << 0)
#define FB_FLAG_HARDWARE_CURSOR (1 << 1)
#define FB_FLAG_VSYNC           (1 << 2)
#define FB_FLAG_DIRTY_TRACKING  (1 << 3)

/* Limits */
#define FB_MAX_WIDTH            4096
#define FB_MAX_HEIGHT           4096
#define FB_MAX_DIRTY_RECTS      64

/* Cursor limits */
#define FB_CURSOR_MAX_WIDTH     64
#define FB_CURSOR_MAX_HEIGHT    64

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* Dirty rectangle */
typedef struct fb_rect {
    int             x;
    int             y;
    int             width;
    int             height;
} fb_rect_t;

/* Hardware cursor */
typedef struct fb_cursor {
    bool            visible;
    int             x;
    int             y;
    int             hot_x;
    int             hot_y;
    int             width;
    int             height;
    uint32_t        *image;         /* ARGB format */
} fb_cursor_t;

/* Palette entry */
typedef struct fb_palette_entry {
    uint8_t         r;
    uint8_t         g;
    uint8_t         b;
    uint8_t         a;
} fb_palette_entry_t;

/* Framebuffer state */
typedef struct framebuffer {
    /* Dimensions */
    int             width;
    int             height;
    int             stride;
    int             format;
    int             bpp;
    
    /* Pixel data */
    uint8_t         *pixels;
    uint8_t         *back_buffer;   /* For double buffering */
    uint32_t        buffer_size;
    bool            double_buffered;
    
    /* Palette for indexed modes */
    fb_palette_entry_t palette[256];
    bool            palette_dirty;
    
    /* Dirty tracking */
    bool            dirty;
    fb_rect_t       dirty_rects[FB_MAX_DIRTY_RECTS];
    int             dirty_rect_count;
    bool            full_update;
    
    /* Hardware cursor */
    fb_cursor_t     cursor;
    
    /* Flags */
    uint32_t        flags;
    
    /* Refresh rate */
    int             refresh_rate;
    uint64_t        last_refresh;
    
    /* Output callback */
    void (*output_cb)(void *opaque, fb_rect_t *rect, uint8_t *data);
    void            *output_opaque;
    
    /* Statistics */
    uint64_t        frame_count;
    uint64_t        partial_updates;
    uint64_t        full_updates;
    
} framebuffer_t;

/* ===========================================================================
 * Format Helpers
 * ===========================================================================
 */

/**
 * Get bytes per pixel for format
 */
static int fb_format_bpp(int format)
{
    switch (format) {
    case FB_FORMAT_INDEXED8:  return 1;
    case FB_FORMAT_RGB555:
    case FB_FORMAT_RGB565:    return 2;
    case FB_FORMAT_RGB888:
    case FB_FORMAT_BGR888:    return 3;
    default:                  return 4;
    }
}

/**
 * Convert pixel to ARGB8888
 */
static uint32_t fb_pixel_to_argb(framebuffer_t *fb, const uint8_t *src)
{
    uint32_t r, g, b, a;
    uint16_t val16;
    uint32_t val32;
    
    switch (fb->format) {
    case FB_FORMAT_INDEXED8:
        r = fb->palette[src[0]].r;
        g = fb->palette[src[0]].g;
        b = fb->palette[src[0]].b;
        a = 0xFF;
        break;
        
    case FB_FORMAT_RGB555:
        val16 = src[0] | (src[1] << 8);
        r = ((val16 >> 10) & 0x1F) << 3;
        g = ((val16 >> 5) & 0x1F) << 3;
        b = (val16 & 0x1F) << 3;
        a = 0xFF;
        break;
        
    case FB_FORMAT_RGB565:
        val16 = src[0] | (src[1] << 8);
        r = ((val16 >> 11) & 0x1F) << 3;
        g = ((val16 >> 5) & 0x3F) << 2;
        b = (val16 & 0x1F) << 3;
        a = 0xFF;
        break;
        
    case FB_FORMAT_RGB888:
        r = src[0]; g = src[1]; b = src[2]; a = 0xFF;
        break;
        
    case FB_FORMAT_BGR888:
        b = src[0]; g = src[1]; r = src[2]; a = 0xFF;
        break;
        
    case FB_FORMAT_RGBX8888:
        r = src[0]; g = src[1]; b = src[2]; a = 0xFF;
        break;
        
    case FB_FORMAT_BGRX8888:
        b = src[0]; g = src[1]; r = src[2]; a = 0xFF;
        break;
        
    case FB_FORMAT_XRGB8888:
        val32 = *(uint32_t *)src;
        r = (val32 >> 16) & 0xFF;
        g = (val32 >> 8) & 0xFF;
        b = val32 & 0xFF;
        a = 0xFF;
        break;
        
    case FB_FORMAT_XBGR8888:
        val32 = *(uint32_t *)src;
        b = (val32 >> 16) & 0xFF;
        g = (val32 >> 8) & 0xFF;
        r = val32 & 0xFF;
        a = 0xFF;
        break;
        
    case FB_FORMAT_RGBA8888:
        r = src[0]; g = src[1]; b = src[2]; a = src[3];
        break;
        
    case FB_FORMAT_BGRA8888:
        b = src[0]; g = src[1]; r = src[2]; a = src[3];
        break;
        
    case FB_FORMAT_ARGB8888:
        val32 = *(uint32_t *)src;
        a = (val32 >> 24) & 0xFF;
        r = (val32 >> 16) & 0xFF;
        g = (val32 >> 8) & 0xFF;
        b = val32 & 0xFF;
        break;
        
    case FB_FORMAT_ABGR8888:
        val32 = *(uint32_t *)src;
        a = (val32 >> 24) & 0xFF;
        b = (val32 >> 16) & 0xFF;
        g = (val32 >> 8) & 0xFF;
        r = val32 & 0xFF;
        break;
        
    default:
        return 0xFF000000;
    }
    
    return (a << 24) | (r << 16) | (g << 8) | b;
}

/**
 * Convert ARGB8888 to framebuffer format
 */
static void fb_argb_to_pixel(framebuffer_t *fb, uint8_t *dst, uint32_t argb)
{
    uint8_t a = (argb >> 24) & 0xFF;
    uint8_t r = (argb >> 16) & 0xFF;
    uint8_t g = (argb >> 8) & 0xFF;
    uint8_t b = argb & 0xFF;
    uint16_t val16;
    
    switch (fb->format) {
    case FB_FORMAT_RGB555:
        val16 = ((r >> 3) << 10) | ((g >> 3) << 5) | (b >> 3);
        dst[0] = val16 & 0xFF;
        dst[1] = (val16 >> 8) & 0xFF;
        break;
        
    case FB_FORMAT_RGB565:
        val16 = ((r >> 3) << 11) | ((g >> 2) << 5) | (b >> 3);
        dst[0] = val16 & 0xFF;
        dst[1] = (val16 >> 8) & 0xFF;
        break;
        
    case FB_FORMAT_RGB888:
        dst[0] = r; dst[1] = g; dst[2] = b;
        break;
        
    case FB_FORMAT_BGR888:
        dst[0] = b; dst[1] = g; dst[2] = r;
        break;
        
    case FB_FORMAT_RGBX8888:
        dst[0] = r; dst[1] = g; dst[2] = b; dst[3] = 0xFF;
        break;
        
    case FB_FORMAT_BGRX8888:
        dst[0] = b; dst[1] = g; dst[2] = r; dst[3] = 0xFF;
        break;
        
    case FB_FORMAT_XRGB8888:
        *(uint32_t *)dst = (0xFF << 24) | (r << 16) | (g << 8) | b;
        break;
        
    case FB_FORMAT_XBGR8888:
        *(uint32_t *)dst = (0xFF << 24) | (b << 16) | (g << 8) | r;
        break;
        
    case FB_FORMAT_RGBA8888:
        dst[0] = r; dst[1] = g; dst[2] = b; dst[3] = a;
        break;
        
    case FB_FORMAT_BGRA8888:
        dst[0] = b; dst[1] = g; dst[2] = r; dst[3] = a;
        break;
        
    case FB_FORMAT_ARGB8888:
        *(uint32_t *)dst = argb;
        break;
        
    case FB_FORMAT_ABGR8888:
        *(uint32_t *)dst = (a << 24) | (b << 16) | (g << 8) | r;
        break;
    }
}

/* ===========================================================================
 * Dirty Rectangle Management
 * ===========================================================================
 */

/**
 * Add dirty rectangle
 */
static void fb_add_dirty_rect(framebuffer_t *fb, int x, int y, int w, int h)
{
    fb_rect_t *rect;
    
    /* Clamp to framebuffer bounds */
    if (x < 0) { w += x; x = 0; }
    if (y < 0) { h += y; y = 0; }
    if (x + w > fb->width) w = fb->width - x;
    if (y + h > fb->height) h = fb->height - y;
    
    if (w <= 0 || h <= 0) return;
    
    fb->dirty = true;
    
    /* If too many rects, just mark full update */
    if (fb->dirty_rect_count >= FB_MAX_DIRTY_RECTS) {
        fb->full_update = true;
        fb->dirty_rect_count = 0;
        return;
    }
    
    /* Try to merge with existing rect */
    for (int i = 0; i < fb->dirty_rect_count; i++) {
        rect = &fb->dirty_rects[i];
        
        /* Check for overlap or adjacency */
        if (x <= rect->x + rect->width && x + w >= rect->x &&
            y <= rect->y + rect->height && y + h >= rect->y) {
            /* Merge */
            int new_x = (x < rect->x) ? x : rect->x;
            int new_y = (y < rect->y) ? y : rect->y;
            int new_w = ((x + w > rect->x + rect->width) ? x + w : rect->x + rect->width) - new_x;
            int new_h = ((y + h > rect->y + rect->height) ? y + h : rect->y + rect->height) - new_y;
            rect->x = new_x;
            rect->y = new_y;
            rect->width = new_w;
            rect->height = new_h;
            return;
        }
    }
    
    /* Add new rect */
    rect = &fb->dirty_rects[fb->dirty_rect_count++];
    rect->x = x;
    rect->y = y;
    rect->width = w;
    rect->height = h;
}

/**
 * Clear dirty state
 */
static void fb_clear_dirty(framebuffer_t *fb)
{
    fb->dirty = false;
    fb->full_update = false;
    fb->dirty_rect_count = 0;
}

/* ===========================================================================
 * Cursor Rendering
 * ===========================================================================
 */

/**
 * Render cursor onto output buffer
 */
static void fb_render_cursor(framebuffer_t *fb, uint32_t *output, int stride)
{
    fb_cursor_t *cursor = &fb->cursor;
    int src_x, src_y, dst_x, dst_y;
    
    if (!cursor->visible || !cursor->image) return;
    
    for (int cy = 0; cy < cursor->height; cy++) {
        dst_y = cursor->y - cursor->hot_y + cy;
        if (dst_y < 0 || dst_y >= fb->height) continue;
        
        for (int cx = 0; cx < cursor->width; cx++) {
            dst_x = cursor->x - cursor->hot_x + cx;
            if (dst_x < 0 || dst_x >= fb->width) continue;
            
            uint32_t cursor_pixel = cursor->image[cy * cursor->width + cx];
            uint8_t alpha = (cursor_pixel >> 24) & 0xFF;
            
            if (alpha == 0) continue;
            
            if (alpha == 255) {
                output[dst_y * stride + dst_x] = cursor_pixel | 0xFF000000;
            } else {
                /* Alpha blend */
                uint32_t bg = output[dst_y * stride + dst_x];
                uint32_t inv_alpha = 255 - alpha;
                
                uint32_t r = (((cursor_pixel >> 16) & 0xFF) * alpha +
                              ((bg >> 16) & 0xFF) * inv_alpha) / 255;
                uint32_t g = (((cursor_pixel >> 8) & 0xFF) * alpha +
                              ((bg >> 8) & 0xFF) * inv_alpha) / 255;
                uint32_t b = ((cursor_pixel & 0xFF) * alpha +
                              (bg & 0xFF) * inv_alpha) / 255;
                
                output[dst_y * stride + dst_x] = 0xFF000000 | (r << 16) | (g << 8) | b;
            }
        }
    }
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

/**
 * Create framebuffer
 */
framebuffer_t *framebuffer_create(int width, int height, int format, uint32_t flags)
{
    framebuffer_t *fb;
    int bpp;
    uint32_t size;
    
    if (width <= 0 || width > FB_MAX_WIDTH) return NULL;
    if (height <= 0 || height > FB_MAX_HEIGHT) return NULL;
    
    fb = kzalloc(sizeof(framebuffer_t), GFP_KERNEL);
    if (!fb) return NULL;
    
    bpp = fb_format_bpp(format);
    fb->stride = width * bpp;
    size = fb->stride * height;
    
    fb->pixels = kzalloc(size, GFP_KERNEL);
    if (!fb->pixels) {
        kfree(fb);
        return NULL;
    }
    
    if (flags & FB_FLAG_DOUBLE_BUFFER) {
        fb->back_buffer = kzalloc(size, GFP_KERNEL);
        if (!fb->back_buffer) {
            kfree(fb->pixels);
            kfree(fb);
            return NULL;
        }
        fb->double_buffered = true;
    }
    
    fb->width = width;
    fb->height = height;
    fb->format = format;
    fb->bpp = bpp;
    fb->buffer_size = size;
    fb->flags = flags;
    fb->refresh_rate = 60;
    fb->full_update = true;
    fb->dirty = true;
    
    /* Initialize palette to grayscale */
    for (int i = 0; i < 256; i++) {
        fb->palette[i].r = i;
        fb->palette[i].g = i;
        fb->palette[i].b = i;
        fb->palette[i].a = 255;
    }
    
    pr_info("fb: Created %dx%d framebuffer (format=%d, %dMB)\n",
            width, height, format, size / (1024 * 1024));
    
    return fb;
}

/**
 * Destroy framebuffer
 */
void framebuffer_destroy(framebuffer_t *fb)
{
    if (!fb) return;
    
    if (fb->cursor.image) kfree(fb->cursor.image);
    if (fb->back_buffer) kfree(fb->back_buffer);
    if (fb->pixels) kfree(fb->pixels);
    
    pr_info("fb: Destroyed (frames=%llu partial=%llu full=%llu)\n",
            fb->frame_count, fb->partial_updates, fb->full_updates);
    
    kfree(fb);
}

/**
 * Resize framebuffer
 */
int framebuffer_resize(framebuffer_t *fb, int width, int height, int format)
{
    uint8_t *new_pixels;
    uint8_t *new_back = NULL;
    int bpp;
    uint32_t size;
    
    if (!fb) return -EINVAL;
    if (width <= 0 || width > FB_MAX_WIDTH) return -EINVAL;
    if (height <= 0 || height > FB_MAX_HEIGHT) return -EINVAL;
    
    bpp = fb_format_bpp(format);
    size = width * bpp * height;
    
    new_pixels = kzalloc(size, GFP_KERNEL);
    if (!new_pixels) return -ENOMEM;
    
    if (fb->double_buffered) {
        new_back = kzalloc(size, GFP_KERNEL);
        if (!new_back) {
            kfree(new_pixels);
            return -ENOMEM;
        }
    }
    
    /* Free old buffers */
    kfree(fb->pixels);
    if (fb->back_buffer) kfree(fb->back_buffer);
    
    fb->pixels = new_pixels;
    fb->back_buffer = new_back;
    fb->width = width;
    fb->height = height;
    fb->format = format;
    fb->bpp = bpp;
    fb->stride = width * bpp;
    fb->buffer_size = size;
    fb->full_update = true;
    fb->dirty = true;
    
    pr_debug("fb: Resized to %dx%d format=%d\n", width, height, format);
    
    return 0;
}

/**
 * Get pixel buffer
 */
uint8_t *framebuffer_get_pixels(framebuffer_t *fb)
{
    return fb ? fb->pixels : NULL;
}

/**
 * Mark region as dirty
 */
void framebuffer_mark_dirty(framebuffer_t *fb, int x, int y, int w, int h)
{
    if (!fb || !(fb->flags & FB_FLAG_DIRTY_TRACKING)) return;
    fb_add_dirty_rect(fb, x, y, w, h);
}

/**
 * Mark entire framebuffer dirty
 */
void framebuffer_mark_full_dirty(framebuffer_t *fb)
{
    if (!fb) return;
    fb->full_update = true;
    fb->dirty = true;
}

/**
 * Set palette entry
 */
void framebuffer_set_palette(framebuffer_t *fb, int index, uint8_t r, uint8_t g, uint8_t b)
{
    if (!fb || index < 0 || index >= 256) return;
    
    fb->palette[index].r = r;
    fb->palette[index].g = g;
    fb->palette[index].b = b;
    fb->palette_dirty = true;
    
    if (fb->format == FB_FORMAT_INDEXED8) {
        fb->full_update = true;
        fb->dirty = true;
    }
}

/**
 * Set entire palette
 */
void framebuffer_set_palette_data(framebuffer_t *fb, const uint8_t *data, int count)
{
    if (!fb || !data) return;
    if (count > 256) count = 256;
    
    for (int i = 0; i < count; i++) {
        fb->palette[i].r = data[i * 3];
        fb->palette[i].g = data[i * 3 + 1];
        fb->palette[i].b = data[i * 3 + 2];
    }
    
    fb->palette_dirty = true;
    if (fb->format == FB_FORMAT_INDEXED8) {
        fb->full_update = true;
        fb->dirty = true;
    }
}

/**
 * Set cursor image
 */
int framebuffer_set_cursor(framebuffer_t *fb, int width, int height,
                           int hot_x, int hot_y, const uint32_t *image)
{
    uint32_t *new_image;
    size_t size;
    
    if (!fb) return -EINVAL;
    if (width <= 0 || width > FB_CURSOR_MAX_WIDTH) return -EINVAL;
    if (height <= 0 || height > FB_CURSOR_MAX_HEIGHT) return -EINVAL;
    
    size = width * height * sizeof(uint32_t);
    new_image = kmalloc(size, GFP_KERNEL);
    if (!new_image) return -ENOMEM;
    
    memcpy(new_image, image, size);
    
    if (fb->cursor.image) kfree(fb->cursor.image);
    
    fb->cursor.image = new_image;
    fb->cursor.width = width;
    fb->cursor.height = height;
    fb->cursor.hot_x = hot_x;
    fb->cursor.hot_y = hot_y;
    
    return 0;
}

/**
 * Move cursor
 */
void framebuffer_move_cursor(framebuffer_t *fb, int x, int y)
{
    if (!fb) return;
    fb->cursor.x = x;
    fb->cursor.y = y;
}

/**
 * Show/hide cursor
 */
void framebuffer_show_cursor(framebuffer_t *fb, bool visible)
{
    if (!fb) return;
    fb->cursor.visible = visible;
}

/**
 * Swap buffers (for double buffering)
 */
void framebuffer_swap(framebuffer_t *fb)
{
    uint8_t *tmp;
    
    if (!fb || !fb->double_buffered) return;
    
    tmp = fb->pixels;
    fb->pixels = fb->back_buffer;
    fb->back_buffer = tmp;
    
    fb->frame_count++;
}

/**
 * Convert framebuffer to ARGB output
 */
void framebuffer_render_argb(framebuffer_t *fb, uint32_t *output, int out_stride)
{
    uint8_t *src;
    int bpp = fb->bpp;
    
    if (!fb || !output) return;
    
    for (int y = 0; y < fb->height; y++) {
        src = fb->pixels + y * fb->stride;
        for (int x = 0; x < fb->width; x++) {
            output[y * out_stride + x] = fb_pixel_to_argb(fb, src);
            src += bpp;
        }
    }
    
    /* Render cursor overlay */
    if (fb->flags & FB_FLAG_HARDWARE_CURSOR) {
        fb_render_cursor(fb, output, out_stride);
    }
    
    fb->frame_count++;
    fb_clear_dirty(fb);
}

/**
 * Set output callback
 */
void framebuffer_set_output(framebuffer_t *fb,
                            void (*cb)(void*, fb_rect_t*, uint8_t*),
                            void *opaque)
{
    if (!fb) return;
    fb->output_cb = cb;
    fb->output_opaque = opaque;
}

/**
 * Trigger output update
 */
void framebuffer_update(framebuffer_t *fb)
{
    if (!fb || !fb->dirty || !fb->output_cb) return;
    
    if (fb->full_update) {
        fb_rect_t rect = { 0, 0, fb->width, fb->height };
        fb->output_cb(fb->output_opaque, &rect, fb->pixels);
        fb->full_updates++;
    } else {
        for (int i = 0; i < fb->dirty_rect_count; i++) {
            fb->output_cb(fb->output_opaque, &fb->dirty_rects[i], fb->pixels);
        }
        fb->partial_updates++;
    }
    
    fb->frame_count++;
    fb_clear_dirty(fb);
}

/**
 * Get framebuffer info
 */
void framebuffer_get_info(framebuffer_t *fb, int *width, int *height,
                          int *stride, int *format)
{
    if (!fb) return;
    if (width) *width = fb->width;
    if (height) *height = fb->height;
    if (stride) *stride = fb->stride;
    if (format) *format = fb->format;
}

/**
 * Check if dirty
 */
bool framebuffer_is_dirty(framebuffer_t *fb)
{
    return fb ? fb->dirty : false;
}
