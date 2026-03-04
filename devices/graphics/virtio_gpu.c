/* ===========================================================================
 * QuantaVirt Hypervisor - VirtIO GPU Device
 * File: devices/graphics/virtio_gpu.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * VirtIO GPU paravirtualized graphics adapter.
 *
 * Features:
 *   - 2D rendering with hardware acceleration
 *   - Multiple scanouts (displays)
 *   - Resource management (textures, buffers)
 *   - Cursor support
 *   - EDID reporting
 *   - Optional 3D acceleration (virgl)
 *
 * VirtIO Queues:
 *   Queue 0: Control queue (commands)
 *   Queue 1: Cursor queue (cursor updates)
 *
 * Command Types:
 *   - GET_DISPLAY_INFO: Query available displays
 *   - RESOURCE_CREATE_2D: Create 2D resource
 *   - RESOURCE_UNREF: Destroy resource
 *   - SET_SCANOUT: Attach resource to display
 *   - RESOURCE_FLUSH: Update display from resource
 *   - TRANSFER_TO_HOST_2D: Upload data to resource
 *   - RESOURCE_ATTACH_BACKING: Attach guest memory
 *   - RESOURCE_DETACH_BACKING: Detach guest memory
 *   - GET_CAPSET_INFO: Query capability sets
 *   - GET_CAPSET: Get capability set data
 *   - GET_EDID: Get display EDID
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/debug.h>
#include <quantavirt/virtio.h>

/* ===========================================================================
 * VirtIO GPU Constants
 * ===========================================================================
 */

/* Device ID */
#define VIRTIO_GPU_DEVICE_ID        16

/* Feature bits */
#define VIRTIO_GPU_F_VIRGL          0   /* 3D support */
#define VIRTIO_GPU_F_EDID           1   /* EDID support */
#define VIRTIO_GPU_F_RESOURCE_UUID  2   /* Resource UUID */
#define VIRTIO_GPU_F_RESOURCE_BLOB  3   /* Blob resources */
#define VIRTIO_GPU_F_CONTEXT_INIT   4   /* Context init */

/* Control commands */
#define VIRTIO_GPU_CMD_GET_DISPLAY_INFO         0x0100
#define VIRTIO_GPU_CMD_RESOURCE_CREATE_2D       0x0101
#define VIRTIO_GPU_CMD_RESOURCE_UNREF           0x0102
#define VIRTIO_GPU_CMD_SET_SCANOUT              0x0103
#define VIRTIO_GPU_CMD_RESOURCE_FLUSH           0x0104
#define VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D      0x0105
#define VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING  0x0106
#define VIRTIO_GPU_CMD_RESOURCE_DETACH_BACKING  0x0107
#define VIRTIO_GPU_CMD_GET_CAPSET_INFO          0x0108
#define VIRTIO_GPU_CMD_GET_CAPSET               0x0109
#define VIRTIO_GPU_CMD_GET_EDID                 0x010A

/* Cursor commands */
#define VIRTIO_GPU_CMD_UPDATE_CURSOR            0x0300
#define VIRTIO_GPU_CMD_MOVE_CURSOR              0x0301

/* Response types */
#define VIRTIO_GPU_RESP_OK_NODATA               0x1100
#define VIRTIO_GPU_RESP_OK_DISPLAY_INFO         0x1101
#define VIRTIO_GPU_RESP_OK_CAPSET_INFO          0x1102
#define VIRTIO_GPU_RESP_OK_CAPSET               0x1103
#define VIRTIO_GPU_RESP_OK_EDID                 0x1104
#define VIRTIO_GPU_RESP_ERR_UNSPEC              0x1200
#define VIRTIO_GPU_RESP_ERR_OUT_OF_MEMORY       0x1201
#define VIRTIO_GPU_RESP_ERR_INVALID_SCANOUT_ID  0x1202
#define VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID 0x1203
#define VIRTIO_GPU_RESP_ERR_INVALID_CONTEXT_ID  0x1204
#define VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER   0x1205

/* Pixel formats */
#define VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM    1
#define VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM    2
#define VIRTIO_GPU_FORMAT_A8R8G8B8_UNORM    3
#define VIRTIO_GPU_FORMAT_X8R8G8B8_UNORM    4
#define VIRTIO_GPU_FORMAT_R8G8B8A8_UNORM    67
#define VIRTIO_GPU_FORMAT_X8B8G8R8_UNORM    68
#define VIRTIO_GPU_FORMAT_A8B8G8R8_UNORM    121
#define VIRTIO_GPU_FORMAT_R8G8B8X8_UNORM    134

/* Limits */
#define VIRTIO_GPU_MAX_SCANOUTS     16
#define VIRTIO_GPU_MAX_RESOURCES    1024

/* ===========================================================================
 * VirtIO GPU Structures
 * ===========================================================================
 */

/* Control header */
typedef struct virtio_gpu_ctrl_hdr {
    uint32_t    type;
    uint32_t    flags;
    uint64_t    fence_id;
    uint32_t    ctx_id;
    uint32_t    padding;
} __attribute__((packed)) virtio_gpu_ctrl_hdr_t;

/* Rectangle */
typedef struct virtio_gpu_rect {
    uint32_t    x;
    uint32_t    y;
    uint32_t    width;
    uint32_t    height;
} __attribute__((packed)) virtio_gpu_rect_t;

/* Display info */
typedef struct virtio_gpu_display_one {
    virtio_gpu_rect_t   r;
    uint32_t            enabled;
    uint32_t            flags;
} __attribute__((packed)) virtio_gpu_display_one_t;

typedef struct virtio_gpu_resp_display_info {
    virtio_gpu_ctrl_hdr_t   hdr;
    virtio_gpu_display_one_t pmodes[VIRTIO_GPU_MAX_SCANOUTS];
} __attribute__((packed)) virtio_gpu_resp_display_info_t;

/* Resource create 2D */
typedef struct virtio_gpu_resource_create_2d {
    virtio_gpu_ctrl_hdr_t   hdr;
    uint32_t                resource_id;
    uint32_t                format;
    uint32_t                width;
    uint32_t                height;
} __attribute__((packed)) virtio_gpu_resource_create_2d_t;

/* Resource unref */
typedef struct virtio_gpu_resource_unref {
    virtio_gpu_ctrl_hdr_t   hdr;
    uint32_t                resource_id;
    uint32_t                padding;
} __attribute__((packed)) virtio_gpu_resource_unref_t;

/* Set scanout */
typedef struct virtio_gpu_set_scanout {
    virtio_gpu_ctrl_hdr_t   hdr;
    virtio_gpu_rect_t       r;
    uint32_t                scanout_id;
    uint32_t                resource_id;
} __attribute__((packed)) virtio_gpu_set_scanout_t;

/* Resource flush */
typedef struct virtio_gpu_resource_flush {
    virtio_gpu_ctrl_hdr_t   hdr;
    virtio_gpu_rect_t       r;
    uint32_t                resource_id;
    uint32_t                padding;
} __attribute__((packed)) virtio_gpu_resource_flush_t;

/* Transfer to host 2D */
typedef struct virtio_gpu_transfer_to_host_2d {
    virtio_gpu_ctrl_hdr_t   hdr;
    virtio_gpu_rect_t       r;
    uint64_t                offset;
    uint32_t                resource_id;
    uint32_t                padding;
} __attribute__((packed)) virtio_gpu_transfer_to_host_2d_t;

/* Memory entry */
typedef struct virtio_gpu_mem_entry {
    uint64_t    addr;
    uint32_t    length;
    uint32_t    padding;
} __attribute__((packed)) virtio_gpu_mem_entry_t;

/* Resource attach backing */
typedef struct virtio_gpu_resource_attach_backing {
    virtio_gpu_ctrl_hdr_t   hdr;
    uint32_t                resource_id;
    uint32_t                nr_entries;
    /* Followed by nr_entries mem_entry structures */
} __attribute__((packed)) virtio_gpu_resource_attach_backing_t;

/* Cursor position */
typedef struct virtio_gpu_cursor_pos {
    uint32_t    scanout_id;
    uint32_t    x;
    uint32_t    y;
    uint32_t    padding;
} __attribute__((packed)) virtio_gpu_cursor_pos_t;

/* Update cursor */
typedef struct virtio_gpu_update_cursor {
    virtio_gpu_ctrl_hdr_t   hdr;
    virtio_gpu_cursor_pos_t pos;
    uint32_t                resource_id;
    uint32_t                hot_x;
    uint32_t                hot_y;
    uint32_t                padding;
} __attribute__((packed)) virtio_gpu_update_cursor_t;

/* EDID response */
typedef struct virtio_gpu_resp_edid {
    virtio_gpu_ctrl_hdr_t   hdr;
    uint32_t                size;
    uint32_t                padding;
    uint8_t                 edid[1024];
} __attribute__((packed)) virtio_gpu_resp_edid_t;

/* ===========================================================================
 * Internal Structures
 * ===========================================================================
 */

/* GPU resource */
typedef struct gpu_resource {
    uint32_t        id;
    uint32_t        width;
    uint32_t        height;
    uint32_t        format;
    uint32_t        stride;
    uint8_t         *pixels;
    
    /* Backing memory */
    virtio_gpu_mem_entry_t *backing;
    uint32_t        backing_count;
    
    bool            valid;
} gpu_resource_t;

/* Scanout (display) */
typedef struct gpu_scanout {
    bool            enabled;
    uint32_t        x;
    uint32_t        y;
    uint32_t        width;
    uint32_t        height;
    uint32_t        resource_id;
    
    /* Cursor */
    uint32_t        cursor_resource_id;
    int             cursor_x;
    int             cursor_y;
    int             cursor_hot_x;
    int             cursor_hot_y;
} gpu_scanout_t;

/* VirtIO GPU device state */
typedef struct virtio_gpu_state {
    /* VirtIO device */
    virtio_device_t     *vdev;
    
    /* Virtqueues */
    virtqueue_t         *ctrl_vq;
    virtqueue_t         *cursor_vq;
    
    /* Features */
    uint64_t            features;
    bool                has_virgl;
    bool                has_edid;
    
    /* Resources */
    gpu_resource_t      resources[VIRTIO_GPU_MAX_RESOURCES];
    int                 resource_count;
    
    /* Scanouts */
    gpu_scanout_t       scanouts[VIRTIO_GPU_MAX_SCANOUTS];
    int                 num_scanouts;
    
    /* Display config */
    int                 default_width;
    int                 default_height;
    
    /* EDID */
    uint8_t             edid[128];
    
    /* Memory access */
    int (*mem_read)(void *opaque, uint64_t addr, void *buf, size_t len);
    int (*mem_write)(void *opaque, uint64_t addr, const void *buf, size_t len);
    void                *mem_opaque;
    
    /* Render callback */
    void (*render_cb)(void *opaque, int scanout, int x, int y, int w, int h,
                      uint32_t *pixels, int stride);
    void                *render_opaque;
    
    /* Statistics */
    uint64_t            cmd_count;
    uint64_t            cursor_count;
    uint64_t            flush_count;
    uint64_t            transfer_count;
    
} virtio_gpu_state_t;

/* ===========================================================================
 * Resource Management
 * ===========================================================================
 */

static gpu_resource_t *gpu_find_resource(virtio_gpu_state_t *gpu, uint32_t id)
{
    for (int i = 0; i < VIRTIO_GPU_MAX_RESOURCES; i++) {
        if (gpu->resources[i].valid && gpu->resources[i].id == id) {
            return &gpu->resources[i];
        }
    }
    return NULL;
}

static gpu_resource_t *gpu_alloc_resource(virtio_gpu_state_t *gpu, uint32_t id)
{
    for (int i = 0; i < VIRTIO_GPU_MAX_RESOURCES; i++) {
        if (!gpu->resources[i].valid) {
            memset(&gpu->resources[i], 0, sizeof(gpu_resource_t));
            gpu->resources[i].id = id;
            gpu->resources[i].valid = true;
            gpu->resource_count++;
            return &gpu->resources[i];
        }
    }
    return NULL;
}

static void gpu_free_resource(virtio_gpu_state_t *gpu, gpu_resource_t *res)
{
    if (!res || !res->valid) return;
    
    if (res->pixels) kfree(res->pixels);
    if (res->backing) kfree(res->backing);
    
    res->valid = false;
    gpu->resource_count--;
}

static int gpu_format_bpp(uint32_t format)
{
    switch (format) {
    case VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM:
    case VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM:
    case VIRTIO_GPU_FORMAT_A8R8G8B8_UNORM:
    case VIRTIO_GPU_FORMAT_X8R8G8B8_UNORM:
    case VIRTIO_GPU_FORMAT_R8G8B8A8_UNORM:
    case VIRTIO_GPU_FORMAT_X8B8G8R8_UNORM:
    case VIRTIO_GPU_FORMAT_A8B8G8R8_UNORM:
    case VIRTIO_GPU_FORMAT_R8G8B8X8_UNORM:
        return 4;
    default:
        return 4;
    }
}

/* ===========================================================================
 * Command Handlers
 * ===========================================================================
 */

static void gpu_cmd_get_display_info(virtio_gpu_state_t *gpu,
                                     virtio_gpu_ctrl_hdr_t *cmd,
                                     virtio_gpu_resp_display_info_t *resp)
{
    memset(resp, 0, sizeof(*resp));
    resp->hdr.type = VIRTIO_GPU_RESP_OK_DISPLAY_INFO;
    
    for (int i = 0; i < gpu->num_scanouts; i++) {
        gpu_scanout_t *scanout = &gpu->scanouts[i];
        resp->pmodes[i].r.x = 0;
        resp->pmodes[i].r.y = 0;
        resp->pmodes[i].r.width = scanout->enabled ? scanout->width : (uint32_t)gpu->default_width;
        resp->pmodes[i].r.height = scanout->enabled ? scanout->height : (uint32_t)gpu->default_height;
        resp->pmodes[i].enabled = 1;
    }
}

static void gpu_cmd_resource_create_2d(virtio_gpu_state_t *gpu,
                                       virtio_gpu_resource_create_2d_t *cmd,
                                       virtio_gpu_ctrl_hdr_t *resp)
{
    gpu_resource_t *res;
    uint32_t bpp;
    
    res = gpu_find_resource(gpu, cmd->resource_id);
    if (res) {
        resp->type = VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID;
        return;
    }
    
    res = gpu_alloc_resource(gpu, cmd->resource_id);
    if (!res) {
        resp->type = VIRTIO_GPU_RESP_ERR_OUT_OF_MEMORY;
        return;
    }
    
    bpp = gpu_format_bpp(cmd->format);
    res->width = cmd->width;
    res->height = cmd->height;
    res->format = cmd->format;
    res->stride = cmd->width * bpp;
    
    res->pixels = kzalloc(res->stride * res->height, GFP_KERNEL);
    if (!res->pixels) {
        gpu_free_resource(gpu, res);
        resp->type = VIRTIO_GPU_RESP_ERR_OUT_OF_MEMORY;
        return;
    }
    
    resp->type = VIRTIO_GPU_RESP_OK_NODATA;
    
    pr_debug("virtio-gpu: Created resource %d (%dx%d fmt=%d)\n",
             cmd->resource_id, cmd->width, cmd->height, cmd->format);
}

static void gpu_cmd_resource_unref(virtio_gpu_state_t *gpu,
                                   virtio_gpu_resource_unref_t *cmd,
                                   virtio_gpu_ctrl_hdr_t *resp)
{
    gpu_resource_t *res = gpu_find_resource(gpu, cmd->resource_id);
    
    if (!res) {
        resp->type = VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID;
        return;
    }
    
    /* Clear any scanouts using this resource */
    for (int i = 0; i < gpu->num_scanouts; i++) {
        if (gpu->scanouts[i].resource_id == cmd->resource_id) {
            gpu->scanouts[i].resource_id = 0;
        }
    }
    
    gpu_free_resource(gpu, res);
    resp->type = VIRTIO_GPU_RESP_OK_NODATA;
}

static void gpu_cmd_set_scanout(virtio_gpu_state_t *gpu,
                                virtio_gpu_set_scanout_t *cmd,
                                virtio_gpu_ctrl_hdr_t *resp)
{
    gpu_scanout_t *scanout;
    gpu_resource_t *res;
    
    if (cmd->scanout_id >= (uint32_t)gpu->num_scanouts) {
        resp->type = VIRTIO_GPU_RESP_ERR_INVALID_SCANOUT_ID;
        return;
    }
    
    scanout = &gpu->scanouts[cmd->scanout_id];
    
    if (cmd->resource_id == 0) {
        /* Disable scanout */
        scanout->resource_id = 0;
        resp->type = VIRTIO_GPU_RESP_OK_NODATA;
        return;
    }
    
    res = gpu_find_resource(gpu, cmd->resource_id);
    if (!res) {
        resp->type = VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID;
        return;
    }
    
    scanout->resource_id = cmd->resource_id;
    scanout->x = cmd->r.x;
    scanout->y = cmd->r.y;
    scanout->width = cmd->r.width;
    scanout->height = cmd->r.height;
    scanout->enabled = true;
    
    resp->type = VIRTIO_GPU_RESP_OK_NODATA;
}

static void gpu_cmd_resource_flush(virtio_gpu_state_t *gpu,
                                   virtio_gpu_resource_flush_t *cmd,
                                   virtio_gpu_ctrl_hdr_t *resp)
{
    gpu_resource_t *res = gpu_find_resource(gpu, cmd->resource_id);
    
    if (!res) {
        resp->type = VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID;
        return;
    }
    
    gpu->flush_count++;
    
    /* Find scanouts using this resource and trigger render */
    for (int i = 0; i < gpu->num_scanouts; i++) {
        if (gpu->scanouts[i].resource_id == cmd->resource_id) {
            if (gpu->render_cb) {
                gpu->render_cb(gpu->render_opaque, i,
                               cmd->r.x, cmd->r.y, cmd->r.width, cmd->r.height,
                               (uint32_t *)res->pixels, res->stride / 4);
            }
        }
    }
    
    resp->type = VIRTIO_GPU_RESP_OK_NODATA;
}

static void gpu_cmd_transfer_to_host_2d(virtio_gpu_state_t *gpu,
                                        virtio_gpu_transfer_to_host_2d_t *cmd,
                                        virtio_gpu_ctrl_hdr_t *resp)
{
    gpu_resource_t *res = gpu_find_resource(gpu, cmd->resource_id);
    uint32_t bpp;
    
    if (!res) {
        resp->type = VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID;
        return;
    }
    
    if (!res->backing || !res->backing_count) {
        resp->type = VIRTIO_GPU_RESP_ERR_UNSPEC;
        return;
    }
    
    gpu->transfer_count++;
    bpp = gpu_format_bpp(res->format);
    
    /* Transfer from guest backing memory to resource */
    uint64_t guest_offset = cmd->offset;
    
    for (uint32_t y = cmd->r.y; y < cmd->r.y + cmd->r.height; y++) {
        uint8_t *dst = res->pixels + y * res->stride + cmd->r.x * bpp;
        uint32_t row_bytes = cmd->r.width * bpp;
        
        /* Find backing entry containing this offset */
        uint64_t cur_offset = 0;
        for (uint32_t i = 0; i < res->backing_count; i++) {
            if (guest_offset >= cur_offset &&
                guest_offset < cur_offset + res->backing[i].length) {
                uint64_t entry_offset = guest_offset - cur_offset;
                uint32_t copy_len = res->backing[i].length - entry_offset;
                if (copy_len > row_bytes) copy_len = row_bytes;
                
                if (gpu->mem_read) {
                    gpu->mem_read(gpu->mem_opaque,
                                  res->backing[i].addr + entry_offset,
                                  dst, copy_len);
                }
                break;
            }
            cur_offset += res->backing[i].length;
        }
        
        guest_offset += res->stride;
    }
    
    resp->type = VIRTIO_GPU_RESP_OK_NODATA;
}

static void gpu_cmd_resource_attach_backing(virtio_gpu_state_t *gpu,
                                            virtio_gpu_resource_attach_backing_t *cmd,
                                            virtio_gpu_mem_entry_t *entries,
                                            virtio_gpu_ctrl_hdr_t *resp)
{
    gpu_resource_t *res = gpu_find_resource(gpu, cmd->resource_id);
    
    if (!res) {
        resp->type = VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID;
        return;
    }
    
    if (res->backing) {
        kfree(res->backing);
    }
    
    res->backing = kmalloc(cmd->nr_entries * sizeof(virtio_gpu_mem_entry_t), GFP_KERNEL);
    if (!res->backing) {
        resp->type = VIRTIO_GPU_RESP_ERR_OUT_OF_MEMORY;
        return;
    }
    
    memcpy(res->backing, entries, cmd->nr_entries * sizeof(virtio_gpu_mem_entry_t));
    res->backing_count = cmd->nr_entries;
    
    resp->type = VIRTIO_GPU_RESP_OK_NODATA;
}

static void gpu_cmd_update_cursor(virtio_gpu_state_t *gpu,
                                  virtio_gpu_update_cursor_t *cmd)
{
    gpu_scanout_t *scanout;
    
    if (cmd->pos.scanout_id >= (uint32_t)gpu->num_scanouts) return;

    scanout = &gpu->scanouts[cmd->pos.scanout_id];
    scanout->cursor_x = cmd->pos.x;
    scanout->cursor_y = cmd->pos.y;
    scanout->cursor_resource_id = cmd->resource_id;
    scanout->cursor_hot_x = cmd->hot_x;
    scanout->cursor_hot_y = cmd->hot_y;
    
    gpu->cursor_count++;
}

static void gpu_cmd_move_cursor(virtio_gpu_state_t *gpu,
                                virtio_gpu_update_cursor_t *cmd)
{
    gpu_scanout_t *scanout;
    
    if (cmd->pos.scanout_id >= (uint32_t)gpu->num_scanouts) return;

    scanout = &gpu->scanouts[cmd->pos.scanout_id];
    scanout->cursor_x = cmd->pos.x;
    scanout->cursor_y = cmd->pos.y;
}

/* ===========================================================================
 * Command Processing
 * ===========================================================================
 */

static void virtio_gpu_process_ctrl(virtio_gpu_state_t *gpu, void *buf, size_t len,
                                    void *resp_buf, size_t *resp_len)
{
    virtio_gpu_ctrl_hdr_t *hdr = buf;
    virtio_gpu_ctrl_hdr_t *resp = resp_buf;
    
    gpu->cmd_count++;
    
    memset(resp, 0, sizeof(*resp));
    resp->type = VIRTIO_GPU_RESP_ERR_UNSPEC;
    *resp_len = sizeof(virtio_gpu_ctrl_hdr_t);
    
    switch (hdr->type) {
    case VIRTIO_GPU_CMD_GET_DISPLAY_INFO:
        gpu_cmd_get_display_info(gpu, hdr, (virtio_gpu_resp_display_info_t *)resp);
        *resp_len = sizeof(virtio_gpu_resp_display_info_t);
        break;
        
    case VIRTIO_GPU_CMD_RESOURCE_CREATE_2D:
        gpu_cmd_resource_create_2d(gpu, (virtio_gpu_resource_create_2d_t *)buf, resp);
        break;
        
    case VIRTIO_GPU_CMD_RESOURCE_UNREF:
        gpu_cmd_resource_unref(gpu, (virtio_gpu_resource_unref_t *)buf, resp);
        break;
        
    case VIRTIO_GPU_CMD_SET_SCANOUT:
        gpu_cmd_set_scanout(gpu, (virtio_gpu_set_scanout_t *)buf, resp);
        break;
        
    case VIRTIO_GPU_CMD_RESOURCE_FLUSH:
        gpu_cmd_resource_flush(gpu, (virtio_gpu_resource_flush_t *)buf, resp);
        break;
        
    case VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D:
        gpu_cmd_transfer_to_host_2d(gpu, (virtio_gpu_transfer_to_host_2d_t *)buf, resp);
        break;
        
    case VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING: {
        virtio_gpu_resource_attach_backing_t *cmd = buf;
        virtio_gpu_mem_entry_t *entries = (void *)((uint8_t *)buf + sizeof(*cmd));
        gpu_cmd_resource_attach_backing(gpu, cmd, entries, resp);
        break;
    }
        
    case VIRTIO_GPU_CMD_RESOURCE_DETACH_BACKING: {
        virtio_gpu_resource_unref_t *cmd = buf;
        gpu_resource_t *res = gpu_find_resource(gpu, cmd->resource_id);
        if (res) {
            if (res->backing) { kfree(res->backing); res->backing = NULL; }
            res->backing_count = 0;
            resp->type = VIRTIO_GPU_RESP_OK_NODATA;
        } else {
            resp->type = VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID;
        }
        break;
    }
        
    case VIRTIO_GPU_CMD_GET_EDID:
        if (gpu->has_edid) {
            virtio_gpu_resp_edid_t *edid_resp = resp_buf;
            memset(edid_resp, 0, sizeof(*edid_resp));
            edid_resp->hdr.type = VIRTIO_GPU_RESP_OK_EDID;
            edid_resp->size = 128;
            memcpy(edid_resp->edid, gpu->edid, 128);
            *resp_len = sizeof(virtio_gpu_resp_edid_t);
        }
        break;
        
    default:
        pr_debug("virtio-gpu: Unknown command 0x%x\n", hdr->type);
        break;
    }
}

static void virtio_gpu_process_cursor(virtio_gpu_state_t *gpu, void *buf, size_t len)
{
    virtio_gpu_ctrl_hdr_t *hdr = buf;
    
    switch (hdr->type) {
    case VIRTIO_GPU_CMD_UPDATE_CURSOR:
        gpu_cmd_update_cursor(gpu, (virtio_gpu_update_cursor_t *)buf);
        break;
        
    case VIRTIO_GPU_CMD_MOVE_CURSOR:
        gpu_cmd_move_cursor(gpu, (virtio_gpu_update_cursor_t *)buf);
        break;
    }
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

virtio_gpu_state_t *virtio_gpu_create(int num_scanouts, int width, int height)
{
    virtio_gpu_state_t *gpu;
    
    gpu = kzalloc(sizeof(virtio_gpu_state_t), GFP_KERNEL);
    if (!gpu) return NULL;
    
    gpu->num_scanouts = (num_scanouts > 0 && num_scanouts <= VIRTIO_GPU_MAX_SCANOUTS) 
                        ? num_scanouts : 1;
    gpu->default_width = (width > 0) ? width : 1024;
    gpu->default_height = (height > 0) ? height : 768;
    
    gpu->has_edid = true;
    
    /* Initialize default scanout */
    gpu->scanouts[0].enabled = true;
    gpu->scanouts[0].width = gpu->default_width;
    gpu->scanouts[0].height = gpu->default_height;
    
    pr_info("virtio-gpu: Created (%d scanouts, %dx%d)\n",
            gpu->num_scanouts, gpu->default_width, gpu->default_height);
    
    return gpu;
}

void virtio_gpu_destroy(virtio_gpu_state_t *gpu)
{
    if (!gpu) return;
    
    for (int i = 0; i < VIRTIO_GPU_MAX_RESOURCES; i++) {
        if (gpu->resources[i].valid) {
            gpu_free_resource(gpu, &gpu->resources[i]);
        }
    }
    
    pr_info("virtio-gpu: Destroyed (cmds=%lu flushes=%lu xfers=%lu)\n",
            gpu->cmd_count, gpu->flush_count, gpu->transfer_count);
    
    kfree(gpu);
}

void virtio_gpu_reset(virtio_gpu_state_t *gpu)
{
    if (!gpu) return;
    
    for (int i = 0; i < VIRTIO_GPU_MAX_RESOURCES; i++) {
        if (gpu->resources[i].valid) {
            gpu_free_resource(gpu, &gpu->resources[i]);
        }
    }
    
    for (int i = 0; i < gpu->num_scanouts; i++) {
        memset(&gpu->scanouts[i], 0, sizeof(gpu_scanout_t));
    }
    
    gpu->scanouts[0].enabled = true;
    gpu->scanouts[0].width = gpu->default_width;
    gpu->scanouts[0].height = gpu->default_height;
}

void virtio_gpu_set_memory_callbacks(virtio_gpu_state_t *gpu,
                                     int (*read)(void*, uint64_t, void*, size_t),
                                     int (*write)(void*, uint64_t, const void*, size_t),
                                     void *opaque)
{
    gpu->mem_read = read;
    gpu->mem_write = write;
    gpu->mem_opaque = opaque;
}

void virtio_gpu_set_render_callback(virtio_gpu_state_t *gpu,
                                    void (*cb)(void*, int, int, int, int, int, uint32_t*, int),
                                    void *opaque)
{
    gpu->render_cb = cb;
    gpu->render_opaque = opaque;
}

uint64_t virtio_gpu_get_features(virtio_gpu_state_t *gpu)
{
    uint64_t features = 0;
    
    if (gpu->has_edid) features |= (1ULL << VIRTIO_GPU_F_EDID);
    
    return features;
}
