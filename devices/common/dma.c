/* ===========================================================================
 * QuantaVirt Hypervisor - DMA Engine
 * File: devices/common/dma.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * DMA (Direct Memory Access) emulation and infrastructure.
 *
 * Provides:
 *   - Legacy ISA DMA controller (8237) emulation
 *   - Generic DMA memory access API for devices
 *   - Scatter-gather list handling
 *   - IOMMU integration for device memory protection
 *
 * ISA DMA Architecture (8237):
 *   - DMA1: Channels 0-3 (8-bit transfers)
 *   - DMA2: Channels 4-7 (16-bit transfers, channel 4 is cascade)
 *   - Page registers for upper address bits
 *   - Auto-init and single/block/demand transfer modes
 *
 * Modern DMA:
 *   - Bus-mastering DMA (devices control transfers)
 *   - Scatter-gather lists (SGLs) for non-contiguous memory
 *   - IOMMU translation for guest physical to host physical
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

/* DMA controller I/O ports */
#define DMA1_BASE               0x0000  /* DMA controller 1 (channels 0-3) */
#define DMA2_BASE               0x00C0  /* DMA controller 2 (channels 4-7) */
#define DMA_PAGE_BASE           0x0080  /* Page registers */

/* DMA1 registers (8-bit) */
#define DMA1_ADDR(ch)           (DMA1_BASE + (ch) * 2)
#define DMA1_COUNT(ch)          (DMA1_BASE + (ch) * 2 + 1)
#define DMA1_STATUS             0x08
#define DMA1_COMMAND            0x08
#define DMA1_REQUEST            0x09
#define DMA1_SINGLE_MASK        0x0A
#define DMA1_MODE               0x0B
#define DMA1_CLEAR_FF           0x0C
#define DMA1_MASTER_CLEAR       0x0D
#define DMA1_CLEAR_MASK         0x0E
#define DMA1_MASK               0x0F

/* DMA2 registers (16-bit, addresses are word addresses) */
#define DMA2_ADDR(ch)           (DMA2_BASE + ((ch) - 4) * 4)
#define DMA2_COUNT(ch)          (DMA2_BASE + ((ch) - 4) * 4 + 2)
#define DMA2_STATUS             0xD0
#define DMA2_COMMAND            0xD0
#define DMA2_REQUEST            0xD2
#define DMA2_SINGLE_MASK        0xD4
#define DMA2_MODE               0xD6
#define DMA2_CLEAR_FF           0xD8
#define DMA2_MASTER_CLEAR       0xDA
#define DMA2_CLEAR_MASK         0xDC
#define DMA2_MASK               0xDE

/* Page register ports */
#define DMA_PAGE_CH0            0x87
#define DMA_PAGE_CH1            0x83
#define DMA_PAGE_CH2            0x81
#define DMA_PAGE_CH3            0x82
#define DMA_PAGE_CH5            0x8B
#define DMA_PAGE_CH6            0x89
#define DMA_PAGE_CH7            0x8A
#define DMA_PAGE_REFRESH        0x8F

/* DMA mode register bits */
#define DMA_MODE_CHANNEL_MASK   0x03
#define DMA_MODE_VERIFY         0x00
#define DMA_MODE_WRITE          0x04    /* Memory to device */
#define DMA_MODE_READ           0x08    /* Device to memory */
#define DMA_MODE_AUTO_INIT      0x10
#define DMA_MODE_DECREMENT      0x20
#define DMA_MODE_DEMAND         0x00
#define DMA_MODE_SINGLE         0x40
#define DMA_MODE_BLOCK          0x80
#define DMA_MODE_CASCADE        0xC0

/* DMA status register bits */
#define DMA_STATUS_TC0          0x01    /* Terminal count channel 0 */
#define DMA_STATUS_TC1          0x02
#define DMA_STATUS_TC2          0x04
#define DMA_STATUS_TC3          0x08
#define DMA_STATUS_REQ0         0x10    /* Request channel 0 */
#define DMA_STATUS_REQ1         0x20
#define DMA_STATUS_REQ2         0x40
#define DMA_STATUS_REQ3         0x80

/* Maximum channels */
#define DMA_NUM_CHANNELS        8

/* ===========================================================================
 * DMA Channel State
 * ===========================================================================
 */

typedef struct dma_channel {
    /* Address and count registers */
    uint16_t            base_addr;      /* Base address register */
    uint16_t            base_count;     /* Base count register */
    uint16_t            curr_addr;      /* Current address */
    uint16_t            curr_count;     /* Current count (remaining) */
    uint8_t             page;           /* Page register (upper address bits) */
    
    /* Mode */
    uint8_t             mode;           /* Mode register */
    bool                masked;         /* Channel is masked */
    
    /* State */
    bool                request;        /* DRQ asserted */
    bool                terminal_count; /* TC reached */
    
    /* Flip-flop for byte access */
    bool                high_byte;
    
    /* Device callback */
    void (*transfer)(void *opaque, int channel, uint8_t *data, int len, bool write);
    void                *opaque;
    
} dma_channel_t;

/* ===========================================================================
 * DMA Controller State
 * ===========================================================================
 */

typedef struct dma_controller {
    /* DMA1 (8-bit) and DMA2 (16-bit) */
    dma_channel_t       channels[DMA_NUM_CHANNELS];
    
    /* Status registers */
    uint8_t             status[2];      /* [0]=DMA1, [1]=DMA2 */
    uint8_t             command[2];
    uint8_t             mask[2];
    
    /* Flip-flops */
    bool                flip_flop[2];
    
    /* Memory access callback */
    int (*mem_read)(void *opaque, uint64_t addr, uint8_t *data, int len);
    int (*mem_write)(void *opaque, uint64_t addr, const uint8_t *data, int len);
    void                *mem_opaque;
    
    /* Statistics */
    uint64_t            transfers;
    uint64_t            bytes_transferred;
    
} dma_controller_t;

/* ===========================================================================
 * Page Register Mapping
 * ===========================================================================
 */

static const int page_reg_to_channel[] = {
    [0x87 - 0x80] = 0,
    [0x83 - 0x80] = 1,
    [0x81 - 0x80] = 2,
    [0x82 - 0x80] = 3,
    [0x8B - 0x80] = 5,
    [0x89 - 0x80] = 6,
    [0x8A - 0x80] = 7,
};

/* ===========================================================================
 * Helper Functions
 * ===========================================================================
 */

/**
 * Get full DMA address for a channel
 */
static uint32_t dma_get_address(dma_controller_t *dma, int channel)
{
    dma_channel_t *ch = &dma->channels[channel];
    uint32_t addr;
    
    if (channel < 4) {
        /* 8-bit DMA: byte addresses */
        addr = ((uint32_t)ch->page << 16) | ch->curr_addr;
    } else {
        /* 16-bit DMA: word addresses, shifted by 1 */
        addr = ((uint32_t)ch->page << 16) | ((uint32_t)ch->curr_addr << 1);
    }
    
    return addr;
}

/**
 * Update address and count after transfer
 */
static void dma_update_channel(dma_controller_t *dma, int channel, int bytes)
{
    dma_channel_t *ch = &dma->channels[channel];
    int words = (channel < 4) ? bytes : bytes / 2;
    
    if (ch->mode & DMA_MODE_DECREMENT) {
        ch->curr_addr -= words;
    } else {
        ch->curr_addr += words;
    }
    
    if (ch->curr_count >= words) {
        ch->curr_count -= words;
    } else {
        ch->curr_count = 0;
    }
    
    /* Check for terminal count */
    if (ch->curr_count == 0) {
        ch->terminal_count = true;
        
        /* Update status register */
        int ctrl = (channel < 4) ? 0 : 1;
        int ch_idx = channel & 0x03;
        dma->status[ctrl] |= (1 << ch_idx);
        
        /* Auto-init: reload base registers */
        if (ch->mode & DMA_MODE_AUTO_INIT) {
            ch->curr_addr = ch->base_addr;
            ch->curr_count = ch->base_count;
        } else {
            ch->masked = true;
        }
    }
}

/* ===========================================================================
 * Register Access
 * ===========================================================================
 */

/**
 * Read DMA controller register
 */
static uint8_t dma_ctrl_read(dma_controller_t *dma, int ctrl, uint16_t port)
{
    dma_channel_t *ch;
    uint8_t val = 0xFF;
    int base = (ctrl == 0) ? DMA1_BASE : DMA2_BASE;
    int ch_idx;
    
    port -= base;
    
    /* Address/count registers */
    if (port < 8) {
        ch_idx = port / 2;
        if (ctrl == 1) ch_idx += 4;
        ch = &dma->channels[ch_idx];
        
        if (port & 1) {
            /* Count register */
            if (ch->high_byte) {
                val = ch->curr_count >> 8;
            } else {
                val = ch->curr_count & 0xFF;
            }
        } else {
            /* Address register */
            if (ch->high_byte) {
                val = ch->curr_addr >> 8;
            } else {
                val = ch->curr_addr & 0xFF;
            }
        }
        ch->high_byte = !ch->high_byte;
        return val;
    }
    
    switch (port) {
    case 0x08:  /* Status register */
        val = dma->status[ctrl];
        /* Clear TC bits on read */
        dma->status[ctrl] &= 0xF0;
        break;
        
    case 0x0D:  /* Temporary register (not implemented) */
        val = 0;
        break;
        
    case 0x0F:  /* Mask register (write only, return mask state) */
        val = dma->mask[ctrl];
        break;
    }
    
    return val;
}

/**
 * Write DMA controller register
 */
static void dma_ctrl_write(dma_controller_t *dma, int ctrl, uint16_t port, uint8_t val)
{
    dma_channel_t *ch;
    int base = (ctrl == 0) ? DMA1_BASE : DMA2_BASE;
    int ch_idx;
    
    port -= base;
    
    /* Address/count registers */
    if (port < 8) {
        ch_idx = port / 2;
        if (ctrl == 1) ch_idx += 4;
        ch = &dma->channels[ch_idx];
        
        if (port & 1) {
            /* Count register */
            if (dma->flip_flop[ctrl]) {
                ch->base_count = (ch->base_count & 0x00FF) | ((uint16_t)val << 8);
            } else {
                ch->base_count = (ch->base_count & 0xFF00) | val;
            }
            ch->curr_count = ch->base_count;
        } else {
            /* Address register */
            if (dma->flip_flop[ctrl]) {
                ch->base_addr = (ch->base_addr & 0x00FF) | ((uint16_t)val << 8);
            } else {
                ch->base_addr = (ch->base_addr & 0xFF00) | val;
            }
            ch->curr_addr = ch->base_addr;
        }
        dma->flip_flop[ctrl] = !dma->flip_flop[ctrl];
        return;
    }
    
    switch (port) {
    case 0x08:  /* Command register */
        dma->command[ctrl] = val;
        break;
        
    case 0x09:  /* Request register */
        ch_idx = val & 0x03;
        if (ctrl == 1) ch_idx += 4;
        dma->channels[ch_idx].request = (val & 0x04) ? true : false;
        break;
        
    case 0x0A:  /* Single mask register */
        ch_idx = val & 0x03;
        if (ctrl == 1) ch_idx += 4;
        dma->channels[ch_idx].masked = (val & 0x04) ? true : false;
        break;
        
    case 0x0B:  /* Mode register */
        ch_idx = val & 0x03;
        if (ctrl == 1) ch_idx += 4;
        dma->channels[ch_idx].mode = val;
        break;
        
    case 0x0C:  /* Clear flip-flop */
        dma->flip_flop[ctrl] = false;
        break;
        
    case 0x0D:  /* Master clear */
        dma->status[ctrl] = 0;
        dma->command[ctrl] = 0;
        dma->mask[ctrl] = 0x0F;  /* All channels masked */
        dma->flip_flop[ctrl] = false;
        for (int i = 0; i < 4; i++) {
            ch_idx = (ctrl == 0) ? i : (i + 4);
            dma->channels[ch_idx].masked = true;
            dma->channels[ch_idx].request = false;
        }
        break;
        
    case 0x0E:  /* Clear mask register */
        dma->mask[ctrl] = 0;
        for (int i = 0; i < 4; i++) {
            ch_idx = (ctrl == 0) ? i : (i + 4);
            dma->channels[ch_idx].masked = false;
        }
        break;
        
    case 0x0F:  /* Write all mask register bits */
        dma->mask[ctrl] = val & 0x0F;
        for (int i = 0; i < 4; i++) {
            ch_idx = (ctrl == 0) ? i : (i + 4);
            dma->channels[ch_idx].masked = (val & (1 << i)) ? true : false;
        }
        break;
    }
}

/**
 * Read page register
 */
static uint8_t dma_page_read(dma_controller_t *dma, uint16_t port)
{
    int idx = port - 0x80;
    int n = (int)(sizeof(page_reg_to_channel) / sizeof(page_reg_to_channel[0]));
    int nch = (int)(sizeof(dma->channels) / sizeof(dma->channels[0]));

    /* SECURITY: bound the port index to the table and the resolved channel to
     * the channel array (the table has fewer than 16 entries). */
    if (idx >= 0 && idx < n) {
        int ch = page_reg_to_channel[idx];
        if ((ch > 0 || idx == 7) && ch >= 0 && ch < nch) {
            return dma->channels[ch].page;
        }
    }

    return 0xFF;
}

/**
 * Write page register
 */
static void dma_page_write(dma_controller_t *dma, uint16_t port, uint8_t val)
{
    int idx = port - 0x80;
    int n = (int)(sizeof(page_reg_to_channel) / sizeof(page_reg_to_channel[0]));
    int nch = (int)(sizeof(dma->channels) / sizeof(dma->channels[0]));

    /* SECURITY: bound the port index to the table and the resolved channel. */
    if (idx >= 0 && idx < n) {
        int ch = page_reg_to_channel[idx];
        if ((ch > 0 || idx == 7) && ch >= 0 && ch < nch) {
            dma->channels[ch].page = val;
        }
    }
}

/* ===========================================================================
 * DMA I/O Handlers
 * ===========================================================================
 */

/**
 * PIO read handler
 */
uint32_t dma_pio_read(void *opaque, uint16_t port, int size)
{
    dma_controller_t *dma = (dma_controller_t *)opaque;
    
    if (port < DMA1_BASE + 0x10) {
        return dma_ctrl_read(dma, 0, port);
    }

    if (port >= DMA2_BASE && port < DMA2_BASE + 0x20) {
        /* DMA2 ports are at even addresses only */
        return dma_ctrl_read(dma, 1, (port - DMA2_BASE) / 2 + DMA2_BASE);
    }
    
    if (port >= DMA_PAGE_BASE && port < DMA_PAGE_BASE + 0x10) {
        return dma_page_read(dma, port);
    }
    
    return 0xFF;
}

/**
 * PIO write handler
 */
void dma_pio_write(void *opaque, uint16_t port, uint32_t val, int size)
{
    dma_controller_t *dma = (dma_controller_t *)opaque;
    
    if (port < DMA1_BASE + 0x10) {
        dma_ctrl_write(dma, 0, port, val);
        return;
    }

    if (port >= DMA2_BASE && port < DMA2_BASE + 0x20) {
        dma_ctrl_write(dma, 1, (port - DMA2_BASE) / 2 + DMA2_BASE, val);
        return;
    }
    
    if (port >= DMA_PAGE_BASE && port < DMA_PAGE_BASE + 0x10) {
        dma_page_write(dma, port, val);
        return;
    }
}

/* ===========================================================================
 * DMA Transfer API
 * ===========================================================================
 */

/**
 * Register DMA channel handler
 */
int dma_register_channel(dma_controller_t *dma, int channel,
                         void (*transfer)(void *opaque, int channel,
                                          uint8_t *data, int len, bool write),
                         void *opaque)
{
    if (!dma || channel < 0 || channel >= DMA_NUM_CHANNELS) {
        return -EINVAL;
    }
    
    /* Channel 4 is cascade, not usable */
    if (channel == 4) {
        return -EINVAL;
    }
    
    dma->channels[channel].transfer = transfer;
    dma->channels[channel].opaque = opaque;
    
    return 0;
}

/**
 * Assert DMA request (DREQ)
 */
void dma_set_dreq(dma_controller_t *dma, int channel, bool level)
{
    if (!dma || channel < 0 || channel >= DMA_NUM_CHANNELS) {
        return;
    }
    
    dma->channels[channel].request = level;
    
    /* Update status register request bits */
    int ctrl = (channel < 4) ? 0 : 1;
    int ch_idx = channel & 0x03;
    if (level) {
        dma->status[ctrl] |= (0x10 << ch_idx);
    } else {
        dma->status[ctrl] &= ~(0x10 << ch_idx);
    }
}

/**
 * Perform DMA transfer
 */
int dma_run_channel(dma_controller_t *dma, int channel)
{
    dma_channel_t *ch;
    uint32_t addr;
    uint8_t buf[4096];
    size_t transfer_size;
    int mode_type;
    bool to_memory;
    int ret;
    
    if (!dma || channel < 0 || channel >= DMA_NUM_CHANNELS) {
        return -EINVAL;
    }
    
    ch = &dma->channels[channel];
    
    /* Check if channel is active */
    if (ch->masked || !ch->request) {
        return 0;
    }
    
    /* Check mode */
    mode_type = ch->mode & DMA_MODE_CASCADE;
    if (mode_type == DMA_MODE_CASCADE) {
        return 0;  /* Cascade mode - not a data channel */
    }
    
    to_memory = (ch->mode & DMA_MODE_READ) != 0;
    
    /* Calculate transfer size */
    transfer_size = ch->curr_count + 1;
    if (channel >= 4) {
        transfer_size *= 2;  /* 16-bit channel */
    }
    if (transfer_size > sizeof(buf)) {
        transfer_size = sizeof(buf);
    }
    
    /* Get physical address */
    addr = dma_get_address(dma, channel);
    
    if (to_memory) {
        /* Device to memory */
        if (ch->transfer) {
            ch->transfer(ch->opaque, channel, buf, transfer_size, false);
        }
        
        if (dma->mem_write) {
            ret = dma->mem_write(dma->mem_opaque, addr, buf, transfer_size);
            if (ret < 0) {
                return ret;
            }
        }
    } else {
        /* Memory to device */
        if (dma->mem_read) {
            ret = dma->mem_read(dma->mem_opaque, addr, buf, transfer_size);
            if (ret < 0) {
                return ret;
            }
        }
        
        if (ch->transfer) {
            ch->transfer(ch->opaque, channel, buf, transfer_size, true);
        }
    }
    
    /* Update channel state */
    dma_update_channel(dma, channel, transfer_size);
    
    dma->transfers++;
    dma->bytes_transferred += transfer_size;
    
    return transfer_size;
}

/**
 * Check if terminal count reached
 */
bool dma_get_tc(dma_controller_t *dma, int channel)
{
    if (!dma || channel < 0 || channel >= DMA_NUM_CHANNELS) {
        return false;
    }
    
    return dma->channels[channel].terminal_count;
}

/**
 * Clear terminal count
 */
void dma_clear_tc(dma_controller_t *dma, int channel)
{
    if (!dma || channel < 0 || channel >= DMA_NUM_CHANNELS) {
        return;
    }
    
    dma->channels[channel].terminal_count = false;
}

/* ===========================================================================
 * DMA Controller Lifecycle
 * ===========================================================================
 */

/**
 * Create DMA controller
 */
dma_controller_t *dma_create(void)
{
    dma_controller_t *dma;
    
    dma = kzalloc(sizeof(dma_controller_t), GFP_KERNEL);
    if (!dma) {
        return NULL;
    }
    
    /* Initial state: all channels masked */
    dma->mask[0] = 0x0F;
    dma->mask[1] = 0x0F;
    
    for (int i = 0; i < DMA_NUM_CHANNELS; i++) {
        dma->channels[i].masked = true;
    }
    
    /* Channel 4 is cascade between DMA1 and DMA2 */
    dma->channels[4].mode = DMA_MODE_CASCADE;
    
    pr_info("dma: Created ISA DMA controller\n");
    
    return dma;
}

/**
 * Destroy DMA controller
 */
void dma_destroy(dma_controller_t *dma)
{
    if (!dma) {
        return;
    }
    
    pr_info("dma: Destroyed (transfers=%lu, bytes=%lu)\n",
            dma->transfers, dma->bytes_transferred);
    
    kfree(dma);
}

/**
 * Reset DMA controller
 */
void dma_reset(dma_controller_t *dma)
{
    if (!dma) {
        return;
    }
    
    /* Master clear both controllers */
    for (int ctrl = 0; ctrl < 2; ctrl++) {
        dma->status[ctrl] = 0;
        dma->command[ctrl] = 0;
        dma->mask[ctrl] = 0x0F;
        dma->flip_flop[ctrl] = false;
    }
    
    for (int i = 0; i < DMA_NUM_CHANNELS; i++) {
        dma->channels[i].base_addr = 0;
        dma->channels[i].base_count = 0;
        dma->channels[i].curr_addr = 0;
        dma->channels[i].curr_count = 0;
        dma->channels[i].page = 0;
        dma->channels[i].mode = 0;
        dma->channels[i].masked = true;
        dma->channels[i].request = false;
        dma->channels[i].terminal_count = false;
        dma->channels[i].high_byte = false;
    }
    
    /* Channel 4 cascade */
    dma->channels[4].mode = DMA_MODE_CASCADE;
    dma->channels[4].masked = false;
    
    pr_debug("dma: Reset\n");
}

/**
 * Set memory access callbacks
 */
void dma_set_memory_callbacks(dma_controller_t *dma,
                              int (*read)(void *opaque, uint64_t addr,
                                          uint8_t *data, int len),
                              int (*write)(void *opaque, uint64_t addr,
                                           const uint8_t *data, int len),
                              void *opaque)
{
    if (!dma) {
        return;
    }
    
    dma->mem_read = read;
    dma->mem_write = write;
    dma->mem_opaque = opaque;
}

/* ===========================================================================
 * Scatter-Gather List Support
 * ===========================================================================
 */

/* Scatter-gather entry */
typedef struct sg_entry {
    uint64_t            addr;
    uint32_t            len;
    uint32_t            flags;
} sg_entry_t;

/* Scatter-gather list */
typedef struct sg_list {
    sg_entry_t          *entries;
    int                 count;
    int                 capacity;
    uint64_t            total_len;
} sg_list_t;

/**
 * Create scatter-gather list
 */
sg_list_t *sg_list_create(int capacity)
{
    sg_list_t *sgl;
    
    sgl = kzalloc(sizeof(sg_list_t), GFP_KERNEL);
    if (!sgl) {
        return NULL;
    }
    
    sgl->entries = kzalloc(sizeof(sg_entry_t) * capacity, GFP_KERNEL);
    if (!sgl->entries) {
        kfree(sgl);
        return NULL;
    }
    
    sgl->capacity = capacity;
    
    return sgl;
}

/**
 * Destroy scatter-gather list
 */
void sg_list_destroy(sg_list_t *sgl)
{
    if (!sgl) {
        return;
    }
    
    kfree(sgl->entries);
    kfree(sgl);
}

/**
 * Add entry to scatter-gather list
 */
int sg_list_add(sg_list_t *sgl, uint64_t addr, uint32_t len, uint32_t flags)
{
    if (!sgl || sgl->count >= sgl->capacity) {
        return -ENOMEM;
    }
    
    sgl->entries[sgl->count].addr = addr;
    sgl->entries[sgl->count].len = len;
    sgl->entries[sgl->count].flags = flags;
    sgl->count++;
    sgl->total_len += len;
    
    return 0;
}

/**
 * Reset scatter-gather list
 */
void sg_list_reset(sg_list_t *sgl)
{
    if (!sgl) {
        return;
    }
    
    sgl->count = 0;
    sgl->total_len = 0;
}

/**
 * Copy data to/from scatter-gather list
 */
int sg_list_copy(sg_list_t *sgl, void *buf, size_t len, bool to_buf,
                 int (*mem_access)(void *opaque, uint64_t addr,
                                   void *data, size_t len, bool write),
                 void *opaque)
{
    uint8_t *ptr = buf;
    size_t remaining = len;
    size_t chunk;
    int i;
    int ret;
    
    if (!sgl || !buf) {
        return -EINVAL;
    }
    
    for (i = 0; i < sgl->count && remaining > 0; i++) {
        chunk = sgl->entries[i].len;
        if (chunk > remaining) {
            chunk = remaining;
        }
        
        if (mem_access) {
            ret = mem_access(opaque, sgl->entries[i].addr, ptr, chunk, !to_buf);
            if (ret < 0) {
                return ret;
            }
        }
        
        ptr += chunk;
        remaining -= chunk;
    }
    
    return len - remaining;
}

/* ===========================================================================
 * Debug
 * ===========================================================================
 */

/**
 * Dump DMA controller state
 */
void dma_dump(dma_controller_t *dma)
{
    int i;
    
    if (!dma) {
        return;
    }
    
    pr_info("ISA DMA Controller State:\n");
    pr_info("  Status: DMA1=0x%02x DMA2=0x%02x\n",
            dma->status[0], dma->status[1]);
    pr_info("  Command: DMA1=0x%02x DMA2=0x%02x\n",
            dma->command[0], dma->command[1]);
    pr_info("  Mask: DMA1=0x%02x DMA2=0x%02x\n",
            dma->mask[0], dma->mask[1]);
    pr_info("  Transfers: %lu (%lu bytes)\n",
            dma->transfers, dma->bytes_transferred);
    
    pr_info("  Channels:\n");
    for (i = 0; i < DMA_NUM_CHANNELS; i++) {
        dma_channel_t *ch = &dma->channels[i];
        pr_info("    [%d] addr=%04x count=%04x page=%02x mode=%02x %s%s%s\n",
                i, ch->curr_addr, ch->curr_count, ch->page, ch->mode,
                ch->masked ? "masked " : "",
                ch->request ? "dreq " : "",
                ch->terminal_count ? "tc " : "");
    }
}
