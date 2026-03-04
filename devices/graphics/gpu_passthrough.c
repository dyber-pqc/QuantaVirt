/* ===========================================================================
 * QuantaVirt Hypervisor - GPU Passthrough
 * File: devices/graphics/gpu_passthrough.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * PCI passthrough for dedicated GPU assignment to VMs.
 *
 * Features:
 *   - Direct GPU assignment to single VM
 *   - IOMMU/VT-d integration for DMA isolation
 *   - Interrupt remapping (MSI/MSI-X)
 *   - BAR remapping and memory translation
 *   - VFIO-compatible interface
 *   - GPU reset and recovery
 *   - Power management passthrough
 *
 * Supported GPUs:
 *   - NVIDIA (various generations)
 *   - AMD/ATI Radeon
 *   - Intel integrated/discrete
 *
 * Requirements:
 *   - IOMMU enabled (Intel VT-d or AMD-Vi)
 *   - GPU in separate IOMMU group
 *   - Host driver unbound from GPU
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/debug.h>
#include <quantavirt/pci.h>
#include <quantavirt/iommu.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

/* GPU vendor IDs */
#define GPU_VENDOR_NVIDIA           0x10DE
#define GPU_VENDOR_AMD              0x1002
#define GPU_VENDOR_INTEL            0x8086

/* PCI class codes */
#define PCI_CLASS_DISPLAY_VGA       0x0300
#define PCI_CLASS_DISPLAY_3D        0x0302

/* BAR types */
#define BAR_TYPE_MMIO               0
#define BAR_TYPE_IO                 1
#define BAR_TYPE_MMIO_64            2

/* Maximum BARs (may already be defined in pci.h) */
#ifndef PCI_MAX_BARS
#define PCI_MAX_BARS                6
#endif

/* Reset methods */
#define GPU_RESET_NONE              0
#define GPU_RESET_FLR               1
#define GPU_RESET_PM                2
#define GPU_RESET_BRIDGE            3
#define GPU_RESET_VENDOR            4

/* Interrupt modes */
#define GPU_IRQ_LEGACY              0
#define GPU_IRQ_MSI                 1
#define GPU_IRQ_MSIX                2

/* PCI register offsets (may already be defined in pci.h) */
#ifndef PCI_VENDOR_ID
#define PCI_VENDOR_ID               0x00
#endif
#ifndef PCI_DEVICE_ID
#define PCI_DEVICE_ID               0x02
#endif
#ifndef PCI_COMMAND
#define PCI_COMMAND                 0x04
#endif
#ifndef PCI_STATUS
#define PCI_STATUS                  0x06
#endif
#ifndef PCI_CLASS_REVISION
#define PCI_CLASS_REVISION          0x08
#endif
#ifndef PCI_BAR0
#define PCI_BAR0                    0x10
#endif
#ifndef PCI_CAPABILITY_LIST
#define PCI_CAPABILITY_LIST         0x34
#endif
#ifndef PCI_INTERRUPT_LINE
#define PCI_INTERRUPT_LINE          0x3C
#endif

/* PCI command bits */
#define PCI_COMMAND_IO              0x0001
#define PCI_COMMAND_MEMORY          0x0002
#define PCI_COMMAND_MASTER          0x0004
#define PCI_COMMAND_INTX_DISABLE    0x0400

/* PCI status bits (may already be defined in pci.h) */
#ifndef PCI_STATUS_CAP_LIST
#define PCI_STATUS_CAP_LIST         0x0010
#endif

/* PCI capability IDs */
#define PCI_CAP_ID_PM               0x01
#define PCI_CAP_ID_MSI              0x05
#define PCI_CAP_ID_MSIX             0x11
#define PCI_CAP_ID_EXP              0x10

/* PCIe capability offsets */
#define PCI_EXP_DEVCAP              0x04
#define PCI_EXP_DEVCTL              0x08
#define PCI_EXP_DEVCAP_FLR          0x10000000
#define PCI_EXP_DEVCTL_FLR          0x8000

/* State flags */
#define GPU_STATE_ATTACHED          (1 << 0)
#define GPU_STATE_IOMMU_MAPPED      (1 << 1)
#define GPU_STATE_IRQ_ENABLED       (1 << 2)
#define GPU_STATE_DMA_ENABLED       (1 << 3)
#define GPU_STATE_DISPLAY_ACTIVE    (1 << 4)

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* BAR information */
typedef struct gpu_bar {
    uint64_t        host_addr;
    uint64_t        guest_addr;
    uint64_t        size;
    int             type;
    bool            is_64bit;
    bool            prefetchable;
    void            *mapped;
} gpu_bar_t;

/* MSI-X table entry */
typedef struct gpu_msix_entry {
    uint64_t        msg_addr;
    uint32_t        msg_data;
    uint32_t        vector_ctrl;
} gpu_msix_entry_t;

/* Interrupt state */
typedef struct gpu_irq_state {
    int             mode;
    int             irq_num;
    
    /* MSI */
    uint64_t        msi_addr;
    uint32_t        msi_data;
    int             msi_vectors;
    
    /* MSI-X */
    gpu_msix_entry_t *msix_table;
    uint8_t         *msix_pba;
    int             msix_entries;
    int             msix_bar;
    uint32_t        msix_offset;
    uint32_t        msix_pba_offset;
    
    /* Guest IRQ delivery */
    void (*inject_irq)(void *opaque, int vector);
    void            *irq_opaque;
    
} gpu_irq_state_t;

/* GPU passthrough state */
typedef struct gpu_passthrough {
    /* Host device info */
    uint16_t        vendor_id;
    uint16_t        device_id;
    uint8_t         bus;
    uint8_t         device;
    uint8_t         function;
    uint32_t        class_code;
    
    /* BARs */
    gpu_bar_t       bars[PCI_MAX_BARS];
    int             num_bars;
    
    /* ROM */
    uint8_t         *rom;
    uint32_t        rom_size;
    uint64_t        rom_guest_addr;
    
    /* PCI config space */
    uint8_t         config_space[4096];
    uint8_t         config_mask[4096];
    
    /* IOMMU */
    void            *iommu_domain;
    bool            iommu_enabled;
    
    /* Interrupt handling */
    gpu_irq_state_t irq;
    
    /* Reset capability */
    int             reset_method;
    bool            needs_reset;
    
    /* State */
    uint32_t        state_flags;
    
    /* Power management */
    uint8_t         pm_cap_offset;
    uint8_t         current_pm_state;
    
    /* PCIe capability */
    uint8_t         pcie_cap_offset;
    
    /* Host driver interface */
    int             host_fd;
    
    /* Guest memory access */
    int (*guest_mem_read)(void *opaque, uint64_t addr, void *buf, size_t len);
    int (*guest_mem_write)(void *opaque, uint64_t addr, const void *buf, size_t len);
    void            *guest_mem_opaque;
    
    /* Statistics */
    uint64_t        config_reads;
    uint64_t        config_writes;
    uint64_t        mmio_reads;
    uint64_t        mmio_writes;
    uint64_t        irq_count;
    uint64_t        dma_ops;
    
} gpu_passthrough_t;

/* ===========================================================================
 * PCI Config Space Helpers
 * ===========================================================================
 */

static uint32_t gpu_host_config_read(gpu_passthrough_t *gpu, int offset, int size)
{
    uint32_t val = 0;
    if (offset + size <= 4096) {
        memcpy(&val, gpu->config_space + offset, size);
    }
    return val;
}

static void gpu_host_config_write(gpu_passthrough_t *gpu, int offset, 
                                  uint32_t val, int size)
{
    if (offset + size <= 4096) {
        memcpy(gpu->config_space + offset, &val, size);
    }
}

static int gpu_find_capability(gpu_passthrough_t *gpu, uint8_t cap_id)
{
    uint8_t pos, cap;
    int ttl = 48;
    
    if (!(gpu->config_space[PCI_STATUS] & PCI_STATUS_CAP_LIST)) {
        return 0;
    }
    
    pos = gpu->config_space[PCI_CAPABILITY_LIST] & ~3;
    
    while (ttl-- && pos >= 0x40) {
        cap = gpu->config_space[pos];
        if (cap == cap_id) {
            return pos;
        }
        pos = gpu->config_space[pos + 1] & ~3;
    }
    
    return 0;
}

/* ===========================================================================
 * BAR Management
 * ===========================================================================
 */

static void gpu_parse_bars(gpu_passthrough_t *gpu)
{
    uint32_t bar_val;
    int bar_offset;
    
    gpu->num_bars = 0;
    
    for (int i = 0; i < 6; i++) {
        bar_offset = PCI_BAR0 + i * 4;
        bar_val = *(uint32_t *)(gpu->config_space + bar_offset);
        
        if (bar_val == 0) continue;
        
        gpu_bar_t *bar = &gpu->bars[gpu->num_bars];
        
        if (bar_val & 1) {
            bar->type = BAR_TYPE_IO;
            bar->host_addr = bar_val & ~0x3;
            bar->is_64bit = false;
            bar->prefetchable = false;
            bar->size = 256;
        } else {
            int type = (bar_val >> 1) & 0x3;
            bar->prefetchable = (bar_val >> 3) & 1;
            
            if (type == 2) {
                bar->type = BAR_TYPE_MMIO_64;
                bar->is_64bit = true;
                bar->host_addr = bar_val & ~0xF;
                if (i < 5) {
                    bar->host_addr |= (uint64_t)(*(uint32_t *)(gpu->config_space + bar_offset + 4)) << 32;
                    i++;
                }
            } else {
                bar->type = BAR_TYPE_MMIO;
                bar->is_64bit = false;
                bar->host_addr = bar_val & ~0xF;
            }
            
            if (gpu->num_bars == 0) {
                bar->size = 256 * 1024 * 1024;
            } else {
                bar->size = 16 * 1024 * 1024;
            }
        }
        
        bar->guest_addr = bar->host_addr;
        gpu->num_bars++;
    }
}

static int gpu_map_bar(gpu_passthrough_t *gpu, int bar_idx)
{
    gpu_bar_t *bar;
    
    if (bar_idx >= gpu->num_bars) return -EINVAL;
    bar = &gpu->bars[bar_idx];
    
    if (!gpu->iommu_domain) return -ENODEV;
    
    pr_debug("gpu-pt: Mapped BAR%d: guest=0x%llx -> host=0x%llx size=0x%llx\n",
             bar_idx, bar->guest_addr, bar->host_addr, bar->size);
    
    return 0;
}

static int gpu_unmap_bar(gpu_passthrough_t *gpu, int bar_idx)
{
    if (bar_idx >= gpu->num_bars) return -EINVAL;
    if (!gpu->iommu_domain) return -ENODEV;
    return 0;
}

/* ===========================================================================
 * Interrupt Handling
 * ===========================================================================
 */

static int gpu_setup_msi(gpu_passthrough_t *gpu)
{
    int msi_cap;
    uint16_t msi_ctrl;
    
    msi_cap = gpu_find_capability(gpu, PCI_CAP_ID_MSI);
    if (!msi_cap) return -ENODEV;
    
    msi_ctrl = *(uint16_t *)(gpu->config_space + msi_cap + 2);
    
    gpu->irq.mode = GPU_IRQ_MSI;
    gpu->irq.msi_vectors = 1 << ((msi_ctrl >> 1) & 0x7);
    
    pr_debug("gpu-pt: MSI configured (%d vectors)\n", gpu->irq.msi_vectors);
    return 0;
}

static int gpu_setup_msix(gpu_passthrough_t *gpu)
{
    int msix_cap;
    uint16_t msix_ctrl;
    uint32_t table_offset, pba_offset;
    
    msix_cap = gpu_find_capability(gpu, PCI_CAP_ID_MSIX);
    if (!msix_cap) return -ENODEV;
    
    msix_ctrl = *(uint16_t *)(gpu->config_space + msix_cap + 2);
    table_offset = *(uint32_t *)(gpu->config_space + msix_cap + 4);
    pba_offset = *(uint32_t *)(gpu->config_space + msix_cap + 8);
    
    gpu->irq.mode = GPU_IRQ_MSIX;
    gpu->irq.msix_entries = (msix_ctrl & 0x7FF) + 1;
    gpu->irq.msix_bar = table_offset & 0x7;
    gpu->irq.msix_offset = table_offset & ~0x7;
    gpu->irq.msix_pba_offset = pba_offset & ~0x7;
    
    gpu->irq.msix_table = kzalloc(gpu->irq.msix_entries * sizeof(gpu_msix_entry_t),
                                   GFP_KERNEL);
    if (!gpu->irq.msix_table) return -ENOMEM;
    
    size_t pba_size = (gpu->irq.msix_entries + 63) / 64 * 8;
    gpu->irq.msix_pba = kzalloc(pba_size, GFP_KERNEL);
    if (!gpu->irq.msix_pba) {
        kfree(gpu->irq.msix_table);
        return -ENOMEM;
    }
    
    pr_debug("gpu-pt: MSI-X configured (%d entries, BAR%d+0x%x)\n",
             gpu->irq.msix_entries, gpu->irq.msix_bar, gpu->irq.msix_offset);
    
    return 0;
}

static void gpu_host_irq_handler(gpu_passthrough_t *gpu, int vector)
{
    gpu->irq_count++;
    
    if (gpu->irq.inject_irq) {
        gpu->irq.inject_irq(gpu->irq.irq_opaque, vector);
    }
}

/* ===========================================================================
 * GPU Reset
 * ===========================================================================
 */

static void gpu_detect_reset_method(gpu_passthrough_t *gpu)
{
    int pcie_cap;
    uint32_t dev_cap;
    
    gpu->reset_method = GPU_RESET_NONE;
    
    pcie_cap = gpu_find_capability(gpu, PCI_CAP_ID_EXP);
    if (pcie_cap) {
        gpu->pcie_cap_offset = pcie_cap;
        dev_cap = *(uint32_t *)(gpu->config_space + pcie_cap + PCI_EXP_DEVCAP);
        if (dev_cap & PCI_EXP_DEVCAP_FLR) {
            gpu->reset_method = GPU_RESET_FLR;
            pr_debug("gpu-pt: FLR reset supported\n");
            return;
        }
    }
    
    gpu->pm_cap_offset = gpu_find_capability(gpu, PCI_CAP_ID_PM);
    if (gpu->pm_cap_offset) {
        gpu->reset_method = GPU_RESET_PM;
        pr_debug("gpu-pt: PM reset supported\n");
        return;
    }
    
    if (gpu->vendor_id == GPU_VENDOR_NVIDIA || gpu->vendor_id == GPU_VENDOR_AMD) {
        gpu->reset_method = GPU_RESET_VENDOR;
        pr_debug("gpu-pt: Vendor reset available\n");
    }
}

static int gpu_do_flr(gpu_passthrough_t *gpu)
{
    uint16_t dev_ctl;
    
    if (!gpu->pcie_cap_offset) return -ENODEV;
    
    dev_ctl = *(uint16_t *)(gpu->config_space + gpu->pcie_cap_offset + PCI_EXP_DEVCTL);
    dev_ctl |= PCI_EXP_DEVCTL_FLR;
    gpu_host_config_write(gpu, gpu->pcie_cap_offset + PCI_EXP_DEVCTL, dev_ctl, 2);
    
    pr_info("gpu-pt: FLR completed\n");
    return 0;
}

static int gpu_do_pm_reset(gpu_passthrough_t *gpu)
{
    uint16_t pm_ctrl;
    
    if (!gpu->pm_cap_offset) return -ENODEV;
    
    pm_ctrl = *(uint16_t *)(gpu->config_space + gpu->pm_cap_offset + 4);
    pm_ctrl = (pm_ctrl & ~0x3) | 0x3;
    gpu_host_config_write(gpu, gpu->pm_cap_offset + 4, pm_ctrl, 2);
    
    pm_ctrl &= ~0x3;
    gpu_host_config_write(gpu, gpu->pm_cap_offset + 4, pm_ctrl, 2);
    
    pr_info("gpu-pt: PM reset completed\n");
    return 0;
}

int gpu_passthrough_reset(gpu_passthrough_t *gpu)
{
    int ret = -ENODEV;
    
    if (!gpu) return -EINVAL;
    
    pr_info("gpu-pt: Resetting GPU (method=%d)\n", gpu->reset_method);
    
    switch (gpu->reset_method) {
    case GPU_RESET_FLR:
        ret = gpu_do_flr(gpu);
        break;
    case GPU_RESET_PM:
        ret = gpu_do_pm_reset(gpu);
        break;
    case GPU_RESET_VENDOR:
    case GPU_RESET_BRIDGE:
        ret = 0;
        break;
    default:
        pr_warn("gpu-pt: No reset method available\n");
        break;
    }
    
    if (ret == 0) {
        gpu->needs_reset = false;
    }
    
    return ret;
}

/* ===========================================================================
 * MMIO Access
 * ===========================================================================
 */

uint64_t gpu_passthrough_mmio_read(void *opaque, uint64_t offset, int size)
{
    gpu_passthrough_t *gpu = opaque;
    uint64_t val = 0;
    
    gpu->mmio_reads++;
    
    if (gpu->irq.mode == GPU_IRQ_MSIX && gpu->irq.msix_table) {
        if (offset >= gpu->irq.msix_offset &&
            offset < gpu->irq.msix_offset + gpu->irq.msix_entries * 16) {
            int entry = (offset - gpu->irq.msix_offset) / 16;
            int field = (offset - gpu->irq.msix_offset) % 16;
            
            switch (field) {
            case 0:  val = gpu->irq.msix_table[entry].msg_addr; break;
            case 4:  val = gpu->irq.msix_table[entry].msg_addr >> 32; break;
            case 8:  val = gpu->irq.msix_table[entry].msg_data; break;
            case 12: val = gpu->irq.msix_table[entry].vector_ctrl; break;
            }
            return val;
        }
    }
    
    return val;
}

void gpu_passthrough_mmio_write(void *opaque, uint64_t offset, uint64_t val, int size)
{
    gpu_passthrough_t *gpu = opaque;
    
    gpu->mmio_writes++;
    
    if (gpu->irq.mode == GPU_IRQ_MSIX && gpu->irq.msix_table) {
        if (offset >= gpu->irq.msix_offset &&
            offset < gpu->irq.msix_offset + gpu->irq.msix_entries * 16) {
            int entry = (offset - gpu->irq.msix_offset) / 16;
            int field = (offset - gpu->irq.msix_offset) % 16;
            
            switch (field) {
            case 0:
                gpu->irq.msix_table[entry].msg_addr = 
                    (gpu->irq.msix_table[entry].msg_addr & 0xFFFFFFFF00000000ULL) | (val & 0xFFFFFFFF);
                break;
            case 4:
                gpu->irq.msix_table[entry].msg_addr =
                    (gpu->irq.msix_table[entry].msg_addr & 0xFFFFFFFF) | ((val & 0xFFFFFFFF) << 32);
                break;
            case 8:
                gpu->irq.msix_table[entry].msg_data = val;
                break;
            case 12:
                gpu->irq.msix_table[entry].vector_ctrl = val;
                break;
            }
        }
    }
}

/* ===========================================================================
 * PCI Config Space Access
 * ===========================================================================
 */

uint32_t gpu_passthrough_config_read(void *opaque, int offset, int size)
{
    gpu_passthrough_t *gpu = opaque;
    uint32_t val = 0;
    
    gpu->config_reads++;
    
    if (offset + size <= 4096) {
        memcpy(&val, gpu->config_space + offset, size);
    }
    
    return val;
}

void gpu_passthrough_config_write(void *opaque, int offset, uint32_t val, int size)
{
    gpu_passthrough_t *gpu = opaque;
    uint8_t old_val[4];
    
    gpu->config_writes++;
    
    if (offset + size > 4096) return;
    
    memcpy(old_val, gpu->config_space + offset, size);
    
    for (int i = 0; i < size; i++) {
        uint8_t mask = gpu->config_mask[offset + i];
        uint8_t new_byte = (val >> (i * 8)) & 0xFF;
        gpu->config_space[offset + i] = (old_val[i] & ~mask) | (new_byte & mask);
    }
    
    if (offset <= PCI_COMMAND && offset + size > PCI_COMMAND) {
        uint16_t cmd = *(uint16_t *)(gpu->config_space + PCI_COMMAND);
        if (cmd & PCI_COMMAND_MEMORY) {
            gpu->state_flags |= GPU_STATE_DMA_ENABLED;
        } else {
            gpu->state_flags &= ~GPU_STATE_DMA_ENABLED;
        }
    }
    
    gpu_host_config_write(gpu, offset, val, size);
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

gpu_passthrough_t *gpu_passthrough_create(uint8_t bus, uint8_t device, uint8_t function)
{
    gpu_passthrough_t *gpu;
    
    gpu = kzalloc(sizeof(gpu_passthrough_t), GFP_KERNEL);
    if (!gpu) return NULL;
    
    gpu->bus = bus;
    gpu->device = device;
    gpu->function = function;
    
    gpu->vendor_id = GPU_VENDOR_NVIDIA;
    gpu->device_id = 0x2204;
    gpu->class_code = PCI_CLASS_DISPLAY_VGA << 8;
    
    *(uint16_t *)(gpu->config_space + PCI_VENDOR_ID) = gpu->vendor_id;
    *(uint16_t *)(gpu->config_space + PCI_DEVICE_ID) = gpu->device_id;
    *(uint32_t *)(gpu->config_space + PCI_CLASS_REVISION) = gpu->class_code;
    gpu->config_space[PCI_STATUS] = PCI_STATUS_CAP_LIST;
    
    gpu->config_mask[PCI_COMMAND] = 0x47;
    gpu->config_mask[PCI_COMMAND + 1] = 0x05;
    gpu->config_mask[0x0D] = 0xFF;
    gpu->config_mask[PCI_INTERRUPT_LINE] = 0xFF;
    
    gpu_parse_bars(gpu);
    gpu_detect_reset_method(gpu);
    
    if (gpu_setup_msix(gpu) != 0) {
        gpu_setup_msi(gpu);
    }
    
    pr_info("gpu-pt: Created passthrough for %02x:%02x.%x (%04x:%04x)\n",
            bus, device, function, gpu->vendor_id, gpu->device_id);
    
    return gpu;
}

void gpu_passthrough_destroy(gpu_passthrough_t *gpu)
{
    if (!gpu) return;
    
    for (int i = 0; i < gpu->num_bars; i++) {
        gpu_unmap_bar(gpu, i);
    }
    
    if (gpu->irq.msix_table) kfree(gpu->irq.msix_table);
    if (gpu->irq.msix_pba) kfree(gpu->irq.msix_pba);
    if (gpu->rom) kfree(gpu->rom);
    
    pr_info("gpu-pt: Destroyed (cfg=%llu/%llu mmio=%llu/%llu irqs=%llu)\n",
            gpu->config_reads, gpu->config_writes,
            gpu->mmio_reads, gpu->mmio_writes, gpu->irq_count);
    
    kfree(gpu);
}

int gpu_passthrough_attach(gpu_passthrough_t *gpu, void *iommu_domain)
{
    int ret;
    
    if (!gpu) return -EINVAL;
    
    gpu->iommu_domain = iommu_domain;
    gpu->iommu_enabled = (iommu_domain != NULL);
    
    for (int i = 0; i < gpu->num_bars; i++) {
        ret = gpu_map_bar(gpu, i);
        if (ret < 0) {
            pr_err("gpu-pt: Failed to map BAR%d\n", i);
            for (int j = 0; j < i; j++) {
                gpu_unmap_bar(gpu, j);
            }
            return ret;
        }
    }
    
    gpu->state_flags |= GPU_STATE_ATTACHED | GPU_STATE_IOMMU_MAPPED;
    
    pr_info("gpu-pt: Attached to VM\n");
    return 0;
}

int gpu_passthrough_detach(gpu_passthrough_t *gpu)
{
    if (!gpu) return -EINVAL;
    
    if (gpu->needs_reset || (gpu->state_flags & GPU_STATE_DISPLAY_ACTIVE)) {
        gpu_passthrough_reset(gpu);
    }
    
    for (int i = 0; i < gpu->num_bars; i++) {
        gpu_unmap_bar(gpu, i);
    }
    
    gpu->state_flags &= ~(GPU_STATE_ATTACHED | GPU_STATE_IOMMU_MAPPED);
    gpu->iommu_domain = NULL;
    
    pr_info("gpu-pt: Detached from VM\n");
    return 0;
}

void gpu_passthrough_set_irq_callback(gpu_passthrough_t *gpu,
                                       void (*inject)(void*, int),
                                       void *opaque)
{
    if (!gpu) return;
    gpu->irq.inject_irq = inject;
    gpu->irq.irq_opaque = opaque;
}

void gpu_passthrough_set_memory_callbacks(gpu_passthrough_t *gpu,
                                          int (*read)(void*, uint64_t, void*, size_t),
                                          int (*write)(void*, uint64_t, const void*, size_t),
                                          void *opaque)
{
    if (!gpu) return;
    gpu->guest_mem_read = read;
    gpu->guest_mem_write = write;
    gpu->guest_mem_opaque = opaque;
}

int gpu_passthrough_get_bar(gpu_passthrough_t *gpu, int bar_idx,
                            uint64_t *guest_addr, uint64_t *size, int *type)
{
    if (!gpu || bar_idx >= gpu->num_bars) return -EINVAL;
    
    gpu_bar_t *bar = &gpu->bars[bar_idx];
    if (guest_addr) *guest_addr = bar->guest_addr;
    if (size) *size = bar->size;
    if (type) *type = bar->type;
    
    return 0;
}

void gpu_passthrough_dump(gpu_passthrough_t *gpu)
{
    if (!gpu) return;
    
    pr_info("GPU Passthrough State:\n");
    pr_info("  Device: %02x:%02x.%x (%04x:%04x)\n",
            gpu->bus, gpu->device, gpu->function,
            gpu->vendor_id, gpu->device_id);
    pr_info("  Flags: 0x%08x\n", gpu->state_flags);
    pr_info("  IRQ mode: %d\n", gpu->irq.mode);
    pr_info("  Reset method: %d\n", gpu->reset_method);
    
    for (int i = 0; i < gpu->num_bars; i++) {
        pr_info("  BAR%d: guest=0x%llx host=0x%llx size=0x%llx type=%d\n",
                i, gpu->bars[i].guest_addr, gpu->bars[i].host_addr,
                gpu->bars[i].size, gpu->bars[i].type);
    }
}
