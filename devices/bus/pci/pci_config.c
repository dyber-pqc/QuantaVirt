/* ===========================================================================
 * QuantaVirt Hypervisor - PCI Configuration Space Handling
 * File: devices/bus/pci/pci_config.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Extended PCI configuration space handling and capability management.
 *
 * This module provides:
 *   - Capability list management
 *   - MSI/MSI-X capability handling
 *   - Power management capability
 *   - PCIe capability handling
 *   - Extended configuration space (PCIe ECAM)
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/debug.h>
#include <quantavirt/pci.h>

/* ===========================================================================
 * PCI Capability IDs
 * ===========================================================================
 */

#define PCI_CAP_ID_NULL         0x00
#define PCI_CAP_ID_PM           0x01    /* Power Management */
#define PCI_CAP_ID_AGP          0x02    /* AGP */
#define PCI_CAP_ID_VPD          0x03    /* Vital Product Data */
#define PCI_CAP_ID_SLOTID       0x04    /* Slot Identification */
#define PCI_CAP_ID_MSI          0x05    /* Message Signalled Interrupts */
#define PCI_CAP_ID_CHSWP        0x06    /* CompactPCI HotSwap */
#define PCI_CAP_ID_PCIX         0x07    /* PCI-X */
#define PCI_CAP_ID_HT           0x08    /* HyperTransport */
#define PCI_CAP_ID_VNDR         0x09    /* Vendor-Specific */
#define PCI_CAP_ID_DBG          0x0A    /* Debug port */
#define PCI_CAP_ID_CCRC         0x0B    /* CompactPCI Central Resource Control */
#define PCI_CAP_ID_SHPC         0x0C    /* PCI Standard Hot-Plug Controller */
#define PCI_CAP_ID_SSVID        0x0D    /* Bridge subsystem vendor/device ID */
#define PCI_CAP_ID_AGP3         0x0E    /* AGP Target PCI-PCI bridge */
#define PCI_CAP_ID_SECDEV       0x0F    /* Secure Device */
#define PCI_CAP_ID_EXP          0x10    /* PCI Express */
#define PCI_CAP_ID_MSIX         0x11    /* MSI-X */
#define PCI_CAP_ID_SATA         0x12    /* SATA Data/Index Conf. */
#define PCI_CAP_ID_AF           0x13    /* PCI Advanced Features */
#define PCI_CAP_ID_EA           0x14    /* PCI Enhanced Allocation */
#define PCI_CAP_ID_FPB          0x15    /* Flattening Portal Bridge */

/* PCIe Extended Capability IDs */
#define PCI_EXT_CAP_ID_ERR      0x0001  /* Advanced Error Reporting */
#define PCI_EXT_CAP_ID_VC       0x0002  /* Virtual Channel */
#define PCI_EXT_CAP_ID_DSN      0x0003  /* Device Serial Number */
#define PCI_EXT_CAP_ID_PWR      0x0004  /* Power Budgeting */
#define PCI_EXT_CAP_ID_RCLD     0x0005  /* Root Complex Link Declaration */
#define PCI_EXT_CAP_ID_RCILC    0x0006  /* Root Complex Internal Link Control */
#define PCI_EXT_CAP_ID_RCEC     0x0007  /* Root Complex Event Collector */
#define PCI_EXT_CAP_ID_MFVC     0x0008  /* Multi-Function VC */
#define PCI_EXT_CAP_ID_VC9      0x0009  /* Virtual Channel (VC9) */
#define PCI_EXT_CAP_ID_RCRB     0x000A  /* Root Complex RB */
#define PCI_EXT_CAP_ID_VNDR     0x000B  /* Vendor-Specific */
#define PCI_EXT_CAP_ID_CAC      0x000C  /* Config Access Correlation */
#define PCI_EXT_CAP_ID_ACS      0x000D  /* Access Control Services */
#define PCI_EXT_CAP_ID_ARI      0x000E  /* Alternate Routing ID */
#define PCI_EXT_CAP_ID_ATS      0x000F  /* Address Translation Services */
#define PCI_EXT_CAP_ID_SRIOV    0x0010  /* Single Root I/O Virtualization */
#define PCI_EXT_CAP_ID_MRIOV    0x0011  /* Multi Root I/O Virtualization */
#define PCI_EXT_CAP_ID_MCAST    0x0012  /* Multicast */
#define PCI_EXT_CAP_ID_PRI      0x0013  /* Page Request Interface */
#define PCI_EXT_CAP_ID_PASID    0x001B  /* Process Address Space ID */

/* ===========================================================================
 * MSI Capability
 * ===========================================================================
 */

/* MSI capability offsets (from cap base) */
#define PCI_MSI_FLAGS           2       /* Message Control */
#define PCI_MSI_ADDRESS_LO      4       /* Message Address Low */
#define PCI_MSI_ADDRESS_HI      8       /* Message Address High (64-bit) */
#define PCI_MSI_DATA_32         8       /* Message Data (32-bit) */
#define PCI_MSI_DATA_64         12      /* Message Data (64-bit) */
#define PCI_MSI_MASK_32         12      /* Mask Bits (32-bit) */
#define PCI_MSI_MASK_64         16      /* Mask Bits (64-bit) */
#define PCI_MSI_PENDING_32      16      /* Pending Bits (32-bit) */
#define PCI_MSI_PENDING_64      20      /* Pending Bits (64-bit) */

/* MSI flags */
#define PCI_MSI_FLAGS_ENABLE    0x0001
#define PCI_MSI_FLAGS_QMASK     0x000E  /* Multiple Message Capable */
#define PCI_MSI_FLAGS_QSIZE     0x0070  /* Multiple Message Enable */
#define PCI_MSI_FLAGS_64BIT     0x0080
#define PCI_MSI_FLAGS_MASKBIT   0x0100

/**
 * Add MSI capability to device
 */
int pci_add_msi_capability(pci_device_t *dev, bool support_64bit, 
                           bool support_mask, int num_vectors)
{
    uint8_t offset;
    uint16_t flags;
    int size;
    int mme;  /* Multiple Message Enable encoding */
    
    if (!dev) {
        return -EINVAL;
    }
    
    /* Calculate size based on features */
    if (support_64bit) {
        size = support_mask ? 24 : 14;
    } else {
        size = support_mask ? 20 : 10;
    }
    
    /* Validate num_vectors (must be power of 2, 1-32) */
    switch (num_vectors) {
    case 1:  mme = 0; break;
    case 2:  mme = 1; break;
    case 4:  mme = 2; break;
    case 8:  mme = 3; break;
    case 16: mme = 4; break;
    case 32: mme = 5; break;
    default: return -EINVAL;
    }
    
    offset = dev->cap_offset;
    if (offset + size > 256) {
        return -ENOSPC;
    }
    
    /* Allocate MSI state */
    dev->msi = kzalloc(sizeof(pci_msi_t), GFP_KERNEL);
    if (!dev->msi) {
        return -ENOMEM;
    }
    
    dev->msi->is_64bit = support_64bit;
    dev->msi->per_vector_mask = support_mask;
    dev->msi->num_vectors = num_vectors;
    
    /* Build flags */
    flags = (mme << 1);  /* Multiple Message Capable */
    if (support_64bit) {
        flags |= PCI_MSI_FLAGS_64BIT;
    }
    if (support_mask) {
        flags |= PCI_MSI_FLAGS_MASKBIT;
    }
    
    /* Write capability header */
    dev->config[offset] = PCI_CAP_ID_MSI;
    dev->config[offset + 1] = 0;  /* Next cap (updated later) */
    *(uint16_t *)&dev->config[offset + PCI_MSI_FLAGS] = flags;
    
    /* Set write masks */
    /* Enable bit is writable */
    dev->wmask[offset + PCI_MSI_FLAGS] = 0x71;  /* Enable + MME */
    dev->wmask[offset + PCI_MSI_FLAGS + 1] = 0x00;
    
    /* Address is writable (low 2 bits reserved) */
    *(uint32_t *)&dev->wmask[offset + PCI_MSI_ADDRESS_LO] = 0xFFFFFFFC;
    
    if (support_64bit) {
        *(uint32_t *)&dev->wmask[offset + PCI_MSI_ADDRESS_HI] = 0xFFFFFFFF;
        *(uint16_t *)&dev->wmask[offset + PCI_MSI_DATA_64] = 0xFFFF;
        if (support_mask) {
            *(uint32_t *)&dev->wmask[offset + PCI_MSI_MASK_64] = 0xFFFFFFFF;
        }
    } else {
        *(uint16_t *)&dev->wmask[offset + PCI_MSI_DATA_32] = 0xFFFF;
        if (support_mask) {
            *(uint32_t *)&dev->wmask[offset + PCI_MSI_MASK_32] = 0xFFFFFFFF;
        }
    }
    
    /* Update capability pointer chain */
    if (dev->config[PCI_STATUS] & PCI_STATUS_CAP_LIST) {
        /* Find last capability */
        uint8_t last = dev->config[PCI_CAP_PTR];
        while (dev->config[last + 1]) {
            last = dev->config[last + 1];
        }
        dev->config[last + 1] = offset;
    } else {
        dev->config[PCI_CAP_PTR] = offset;
        dev->config[PCI_STATUS] |= PCI_STATUS_CAP_LIST;
    }
    
    dev->cap_offset = offset + size;
    
    pr_debug("pci: Added MSI capability at 0x%02x (%d vectors, %s, %s)\n",
             offset, num_vectors,
             support_64bit ? "64-bit" : "32-bit",
             support_mask ? "with mask" : "no mask");
    
    return 0;
}

/**
 * Handle MSI capability config write
 */
void pci_msi_config_write(pci_device_t *dev, uint8_t cap_offset,
                          uint32_t offset, uint32_t val, int size)
{
    pci_msi_t *msi = dev->msi;
    uint32_t reg = offset - cap_offset;
    
    if (!msi) {
        return;
    }
    
    if (reg == PCI_MSI_FLAGS && size >= 2) {
        msi->enabled = (val & PCI_MSI_FLAGS_ENABLE) != 0;
        
        /* Update vector count from MME field */
        int mme = (val >> 4) & 0x7;
        if (mme <= 5) {
            msi->num_vectors = 1 << mme;
        }
        
        pr_debug("pci: MSI %s, %d vectors\n",
                 msi->enabled ? "enabled" : "disabled",
                 msi->num_vectors);
    }
    
    /* Address */
    if (reg == PCI_MSI_ADDRESS_LO) {
        msi->address = (msi->address & 0xFFFFFFFF00000000ULL) | (val & 0xFFFFFFFC);
    }
    
    if (msi->is_64bit && reg == PCI_MSI_ADDRESS_HI) {
        msi->address = (msi->address & 0x00000000FFFFFFFFULL) | ((uint64_t)val << 32);
    }
    
    /* Data */
    if (msi->is_64bit) {
        if (reg == PCI_MSI_DATA_64) {
            msi->data = val & 0xFFFF;
        }
        if (msi->per_vector_mask && reg == PCI_MSI_MASK_64) {
            msi->mask = val;
        }
    } else {
        if (reg == PCI_MSI_DATA_32) {
            msi->data = val & 0xFFFF;
        }
        if (msi->per_vector_mask && reg == PCI_MSI_MASK_32) {
            msi->mask = val;
        }
    }
}

/* ===========================================================================
 * MSI-X Capability
 * ===========================================================================
 */

/* MSI-X capability offsets */
#define PCI_MSIX_FLAGS          2
#define PCI_MSIX_TABLE          4
#define PCI_MSIX_PBA            8

/* MSI-X flags */
#define PCI_MSIX_FLAGS_ENABLE   0x8000
#define PCI_MSIX_FLAGS_MASKALL  0x4000
#define PCI_MSIX_FLAGS_QSIZE    0x07FF

/* MSI-X table entry */
#define PCI_MSIX_ENTRY_SIZE     16
#define PCI_MSIX_ENTRY_ADDR_LO  0
#define PCI_MSIX_ENTRY_ADDR_HI  4
#define PCI_MSIX_ENTRY_DATA     8
#define PCI_MSIX_ENTRY_CTRL     12
#define PCI_MSIX_ENTRY_CTRL_MASKBIT 0x00000001

/**
 * Add MSI-X capability to device
 */
int pci_add_msix_capability(pci_device_t *dev, int table_size,
                            int table_bar, uint32_t table_offset,
                            int pba_bar, uint32_t pba_offset)
{
    uint8_t offset;
    pci_msix_t *msix;
    
    if (!dev || table_size < 1 || table_size > 2048) {
        return -EINVAL;
    }
    
    if (table_bar < 0 || table_bar >= 6 || pba_bar < 0 || pba_bar >= 6) {
        return -EINVAL;
    }
    
    offset = dev->cap_offset;
    if (offset + 12 > 256) {
        return -ENOSPC;
    }
    
    /* Allocate MSI-X state */
    msix = kzalloc(sizeof(pci_msix_t), GFP_KERNEL);
    if (!msix) {
        return -ENOMEM;
    }
    
    msix->table_size = table_size;
    msix->table_bar = table_bar;
    msix->table_offset = table_offset;
    msix->pba_bar = pba_bar;
    msix->pba_offset = pba_offset;
    
    /* Allocate table */
    msix->table = kzalloc(table_size * sizeof(msix->table[0]), GFP_KERNEL);
    if (!msix->table) {
        kfree(msix);
        return -ENOMEM;
    }
    
    /* Allocate PBA (1 bit per entry, rounded to 64-bit) */
    int pba_size = (table_size + 63) / 64;
    msix->pba = kzalloc(pba_size * sizeof(uint64_t), GFP_KERNEL);
    if (!msix->pba) {
        kfree(msix->table);
        kfree(msix);
        return -ENOMEM;
    }
    
    /* Initialize table entries as masked */
    for (int i = 0; i < table_size; i++) {
        msix->table[i].control = PCI_MSIX_ENTRY_CTRL_MASKBIT;
    }
    
    dev->msix = msix;
    
    /* Write capability */
    dev->config[offset] = PCI_CAP_ID_MSIX;
    dev->config[offset + 1] = 0;
    *(uint16_t *)&dev->config[offset + PCI_MSIX_FLAGS] = table_size - 1;
    *(uint32_t *)&dev->config[offset + PCI_MSIX_TABLE] = 
        (table_offset & ~0x7) | table_bar;
    *(uint32_t *)&dev->config[offset + PCI_MSIX_PBA] = 
        (pba_offset & ~0x7) | pba_bar;
    
    /* Write masks */
    dev->wmask[offset + PCI_MSIX_FLAGS + 1] = 0xC0;  /* Enable + Function Mask */
    
    /* Update capability chain */
    if (dev->config[PCI_STATUS] & PCI_STATUS_CAP_LIST) {
        uint8_t last = dev->config[PCI_CAP_PTR];
        while (dev->config[last + 1]) {
            last = dev->config[last + 1];
        }
        dev->config[last + 1] = offset;
    } else {
        dev->config[PCI_CAP_PTR] = offset;
        dev->config[PCI_STATUS] |= PCI_STATUS_CAP_LIST;
    }
    
    dev->cap_offset = offset + 12;
    
    pr_debug("pci: Added MSI-X capability at 0x%02x (%d entries)\n",
             offset, table_size);
    
    return 0;
}

/**
 * Handle MSI-X config write
 */
void pci_msix_config_write(pci_device_t *dev, uint8_t cap_offset,
                           uint32_t offset, uint32_t val, int size)
{
    pci_msix_t *msix = dev->msix;
    uint32_t reg = offset - cap_offset;
    
    if (!msix) {
        return;
    }
    
    if (reg == PCI_MSIX_FLAGS && size >= 2) {
        bool was_enabled = msix->enabled;
        
        msix->enabled = (val & PCI_MSIX_FLAGS_ENABLE) != 0;
        msix->function_mask = (val & PCI_MSIX_FLAGS_MASKALL) != 0;
        
        if (!was_enabled && msix->enabled) {
            pr_debug("pci: MSI-X enabled\n");
        } else if (was_enabled && !msix->enabled) {
            pr_debug("pci: MSI-X disabled\n");
        }
    }
}

/**
 * Handle MSI-X table MMIO read
 */
uint64_t pci_msix_table_read(pci_device_t *dev, uint64_t offset, int size)
{
    pci_msix_t *msix = dev->msix;
    int entry, reg;
    uint64_t val = 0;
    
    if (!msix) {
        return ~0ULL;
    }
    
    offset -= msix->table_offset;
    entry = offset / PCI_MSIX_ENTRY_SIZE;
    reg = offset % PCI_MSIX_ENTRY_SIZE;
    
    if (entry >= msix->table_size) {
        return ~0ULL;
    }
    
    switch (reg) {
    case PCI_MSIX_ENTRY_ADDR_LO:
        val = msix->table[entry].address & 0xFFFFFFFF;
        break;
    case PCI_MSIX_ENTRY_ADDR_HI:
        val = msix->table[entry].address >> 32;
        break;
    case PCI_MSIX_ENTRY_DATA:
        val = msix->table[entry].data;
        break;
    case PCI_MSIX_ENTRY_CTRL:
        val = msix->table[entry].control;
        break;
    }
    
    return val;
}

/**
 * Handle MSI-X table MMIO write
 */
void pci_msix_table_write(pci_device_t *dev, uint64_t offset, 
                          uint64_t val, int size)
{
    pci_msix_t *msix = dev->msix;
    int entry, reg;
    
    if (!msix) {
        return;
    }
    
    offset -= msix->table_offset;
    entry = offset / PCI_MSIX_ENTRY_SIZE;
    reg = offset % PCI_MSIX_ENTRY_SIZE;
    
    if (entry >= msix->table_size) {
        return;
    }
    
    switch (reg) {
    case PCI_MSIX_ENTRY_ADDR_LO:
        msix->table[entry].address = (msix->table[entry].address & 
                                      0xFFFFFFFF00000000ULL) | (val & 0xFFFFFFFC);
        break;
    case PCI_MSIX_ENTRY_ADDR_HI:
        msix->table[entry].address = (msix->table[entry].address & 
                                      0x00000000FFFFFFFFULL) | ((uint64_t)val << 32);
        break;
    case PCI_MSIX_ENTRY_DATA:
        msix->table[entry].data = val;
        break;
    case PCI_MSIX_ENTRY_CTRL:
        msix->table[entry].control = val & PCI_MSIX_ENTRY_CTRL_MASKBIT;
        break;
    }
}

/* ===========================================================================
 * Power Management Capability
 * ===========================================================================
 */

#define PCI_PM_CAP              2   /* PM Capabilities */
#define PCI_PM_CTRL             4   /* PM Control/Status */
#define PCI_PM_CTRL_STATE_MASK  0x0003
#define PCI_PM_CTRL_PME_ENABLE  0x0100
#define PCI_PM_CTRL_PME_STATUS  0x8000

/**
 * Add Power Management capability
 */
int pci_add_pm_capability(pci_device_t *dev, uint16_t pm_caps)
{
    uint8_t offset = dev->cap_offset;
    
    if (offset + 8 > 256) {
        return -ENOSPC;
    }
    
    dev->config[offset] = PCI_CAP_ID_PM;
    dev->config[offset + 1] = 0;
    *(uint16_t *)&dev->config[offset + PCI_PM_CAP] = pm_caps;
    *(uint16_t *)&dev->config[offset + PCI_PM_CTRL] = 0;
    
    /* Write masks */
    *(uint16_t *)&dev->wmask[offset + PCI_PM_CTRL] = 0x0103;  /* State + PME_En */
    dev->w1cmask[offset + PCI_PM_CTRL + 1] = 0x80;  /* PME_Status is W1C */
    
    /* Update capability chain */
    if (dev->config[PCI_STATUS] & PCI_STATUS_CAP_LIST) {
        uint8_t last = dev->config[PCI_CAP_PTR];
        while (dev->config[last + 1]) {
            last = dev->config[last + 1];
        }
        dev->config[last + 1] = offset;
    } else {
        dev->config[PCI_CAP_PTR] = offset;
        dev->config[PCI_STATUS] |= PCI_STATUS_CAP_LIST;
    }
    
    dev->cap_offset = offset + 8;
    
    return 0;
}

/* ===========================================================================
 * Capability Lookup
 * ===========================================================================
 */

/**
 * Find capability by ID
 */
uint8_t pci_find_capability(pci_device_t *dev, uint8_t cap_id)
{
    uint8_t offset;
    int ttl = 48;  /* Prevent infinite loops */
    
    if (!dev || !(dev->config[PCI_STATUS] & PCI_STATUS_CAP_LIST)) {
        return 0;
    }
    
    offset = dev->config[PCI_CAP_PTR];
    
    while (offset && ttl--) {
        if (dev->config[offset] == cap_id) {
            return offset;
        }
        offset = dev->config[offset + 1];
    }
    
    return 0;
}

/**
 * Find extended capability by ID (PCIe)
 */
uint16_t pci_find_ext_capability(pci_device_t *dev, uint16_t cap_id)
{
    uint16_t offset = 0x100;
    int ttl = 480;  /* Prevent infinite loops */
    
    if (!dev) {
        return 0;
    }
    
    while (offset && ttl--) {
        uint32_t header = *(uint32_t *)&dev->config[offset];
        
        if ((header & 0xFFFF) == cap_id) {
            return offset;
        }
        
        offset = (header >> 20) & 0xFFC;
        if (offset < 0x100) {
            break;
        }
    }
    
    return 0;
}
