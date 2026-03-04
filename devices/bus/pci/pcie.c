/* ===========================================================================
 * QuantaVirt Hypervisor - PCIe (PCI Express) Support
 * File: devices/bus/pci/pcie.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * PCI Express extensions for high-performance and modern device support.
 *
 * PCIe Enhancements over PCI:
 *   - Extended configuration space (4KB vs 256 bytes)
 *   - ECAM (Enhanced Configuration Access Mechanism) - MMIO config access
 *   - Native MSI/MSI-X interrupt support
 *   - Link management and power states
 *   - Advanced Error Reporting (AER)
 *   - Access Control Services (ACS)
 *   - Address Translation Services (ATS)
 *   - SR-IOV (Single Root I/O Virtualization)
 *
 * PCIe Device Types:
 *   - Endpoint: Standard device (e.g., NIC, storage controller)
 *   - Legacy Endpoint: PCIe device with legacy features
 *   - Root Complex: Host bridge equivalent
 *   - Root Port: Connects root complex to a link
 *   - Switch Upstream Port: Connects switch to upstream link
 *   - Switch Downstream Port: Connects switch to downstream link
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/debug.h>
#include <quantavirt/pci.h>

/* ===========================================================================
 * PCIe Capability (ID 0x10)
 * ===========================================================================
 */

/* PCIe capability offsets */
#define PCI_EXP_FLAGS           2   /* Capabilities register */
#define PCI_EXP_DEVCAP          4   /* Device capabilities */
#define PCI_EXP_DEVCTL          8   /* Device control */
#define PCI_EXP_DEVSTA          10  /* Device status */
#define PCI_EXP_LNKCAP          12  /* Link capabilities */
#define PCI_EXP_LNKCTL          16  /* Link control */
#define PCI_EXP_LNKSTA          18  /* Link status */
#define PCI_EXP_SLTCAP          20  /* Slot capabilities */
#define PCI_EXP_SLTCTL          24  /* Slot control */
#define PCI_EXP_SLTSTA          26  /* Slot status */
#define PCI_EXP_RTCTL           28  /* Root control */
#define PCI_EXP_RTCAP           30  /* Root capabilities */
#define PCI_EXP_RTSTA           32  /* Root status */
#define PCI_EXP_DEVCAP2         36  /* Device capabilities 2 */
#define PCI_EXP_DEVCTL2         40  /* Device control 2 */
#define PCI_EXP_DEVSTA2         42  /* Device status 2 */
#define PCI_EXP_LNKCAP2         44  /* Link capabilities 2 */
#define PCI_EXP_LNKCTL2         48  /* Link control 2 */
#define PCI_EXP_LNKSTA2         50  /* Link status 2 */
#define PCI_EXP_SLTCAP2         52  /* Slot capabilities 2 */
#define PCI_EXP_SLTCTL2         56  /* Slot control 2 */
#define PCI_EXP_SLTSTA2         58  /* Slot status 2 */

/* PCIe flags */
#define PCI_EXP_FLAGS_VERS      0x000F  /* Capability version */
#define PCI_EXP_FLAGS_TYPE      0x00F0  /* Device/Port type */
#define PCI_EXP_FLAGS_SLOT      0x0100  /* Slot implemented */
#define PCI_EXP_FLAGS_IRQ       0x3E00  /* Interrupt message number */

/* PCIe device types */
#define PCI_EXP_TYPE_ENDPOINT   0x0     /* Express Endpoint */
#define PCI_EXP_TYPE_LEG_END    0x1     /* Legacy Endpoint */
#define PCI_EXP_TYPE_ROOT_PORT  0x4     /* Root Port */
#define PCI_EXP_TYPE_UPSTREAM   0x5     /* Upstream Port */
#define PCI_EXP_TYPE_DOWNSTREAM 0x6     /* Downstream Port */
#define PCI_EXP_TYPE_PCI_BRIDGE 0x7     /* PCIe to PCI/PCI-X Bridge */
#define PCI_EXP_TYPE_PCIE_BRIDGE 0x8    /* PCI/PCI-X to PCIe Bridge */
#define PCI_EXP_TYPE_RC_END     0x9     /* Root Complex Integrated Endpoint */
#define PCI_EXP_TYPE_RC_EC      0xA     /* Root Complex Event Collector */

/* Device capabilities */
#define PCI_EXP_DEVCAP_PAYLOAD  0x0007  /* Max payload size supported */
#define PCI_EXP_DEVCAP_PHANTOM  0x0018  /* Phantom functions supported */
#define PCI_EXP_DEVCAP_EXT_TAG  0x0020  /* Extended tags supported */
#define PCI_EXP_DEVCAP_L0S      0x01C0  /* L0s acceptable latency */
#define PCI_EXP_DEVCAP_L1       0x0E00  /* L1 acceptable latency */
#define PCI_EXP_DEVCAP_ATN_BUT  0x1000  /* Attention button present */
#define PCI_EXP_DEVCAP_ATN_IND  0x2000  /* Attention indicator present */
#define PCI_EXP_DEVCAP_PWR_IND  0x4000  /* Power indicator present */
#define PCI_EXP_DEVCAP_RBER     0x8000  /* Role-based error reporting */
#define PCI_EXP_DEVCAP_PWR_VAL  0x03FC0000  /* Slot power limit value */
#define PCI_EXP_DEVCAP_PWR_SCL  0x0C000000  /* Slot power limit scale */
#define PCI_EXP_DEVCAP_FLR      0x10000000  /* Function Level Reset */

/* Device control */
#define PCI_EXP_DEVCTL_CERE     0x0001  /* Correctable error reporting */
#define PCI_EXP_DEVCTL_NFERE    0x0002  /* Non-fatal error reporting */
#define PCI_EXP_DEVCTL_FERE     0x0004  /* Fatal error reporting */
#define PCI_EXP_DEVCTL_URRE     0x0008  /* Unsupported request reporting */
#define PCI_EXP_DEVCTL_RELAX_EN 0x0010  /* Relaxed ordering enable */
#define PCI_EXP_DEVCTL_PAYLOAD  0x00E0  /* Max payload size */
#define PCI_EXP_DEVCTL_EXT_TAG  0x0100  /* Extended tag enable */
#define PCI_EXP_DEVCTL_PHANTOM  0x0200  /* Phantom functions enable */
#define PCI_EXP_DEVCTL_AUX_PME  0x0400  /* Aux power PM enable */
#define PCI_EXP_DEVCTL_NOSNOOP  0x0800  /* No snoop enable */
#define PCI_EXP_DEVCTL_READRQ   0x7000  /* Max read request size */
#define PCI_EXP_DEVCTL_BCR_FLR  0x8000  /* Bridge config retry / FLR */

/* Device status */
#define PCI_EXP_DEVSTA_CED      0x0001  /* Correctable error detected */
#define PCI_EXP_DEVSTA_NFED     0x0002  /* Non-fatal error detected */
#define PCI_EXP_DEVSTA_FED      0x0004  /* Fatal error detected */
#define PCI_EXP_DEVSTA_URD      0x0008  /* Unsupported request detected */
#define PCI_EXP_DEVSTA_AUXPD    0x0010  /* Aux power detected */
#define PCI_EXP_DEVSTA_TRPND    0x0020  /* Transactions pending */

/* Link capabilities */
#define PCI_EXP_LNKCAP_SLS      0x0000000F  /* Supported link speeds */
#define PCI_EXP_LNKCAP_MLW      0x000003F0  /* Maximum link width */
#define PCI_EXP_LNKCAP_ASPMS    0x00000C00  /* ASPM support */
#define PCI_EXP_LNKCAP_L0SEL    0x00007000  /* L0s exit latency */
#define PCI_EXP_LNKCAP_L1EL     0x00038000  /* L1 exit latency */
#define PCI_EXP_LNKCAP_CLKPM    0x00040000  /* Clock power management */
#define PCI_EXP_LNKCAP_SDERC    0x00080000  /* Surprise down error capable */
#define PCI_EXP_LNKCAP_DLLLARC  0x00100000  /* DLL link active capable */
#define PCI_EXP_LNKCAP_LBNC     0x00200000  /* Link bandwidth notify capable */
#define PCI_EXP_LNKCAP_PN       0xFF000000  /* Port number */

/* Link speeds */
#define PCI_EXP_LNKCAP_SLS_2_5GB 0x1   /* 2.5 GT/s */
#define PCI_EXP_LNKCAP_SLS_5_0GB 0x2   /* 5.0 GT/s */
#define PCI_EXP_LNKCAP_SLS_8_0GB 0x3   /* 8.0 GT/s */
#define PCI_EXP_LNKCAP_SLS_16_0GB 0x4  /* 16.0 GT/s */
#define PCI_EXP_LNKCAP_SLS_32_0GB 0x5  /* 32.0 GT/s */
#define PCI_EXP_LNKCAP_SLS_64_0GB 0x6  /* 64.0 GT/s */

/* Link status */
#define PCI_EXP_LNKSTA_CLS      0x000F  /* Current link speed */
#define PCI_EXP_LNKSTA_NLW      0x03F0  /* Negotiated link width */
#define PCI_EXP_LNKSTA_LT       0x0800  /* Link training */
#define PCI_EXP_LNKSTA_SLC      0x1000  /* Slot clock configuration */
#define PCI_EXP_LNKSTA_DLLLA    0x2000  /* Data Link Layer Link Active */
#define PCI_EXP_LNKSTA_LBMS     0x4000  /* Link bandwidth management status */
#define PCI_EXP_LNKSTA_LABS     0x8000  /* Link autonomous bandwidth status */

/* ===========================================================================
 * PCIe Extended Capabilities
 * ===========================================================================
 */

/* Extended capability header format (at offset 0x100+) */
#define PCI_EXT_CAP_ID(header)      ((header) & 0x0000FFFF)
#define PCI_EXT_CAP_VER(header)     (((header) >> 16) & 0xF)
#define PCI_EXT_CAP_NEXT(header)    (((header) >> 20) & 0xFFC)

/* Extended capability IDs */
#define PCI_EXT_CAP_ID_ERR      0x0001  /* Advanced Error Reporting */
#define PCI_EXT_CAP_ID_VC       0x0002  /* Virtual Channel */
#define PCI_EXT_CAP_ID_DSN      0x0003  /* Device Serial Number */
#define PCI_EXT_CAP_ID_PWR      0x0004  /* Power Budgeting */
#define PCI_EXT_CAP_ID_RCLD     0x0005  /* Root Complex Link Declaration */
#define PCI_EXT_CAP_ID_RCILC    0x0006  /* Root Complex Internal Link Control */
#define PCI_EXT_CAP_ID_RCEC     0x0007  /* Root Complex Event Collector */
#define PCI_EXT_CAP_ID_MFVC     0x0008  /* Multi-Function Virtual Channel */
#define PCI_EXT_CAP_ID_VC9      0x0009  /* Virtual Channel (Rev 2) */
#define PCI_EXT_CAP_ID_RCRB     0x000A  /* Root Complex Register Block */
#define PCI_EXT_CAP_ID_VNDR     0x000B  /* Vendor-Specific */
#define PCI_EXT_CAP_ID_CAC      0x000C  /* Config Access Correlation */
#define PCI_EXT_CAP_ID_ACS      0x000D  /* Access Control Services */
#define PCI_EXT_CAP_ID_ARI      0x000E  /* Alternative Routing-ID */
#define PCI_EXT_CAP_ID_ATS      0x000F  /* Address Translation Services */
#define PCI_EXT_CAP_ID_SRIOV    0x0010  /* Single Root I/O Virtualization */
#define PCI_EXT_CAP_ID_MRIOV    0x0011  /* Multi-Root I/O Virtualization */
#define PCI_EXT_CAP_ID_MCAST    0x0012  /* Multicast */
#define PCI_EXT_CAP_ID_PRI      0x0013  /* Page Request Interface */
#define PCI_EXT_CAP_ID_REBAR    0x0015  /* Resizable BAR */
#define PCI_EXT_CAP_ID_DPA      0x0016  /* Dynamic Power Allocation */
#define PCI_EXT_CAP_ID_TPH      0x0017  /* TPH Requester */
#define PCI_EXT_CAP_ID_LTR      0x0018  /* Latency Tolerance Reporting */
#define PCI_EXT_CAP_ID_SECPCI   0x0019  /* Secondary PCI Express */
#define PCI_EXT_CAP_ID_PMUX     0x001A  /* Protocol Multiplexing */
#define PCI_EXT_CAP_ID_PASID    0x001B  /* Process Address Space ID */
#define PCI_EXT_CAP_ID_L1SS     0x001E  /* L1 PM Substates */
#define PCI_EXT_CAP_ID_PTM      0x001F  /* Precision Time Measurement */
#define PCI_EXT_CAP_ID_DLF      0x0025  /* Data Link Feature */
#define PCI_EXT_CAP_ID_PL_16GT  0x0026  /* Physical Layer 16.0 GT/s */
#define PCI_EXT_CAP_ID_DOE      0x002E  /* Data Object Exchange */

/* ===========================================================================
 * PCIe State
 * ===========================================================================
 */

typedef struct pcie_state {
    /* Device type */
    uint8_t         device_type;
    uint8_t         cap_version;
    
    /* Link state */
    uint8_t         max_link_speed;     /* Maximum supported speed */
    uint8_t         max_link_width;     /* Maximum supported width */
    uint8_t         current_speed;      /* Current negotiated speed */
    uint8_t         current_width;      /* Current negotiated width */
    bool            link_active;
    
    /* Payload settings */
    uint16_t        max_payload_size;   /* 128, 256, 512, 1024, 2048, 4096 */
    uint16_t        max_read_request;
    
    /* Power management */
    bool            aspm_l0s;
    bool            aspm_l1;
    
    /* Error state */
    bool            correctable_error;
    bool            nonfatal_error;
    bool            fatal_error;
    
    /* FLR support */
    bool            flr_capable;
    
    /* Extended capabilities list head */
    uint16_t        ext_cap_offset;
    
} pcie_state_t;

/* ===========================================================================
 * PCIe Capability Management
 * ===========================================================================
 */

/**
 * Add PCIe capability to a device
 *
 * @param dev           PCI device
 * @param device_type   PCIe device type (endpoint, root port, etc.)
 * @param port_num      Port number (for root ports and switches)
 * @param max_speed     Maximum link speed
 * @param max_width     Maximum link width
 * @return              0 on success, negative on error
 */
int pcie_add_capability(pci_device_t *dev, uint8_t device_type,
                        uint8_t port_num, uint8_t max_speed, uint8_t max_width)
{
    uint8_t offset;
    pcie_state_t *pcie;
    uint16_t flags;
    uint32_t devcap, lnkcap;
    int cap_size;
    
    if (!dev) {
        return -EINVAL;
    }
    
    /* Determine capability size based on device type */
    switch (device_type) {
    case PCI_EXP_TYPE_ENDPOINT:
    case PCI_EXP_TYPE_LEG_END:
    case PCI_EXP_TYPE_RC_END:
        cap_size = 44;  /* No slot registers */
        break;
    case PCI_EXP_TYPE_ROOT_PORT:
    case PCI_EXP_TYPE_DOWNSTREAM:
        cap_size = 60;  /* Full capability with slot and root */
        break;
    default:
        cap_size = 44;
        break;
    }
    
    offset = dev->cap_offset;
    if (offset + cap_size > 256) {
        return -ENOSPC;
    }
    
    /* Allocate PCIe state */
    pcie = kzalloc(sizeof(pcie_state_t), GFP_KERNEL);
    if (!pcie) {
        return -ENOMEM;
    }
    
    pcie->device_type = device_type;
    pcie->cap_version = 2;  /* PCIe 2.0+ capability version */
    pcie->max_link_speed = max_speed;
    pcie->max_link_width = max_width;
    pcie->current_speed = max_speed;
    pcie->current_width = max_width;
    pcie->link_active = true;
    pcie->max_payload_size = 128;
    pcie->max_read_request = 512;
    pcie->flr_capable = true;
    
    /* Build capability flags */
    flags = (pcie->cap_version & 0xF) |
            ((device_type & 0xF) << 4);
    if (device_type == PCI_EXP_TYPE_ROOT_PORT ||
        device_type == PCI_EXP_TYPE_DOWNSTREAM) {
        flags |= PCI_EXP_FLAGS_SLOT;  /* Slot implemented */
    }
    
    /* Build device capabilities */
    devcap = 0x00000001;  /* 128-byte max payload */
    devcap |= PCI_EXP_DEVCAP_RBER;  /* Role-based error reporting */
    if (pcie->flr_capable) {
        devcap |= PCI_EXP_DEVCAP_FLR;
    }
    
    /* Build link capabilities */
    lnkcap = (max_speed & 0xF) |
             ((max_width & 0x3F) << 4) |
             ((uint32_t)port_num << 24);
    lnkcap |= PCI_EXP_LNKCAP_DLLLARC;  /* DLL Link Active reporting */
    
    /* Write capability */
    dev->config[offset] = PCI_CAP_ID_EXP;
    dev->config[offset + 1] = 0;  /* Next capability */
    *(uint16_t *)&dev->config[offset + PCI_EXP_FLAGS] = flags;
    *(uint32_t *)&dev->config[offset + PCI_EXP_DEVCAP] = devcap;
    *(uint16_t *)&dev->config[offset + PCI_EXP_DEVCTL] = 0;
    *(uint16_t *)&dev->config[offset + PCI_EXP_DEVSTA] = 0;
    *(uint32_t *)&dev->config[offset + PCI_EXP_LNKCAP] = lnkcap;
    *(uint16_t *)&dev->config[offset + PCI_EXP_LNKCTL] = 0;
    
    /* Link status shows current negotiated values */
    uint16_t lnksta = (pcie->current_speed & 0xF) |
                      ((pcie->current_width & 0x3F) << 4) |
                      PCI_EXP_LNKSTA_DLLLA;  /* Link active */
    *(uint16_t *)&dev->config[offset + PCI_EXP_LNKSTA] = lnksta;
    
    /* Set write masks */
    *(uint16_t *)&dev->wmask[offset + PCI_EXP_DEVCTL] = 0xFFFF;
    *(uint16_t *)&dev->w1cmask[offset + PCI_EXP_DEVSTA] = 0x000F;
    *(uint16_t *)&dev->wmask[offset + PCI_EXP_LNKCTL] = 0x0003;  /* ASPM control */
    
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
    
    /* Store PCIe state reference */
    /* TODO: Add to device structure */
    
    dev->cap_offset = offset + cap_size;
    
    pr_debug("pcie: Added PCIe capability at 0x%02x (type=%d, x%d @ %s)\n",
             offset, device_type, max_width,
             max_speed == 1 ? "2.5GT/s" :
             max_speed == 2 ? "5GT/s" :
             max_speed == 3 ? "8GT/s" :
             max_speed == 4 ? "16GT/s" : "unknown");
    
    kfree(pcie);  /* TODO: Store instead of freeing */
    
    return 0;
}

/* ===========================================================================
 * Extended Configuration Space (ECAM)
 * ===========================================================================
 */

/**
 * Calculate ECAM address for a device
 *
 * ECAM maps configuration space as MMIO:
 * Address = ECAM_base + (bus << 20) + (device << 15) + (function << 12) + offset
 *
 * @param ecam_base     Base address of ECAM region
 * @param bus           Bus number
 * @param devfn         Device and function
 * @param offset        Register offset (0-4095)
 * @return              MMIO address
 */
uint64_t pcie_ecam_address(uint64_t ecam_base, uint8_t bus, 
                           uint8_t devfn, uint16_t offset)
{
    return ecam_base + 
           ((uint64_t)bus << 20) +
           ((uint64_t)(devfn >> 3) << 15) +
           ((uint64_t)(devfn & 0x7) << 12) +
           offset;
}

/**
 * Decode ECAM MMIO address
 *
 * @param ecam_base     Base address of ECAM region
 * @param address       MMIO address to decode
 * @param bus           Output: bus number
 * @param devfn         Output: device/function
 * @param offset        Output: register offset
 * @return              true if valid ECAM address
 */
bool pcie_ecam_decode(uint64_t ecam_base, uint64_t ecam_size,
                      uint64_t address, uint8_t *bus, 
                      uint8_t *devfn, uint16_t *offset)
{
    uint64_t rel;
    
    if (address < ecam_base || address >= ecam_base + ecam_size) {
        return false;
    }
    
    rel = address - ecam_base;
    
    *bus = (rel >> 20) & 0xFF;
    *devfn = ((rel >> 15) & 0x1F) << 3 | ((rel >> 12) & 0x7);
    *offset = rel & 0xFFF;
    
    return true;
}

/**
 * Handle ECAM MMIO read
 */
uint32_t pcie_ecam_read(pci_host_t *host, uint64_t address, int size)
{
    uint8_t bus, devfn;
    uint16_t offset;
    pci_device_t *dev;
    
    if (!host || !host->ecam_enabled) {
        return 0xFFFFFFFF;
    }
    
    if (!pcie_ecam_decode(host->ecam_base, host->ecam_size,
                          address, &bus, &devfn, &offset)) {
        return 0xFFFFFFFF;
    }
    
    /* Find device */
    /* TODO: Support multiple buses */
    if (bus != 0 || !host->root_bus) {
        return 0xFFFFFFFF;
    }
    
    dev = host->root_bus->devices[devfn];
    if (!dev) {
        return 0xFFFFFFFF;
    }
    
    /* Extended config space access */
    if (offset >= 256 && offset < 4096) {
        /* Read from extended config space */
        switch (size) {
        case 1: return dev->config[offset];
        case 2: return *(uint16_t *)&dev->config[offset];
        case 4: return *(uint32_t *)&dev->config[offset];
        }
    }
    
    /* Standard config space - use normal path */
    return pci_config_read_internal(dev, offset, size);
}

/**
 * Handle ECAM MMIO write
 */
void pcie_ecam_write(pci_host_t *host, uint64_t address, 
                     uint32_t val, int size)
{
    uint8_t bus, devfn;
    uint16_t offset;
    pci_device_t *dev;
    
    if (!host || !host->ecam_enabled) {
        return;
    }
    
    if (!pcie_ecam_decode(host->ecam_base, host->ecam_size,
                          address, &bus, &devfn, &offset)) {
        return;
    }
    
    /* Find device */
    if (bus != 0 || !host->root_bus) {
        return;
    }
    
    dev = host->root_bus->devices[devfn];
    if (!dev) {
        return;
    }
    
    /* Extended config space access */
    if (offset >= 256 && offset < 4096) {
        /* Write to extended config space with masks */
        uint32_t old_val, new_val, wmask, w1cmask;
        
        switch (size) {
        case 1:
            old_val = dev->config[offset];
            wmask = dev->wmask[offset];
            w1cmask = dev->w1cmask[offset];
            new_val = (old_val & ~wmask) | (val & wmask);
            new_val &= ~(val & w1cmask);
            dev->config[offset] = new_val;
            break;
        case 2:
            old_val = *(uint16_t *)&dev->config[offset];
            wmask = *(uint16_t *)&dev->wmask[offset];
            w1cmask = *(uint16_t *)&dev->w1cmask[offset];
            new_val = (old_val & ~wmask) | (val & wmask);
            new_val &= ~(val & w1cmask);
            *(uint16_t *)&dev->config[offset] = new_val;
            break;
        case 4:
            old_val = *(uint32_t *)&dev->config[offset];
            wmask = *(uint32_t *)&dev->wmask[offset];
            w1cmask = *(uint32_t *)&dev->w1cmask[offset];
            new_val = (old_val & ~wmask) | (val & wmask);
            new_val &= ~(val & w1cmask);
            *(uint32_t *)&dev->config[offset] = new_val;
            break;
        }
        return;
    }
    
    /* Standard config space */
    pci_config_write_internal(dev, offset, val, size);
}

/* ===========================================================================
 * Advanced Error Reporting (AER)
 * ===========================================================================
 */

/* AER extended capability offsets */
#define PCI_ERR_UNCOR_STATUS    4       /* Uncorrectable error status */
#define PCI_ERR_UNCOR_MASK      8       /* Uncorrectable error mask */
#define PCI_ERR_UNCOR_SEVER     12      /* Uncorrectable error severity */
#define PCI_ERR_COR_STATUS      16      /* Correctable error status */
#define PCI_ERR_COR_MASK        20      /* Correctable error mask */
#define PCI_ERR_CAP             24      /* AER capabilities */
#define PCI_ERR_HEADER_LOG      28      /* Header log (4 DWORDs) */
#define PCI_ERR_ROOT_COMMAND    44      /* Root error command */
#define PCI_ERR_ROOT_STATUS     48      /* Root error status */
#define PCI_ERR_ROOT_ERR_SRC    52      /* Error source ID */

/**
 * Add AER extended capability
 */
int pcie_add_aer_capability(pci_device_t *dev)
{
    uint16_t offset = 0x100;  /* First extended capability */
    uint32_t header;
    
    if (!dev) {
        return -EINVAL;
    }
    
    /* Build header: ID=0x0001, Version=2, Next=0 */
    header = PCI_EXT_CAP_ID_ERR | (2 << 16) | (0 << 20);
    
    *(uint32_t *)&dev->config[offset] = header;
    
    /* Initialize AER registers */
    *(uint32_t *)&dev->config[offset + PCI_ERR_UNCOR_STATUS] = 0;
    *(uint32_t *)&dev->config[offset + PCI_ERR_UNCOR_MASK] = 0;
    *(uint32_t *)&dev->config[offset + PCI_ERR_UNCOR_SEVER] = 0x00062011;
    *(uint32_t *)&dev->config[offset + PCI_ERR_COR_STATUS] = 0;
    *(uint32_t *)&dev->config[offset + PCI_ERR_COR_MASK] = 0;
    *(uint32_t *)&dev->config[offset + PCI_ERR_CAP] = 0;
    
    /* Set write masks */
    *(uint32_t *)&dev->w1cmask[offset + PCI_ERR_UNCOR_STATUS] = 0xFFFFFFFF;
    *(uint32_t *)&dev->wmask[offset + PCI_ERR_UNCOR_MASK] = 0xFFFFFFFF;
    *(uint32_t *)&dev->wmask[offset + PCI_ERR_UNCOR_SEVER] = 0xFFFFFFFF;
    *(uint32_t *)&dev->w1cmask[offset + PCI_ERR_COR_STATUS] = 0xFFFFFFFF;
    *(uint32_t *)&dev->wmask[offset + PCI_ERR_COR_MASK] = 0xFFFFFFFF;
    
    pr_debug("pcie: Added AER capability at 0x%03x\n", offset);
    
    return 0;
}

/* ===========================================================================
 * Device Serial Number (DSN)
 * ===========================================================================
 */

/**
 * Add Device Serial Number extended capability
 */
int pcie_add_dsn_capability(pci_device_t *dev, uint64_t serial)
{
    uint16_t offset;
    uint32_t header, prev_header;
    
    if (!dev) {
        return -EINVAL;
    }
    
    /* Find end of extended capability list */
    offset = 0x100;
    while (offset && offset < 4096) {
        prev_header = *(uint32_t *)&dev->config[offset];
        if (PCI_EXT_CAP_ID(prev_header) == 0) {
            break;  /* Empty slot */
        }
        uint16_t next = PCI_EXT_CAP_NEXT(prev_header);
        if (next == 0) {
            /* Update previous to point to new cap */
            prev_header = (prev_header & 0x000FFFFF) | ((offset + 12) << 20);
            *(uint32_t *)&dev->config[offset] = prev_header;
            offset += 12;
            break;
        }
        offset = next;
    }
    
    if (offset >= 4096 - 12) {
        return -ENOSPC;
    }
    
    /* Build header: ID=0x0003, Version=1, Next=0 */
    header = PCI_EXT_CAP_ID_DSN | (1 << 16) | (0 << 20);
    
    *(uint32_t *)&dev->config[offset] = header;
    *(uint32_t *)&dev->config[offset + 4] = serial & 0xFFFFFFFF;
    *(uint32_t *)&dev->config[offset + 8] = serial >> 32;
    
    pr_debug("pcie: Added DSN capability at 0x%03x (serial=%016llx)\n",
             offset, serial);
    
    return 0;
}

/* ===========================================================================
 * Link Speed Helpers
 * ===========================================================================
 */

/**
 * Get link speed string
 */
const char *pcie_link_speed_str(uint8_t speed)
{
    switch (speed) {
    case 1: return "2.5 GT/s";
    case 2: return "5.0 GT/s";
    case 3: return "8.0 GT/s";
    case 4: return "16.0 GT/s";
    case 5: return "32.0 GT/s";
    case 6: return "64.0 GT/s";
    default: return "Unknown";
    }
}

/**
 * Get bandwidth in MB/s for a given speed and width
 */
uint32_t pcie_bandwidth_mbs(uint8_t speed, uint8_t width)
{
    uint32_t rate_mbps;
    
    /* Raw bit rate per lane */
    switch (speed) {
    case 1: rate_mbps = 2500; break;
    case 2: rate_mbps = 5000; break;
    case 3: rate_mbps = 8000; break;
    case 4: rate_mbps = 16000; break;
    case 5: rate_mbps = 32000; break;
    case 6: rate_mbps = 64000; break;
    default: return 0;
    }
    
    /* Account for encoding overhead */
    /* Gen1/2: 8b/10b (80% efficiency) */
    /* Gen3+: 128b/130b (~98.5% efficiency) */
    if (speed <= 2) {
        rate_mbps = rate_mbps * 8 / 10;
    } else {
        rate_mbps = rate_mbps * 128 / 130;
    }
    
    /* Total bandwidth = rate * width / 8 (bits to bytes) */
    return (rate_mbps * width) / 8;
}
