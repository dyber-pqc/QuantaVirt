/* ===========================================================================
 * QuantaVirt Hypervisor - PCI Bus API
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Public API for PCI/PCIe device emulation, configuration space access,
 * and bus topology management.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_PCI_H
#define QUANTAVIRT_PCI_H

#include <quantavirt/types.h>

/* ===========================================================================
 * PCI Configuration Space Registers
 * ===========================================================================
 */

#define PCI_VENDOR_ID           0x00
#define PCI_DEVICE_ID           0x02
#define PCI_COMMAND             0x04
#define PCI_STATUS              0x06
#define PCI_REVISION_ID         0x08
#define PCI_PROG_IF             0x09
#define PCI_SUBCLASS            0x0A
#define PCI_CLASS               0x0B
#define PCI_CACHE_LINE_SIZE     0x0C
#define PCI_LATENCY_TIMER       0x0D
#define PCI_HEADER_TYPE         0x0E
#define PCI_BIST                0x0F
#define PCI_BAR0                0x10
#define PCI_BAR1                0x14
#define PCI_BAR2                0x18
#define PCI_BAR3                0x1C
#define PCI_BAR4                0x20
#define PCI_BAR5                0x24
#define PCI_CARDBUS_CIS         0x28
#define PCI_SUBSYSTEM_VENDOR_ID 0x2C
#define PCI_SUBSYSTEM_ID        0x2E
#define PCI_ROM_ADDRESS         0x30
#define PCI_CAP_PTR             0x34
#define PCI_INTERRUPT_LINE      0x3C
#define PCI_INTERRUPT_PIN       0x3D
#define PCI_MIN_GNT             0x3E
#define PCI_MAX_LAT             0x3F

/* PCI command register bits */
#define PCI_CMD_IO_SPACE        (1 << 0)
#define PCI_CMD_MEM_SPACE       (1 << 1)
#define PCI_CMD_BUS_MASTER      (1 << 2)
#define PCI_CMD_SPECIAL_CYCLES  (1 << 3)
#define PCI_CMD_MWI_ENABLE      (1 << 4)
#define PCI_CMD_VGA_PALETTE     (1 << 5)
#define PCI_CMD_PARITY_ERROR    (1 << 6)
#define PCI_CMD_SERR_ENABLE     (1 << 8)
#define PCI_CMD_FAST_B2B        (1 << 9)
#define PCI_CMD_INT_DISABLE     (1 << 10)

/* PCI status register bits */
#define PCI_STATUS_INT_STATUS   (1 << 3)
#define PCI_STATUS_CAP_LIST     (1 << 4)
#define PCI_STATUS_66MHZ        (1 << 5)
#define PCI_STATUS_FAST_B2B     (1 << 7)
#define PCI_STATUS_PARITY_ERROR (1 << 8)
#define PCI_STATUS_DEVSEL_MASK  (3 << 9)
#define PCI_STATUS_SIG_TARGET   (1 << 11)
#define PCI_STATUS_RCV_TARGET   (1 << 12)
#define PCI_STATUS_RCV_MASTER   (1 << 13)
#define PCI_STATUS_SIG_SYSTEM   (1 << 14)
#define PCI_STATUS_PARITY_DETECT (1 << 15)

/* Header types */
#define PCI_HEADER_TYPE_NORMAL  0x00
#define PCI_HEADER_TYPE_BRIDGE  0x01
#define PCI_HEADER_TYPE_CARDBUS 0x02
#define PCI_HEADER_TYPE_MULTI   0x80

/* BAR type bits */
#define PCI_BAR_TYPE_MASK       0x01
#define PCI_BAR_TYPE_MEM        0x00
#define PCI_BAR_TYPE_IO         0x01
#define PCI_BAR_MEM_TYPE_MASK   0x06
#define PCI_BAR_MEM_TYPE_32     0x00
#define PCI_BAR_MEM_TYPE_1M     0x02
#define PCI_BAR_MEM_TYPE_64     0x04
#define PCI_BAR_MEM_PREFETCH    0x08

/* BAR address masks */
#define PCI_BAR_MEM_ADDR_MASK   0xFFFFFFF0
#define PCI_BAR_IO_ADDR_MASK    0xFFFFFFFC

/* Limits */
#define PCI_MAX_BUS             256
#define PCI_MAX_DEVICES         32
#define PCI_MAX_FUNCTIONS       8
#define PCI_MAX_BARS            6
#define PCI_CONFIG_SPACE_SIZE   256
#define PCIE_CONFIG_SPACE_SIZE  4096

/* Special vendor/device IDs */
#define PCI_VENDOR_INVALID      0xFFFF
#define PCI_DEVICE_INVALID      0xFFFF

/* PCI Capability IDs */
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
#define PCI_CAP_ID_EXP          0x10    /* PCI Express */
#define PCI_CAP_ID_MSIX         0x11    /* MSI-X */
#define PCI_CAP_ID_AF           0x13    /* Advanced Features */

/* ===========================================================================
 * PCI Device ID (for driver registration tables)
 * ===========================================================================
 */

typedef struct pci_device_id {
    uint16_t        vendor_id;
    uint16_t        device_id;
    uint32_t        class_code;
    uint16_t        subsystem_vendor;
    uint16_t        subsystem_id;
    uint8_t         revision;
    uint8_t         reserved[3];
} pci_device_id_t;

/* ===========================================================================
 * Forward Declarations
 * ===========================================================================
 */

struct pci_device;
struct pci_bus;
struct vm;

/* ===========================================================================
 * PCI Device Structures
 * ===========================================================================
 */

/* PCI BAR (Base Address Register) */
typedef struct pci_bar {
    uint64_t        base;           /* Current base address */
    uint64_t        size;           /* Size in bytes (power of 2) */
    uint32_t        type;           /* BAR type flags */
    bool            is_64bit;       /* Part of 64-bit BAR pair */
    bool            enabled;        /* Mapped and active */
} pci_bar_t;

/* PCI device operations vtable */
typedef struct pci_device_ops {
    /* Configuration space access */
    uint32_t (*config_read)(struct pci_device *dev, uint32_t offset, int size);
    void (*config_write)(struct pci_device *dev, uint32_t offset, uint32_t val, int size);

    /* BAR access */
    uint64_t (*bar_read)(struct pci_device *dev, int bar, uint64_t offset, int size);
    void (*bar_write)(struct pci_device *dev, int bar, uint64_t offset, uint64_t val, int size);

    /* Lifecycle */
    int (*init)(struct pci_device *dev);
    void (*reset)(struct pci_device *dev);
    void (*destroy)(struct pci_device *dev);

    /* Power management */
    int (*suspend)(struct pci_device *dev);
    int (*resume)(struct pci_device *dev);

    /* State save/restore */
    int (*save_state)(struct pci_device *dev, void *buf, size_t size);
    int (*load_state)(struct pci_device *dev, const void *buf, size_t size);

} pci_device_ops_t;

/* PCI capability */
typedef struct pci_capability {
    uint8_t         id;             /* Capability ID */
    uint8_t         offset;         /* Offset in config space */
    uint8_t         size;           /* Size of capability */
    void            *data;          /* Capability-specific data */
    struct pci_capability *next;
} pci_capability_t;

/* MSI configuration */
typedef struct pci_msi {
    bool            enabled;
    bool            is_64bit;
    bool            per_vector_mask;
    uint8_t         num_vectors;    /* Number of vectors (1, 2, 4, 8, 16, 32) */
    uint64_t        address;        /* Message address */
    uint32_t        data;           /* Message data */
    uint32_t        mask;           /* Mask bits */
    uint32_t        pending;        /* Pending bits */
} pci_msi_t;

/* MSI-X configuration */
typedef struct pci_msix {
    bool            enabled;
    bool            function_mask;
    uint16_t        table_size;     /* Number of entries */
    uint32_t        table_bar;      /* BAR containing table */
    uint32_t        table_offset;   /* Offset in BAR */
    uint32_t        pba_bar;        /* BAR containing PBA */
    uint32_t        pba_offset;     /* Offset in BAR */
    struct {
        uint64_t    address;
        uint32_t    data;
        uint32_t    control;
    } *table;                       /* MSI-X table entries */
    uint64_t        *pba;           /* Pending Bit Array */
} pci_msix_t;

/* PCI device */
typedef struct pci_device {
    /* Location on bus */
    struct pci_bus  *bus;
    uint8_t         devfn;          /* Device (5 bits) + function (3 bits) */

    /* Identification */
    const char      *name;
    uint16_t        vendor_id;
    uint16_t        device_id;
    uint16_t        subsys_vendor;
    uint16_t        subsys_id;
    uint8_t         revision;
    uint8_t         class_code;
    uint8_t         subclass;
    uint8_t         prog_if;
    uint8_t         header_type;

    /* Configuration space. 8-byte aligned: device code accesses these as
     * uint16_t/uint32_t arrays (config dwords, BAR masks), which was
     * misaligned UB after the preceding uint8_t fields (UBSan, fuzz CI). */
    uint8_t         config[PCIE_CONFIG_SPACE_SIZE] __attribute__((aligned(8)));
    uint8_t         wmask[PCIE_CONFIG_SPACE_SIZE] __attribute__((aligned(8)));  /* Write mask */
    uint8_t         w1cmask[PCIE_CONFIG_SPACE_SIZE] __attribute__((aligned(8))); /* Write-1-to-clear mask */

    /* BARs */
    pci_bar_t       bars[PCI_MAX_BARS];
    uint32_t        rom_address;
    uint32_t        rom_size;

    /* Interrupts */
    uint8_t         irq_pin;        /* INTx pin (1-4, 0=none) */
    uint8_t         irq_line;       /* IRQ line */
    bool            irq_active;     /* INTx asserted */
    pci_msi_t       *msi;           /* MSI config (if supported) */
    pci_msix_t      *msix;          /* MSI-X config (if supported) */

    /* Capabilities */
    pci_capability_t *capabilities;
    uint8_t         cap_offset;     /* Next free capability offset */

    /* Operations */
    const pci_device_ops_t *ops;

    /* Device-specific data */
    void            *priv;

    /* State */
    bool            enabled;
    uint16_t        command;        /* Cached command register */

    /* Passthrough (if physical device) */
    bool            is_passthrough;
    int             host_domain;
    int             host_bus;
    int             host_slot;
    int             host_func;

    /* List linkage */
    struct pci_device *next;

} pci_device_t;

/* ===========================================================================
 * PCI Bus Structure
 * ===========================================================================
 */

typedef struct pci_bus {
    /* Parent */
    struct vm       *vm;
    struct pci_bus  *parent;        /* Parent bus (NULL for root) */

    /* Bus number */
    uint8_t         bus_num;

    /* Secondary/subordinate (for bridges) */
    uint8_t         secondary;
    uint8_t         subordinate;

    /* Devices on this bus */
    pci_device_t    *devices[PCI_MAX_DEVICES * PCI_MAX_FUNCTIONS];
    uint32_t        device_count;

    /* Child buses */
    struct pci_bus  *children;
    struct pci_bus  *next_sibling;

    /* I/O and memory windows */
    uint64_t        io_base;
    uint64_t        io_limit;
    uint64_t        mem_base;
    uint64_t        mem_limit;
    uint64_t        prefetch_base;
    uint64_t        prefetch_limit;

    /* Configuration address (for root bus) */
    uint32_t        config_address;

    /* Statistics */
    uint64_t        config_reads;
    uint64_t        config_writes;

} pci_bus_t;

/* ===========================================================================
 * PCI Host Bridge
 * ===========================================================================
 */

typedef struct pci_host {
    /* Root bus */
    pci_bus_t       *root_bus;

    /* Parent VM */
    struct vm       *vm;

    /* ECAM base (for PCIe MMCONFIG) */
    uint64_t        ecam_base;
    uint64_t        ecam_size;
    bool            ecam_enabled;

    /* Resource allocation */
    uint64_t        io_base;        /* I/O space base */
    uint64_t        io_size;        /* I/O space size */
    uint64_t        mem32_base;     /* 32-bit MMIO base */
    uint64_t        mem32_size;     /* 32-bit MMIO size */
    uint64_t        mem64_base;     /* 64-bit MMIO base */
    uint64_t        mem64_size;     /* 64-bit MMIO size */

    /* Interrupt routing */
    void            *irq_router;    /* Platform IRQ router */
    void (*route_irq)(void *router, pci_device_t *dev, int pin, int *irq);

    /* MSI delivery */
    void (*deliver_msi)(struct vm *vm, uint64_t address, uint32_t data);

} pci_host_t;

/* ===========================================================================
 * PCI Subsystem API - Host Bridge
 * ===========================================================================
 */

pci_host_t    *pci_host_create(struct vm *vm);
void           pci_host_destroy(pci_host_t *host);
void           pci_host_reset(pci_host_t *host);

/* ===========================================================================
 * PCI Subsystem API - Bus Management
 * ===========================================================================
 */

pci_bus_t     *pci_bus_create(pci_host_t *host, pci_bus_t *parent, uint8_t bus_num);
void           pci_bus_destroy(pci_bus_t *bus);
void           pci_bus_reset(pci_bus_t *bus);
pci_device_t  *pci_bus_find_device(pci_bus_t *bus, uint8_t devfn);
void           pci_bus_dump(pci_bus_t *bus);

/* ===========================================================================
 * PCI Subsystem API - Device Management
 * ===========================================================================
 */

pci_device_t  *pci_device_alloc(const char *name, uint16_t vendor_id,
                                uint16_t device_id, uint8_t class_code,
                                uint8_t subclass, const pci_device_ops_t *ops);
void           pci_device_free(pci_device_t *dev);
void           pci_device_init_config(pci_device_t *dev);
int            pci_device_register(pci_bus_t *bus, pci_device_t *dev,
                                   int slot, int func);
void           pci_device_unregister(pci_device_t *dev);
void           pci_device_reset(pci_device_t *dev);
void           pci_device_destroy(pci_device_t *dev);
void           pci_device_dump(pci_device_t *dev);

/* ===========================================================================
 * PCI Subsystem API - BAR Management
 * ===========================================================================
 */

int            pci_bar_setup_mem(pci_device_t *dev, int bar, uint64_t size,
                                bool is_64bit, bool prefetchable);
int            pci_bar_setup_io(pci_device_t *dev, int bar, uint32_t size);
int            pci_bar_setup_rom(pci_device_t *dev, uint32_t size);
void           pci_bar_update(pci_device_t *dev, int bar);
void           pci_rom_bar_update(pci_device_t *dev);
void           pci_bar_dump(pci_device_t *dev);

/* ===========================================================================
 * PCI Subsystem API - Configuration Space Access
 * ===========================================================================
 */

uint32_t       pci_config_address_read(pci_host_t *host);
void           pci_config_address_write(pci_host_t *host, uint32_t val);
uint32_t       pci_config_data_read(pci_host_t *host, int offset, int size);
void           pci_config_data_write(pci_host_t *host, int offset,
                                     uint32_t val, int size);
uint32_t       pci_pio_read(pci_host_t *host, uint16_t port, int size);
void           pci_pio_write(pci_host_t *host, uint16_t port,
                             uint32_t val, int size);

/* PIO callback wrappers for PCI config space (used by device_model.c) */
uint32_t       pci_config_read(void *opaque, uint16_t offset, int size);
void           pci_config_write(void *opaque, uint16_t offset, uint32_t val, int size);

/* Internal config space read/write (used by pcie.c ECAM) */
uint32_t       pci_config_read_internal(pci_device_t *dev, uint32_t offset, int size);
void           pci_config_write_internal(pci_device_t *dev, uint32_t offset,
                                         uint32_t val, int size);

/* ===========================================================================
 * PCI Subsystem API - Interrupt Management
 * ===========================================================================
 */

void           pci_irq_assert(pci_device_t *dev);
void           pci_irq_deassert(pci_device_t *dev);
int            pci_msi_deliver(pci_device_t *dev, int vector);
int            pci_msix_deliver(pci_device_t *dev, int vector);

/* ===========================================================================
 * PCI Subsystem API - Capability Management
 * ===========================================================================
 */

int            pci_add_msi_capability(pci_device_t *dev, bool support_64bit,
                                      bool support_mask, int num_vectors);
void           pci_msi_config_write(pci_device_t *dev, uint8_t cap_offset,
                                    uint32_t offset, uint32_t val, int size);
int            pci_add_msix_capability(pci_device_t *dev, int table_size,
                                       int table_bar, uint32_t table_offset,
                                       int pba_bar, uint32_t pba_offset);
void           pci_msix_config_write(pci_device_t *dev, uint8_t cap_offset,
                                     uint32_t offset, uint32_t val, int size);
void           pci_msix_table_write(pci_device_t *dev, uint64_t offset,
                                    uint64_t val, int size);
int            pci_add_pm_capability(pci_device_t *dev, uint16_t pm_caps);

/* ===========================================================================
 * PCI Subsystem API - Bridge Support
 * ===========================================================================
 */

pci_device_t  *pci_bridge_create(const char *name, uint16_t vendor_id,
                                  uint16_t device_id);
void           pci_bridge_init_config(pci_device_t *dev);
void           pci_bridge_set_secondary(pci_device_t *dev, pci_bus_t *secondary);
bool           pci_bridge_route_io(pci_device_t *dev, uint32_t address);
bool           pci_bridge_route_mem(pci_device_t *dev, uint64_t address);
bool           pci_bridge_route_config(pci_device_t *dev, uint8_t bus);
void           pci_bridge_dump(pci_device_t *dev);

/* ===========================================================================
 * PCI Subsystem API - Debug
 * ===========================================================================
 */

const char    *pci_class_name(uint8_t class_code);

#endif /* QUANTAVIRT_PCI_H */
