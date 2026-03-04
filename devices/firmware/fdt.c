/* ===========================================================================
 * QuantaVirt Hypervisor - Flattened Device Tree Builder
 * File: devices/firmware/fdt.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Constructs Flattened Device Tree (FDT) blobs for ARM/ARM64 guests.
 *
 * Device Tree Overview:
 *   - Standard firmware interface for ARM platforms
 *   - Describes hardware topology to the kernel
 *   - Binary format (DTB) derived from textual DTS
 *   - Passed to kernel at boot via register or memory
 *
 * FDT Structure:
 *   - Header: Magic, version, offsets, sizes
 *   - Memory Reservation Block: Reserved memory regions
 *   - Structure Block: Node/property tree
 *   - Strings Block: Property name strings
 *
 * Standard Nodes:
 *   /chosen: Boot arguments, initrd, stdout-path
 *   /memory: RAM regions
 *   /cpus: CPU topology
 *   /intc: Interrupt controller (GIC)
 *   /timer: ARM architected timer
 *   /pci: PCI host bridge
 *   /virtio@...: VirtIO devices
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/debug.h>

#include <alloca.h>

/* ===========================================================================
 * FDT Constants
 * ===========================================================================
 */

/* FDT header magic */
#define FDT_MAGIC               0xD00DFEED
#define FDT_VERSION             17
#define FDT_LAST_COMP_VERSION   16

/* FDT tokens */
#define FDT_BEGIN_NODE          0x00000001
#define FDT_END_NODE            0x00000002
#define FDT_PROP                0x00000003
#define FDT_NOP                 0x00000004
#define FDT_END                 0x00000009

/* Standard property names */
#define FDT_PROP_COMPATIBLE         "compatible"
#define FDT_PROP_MODEL              "model"
#define FDT_PROP_PHANDLE            "phandle"
#define FDT_PROP_STATUS             "status"
#define FDT_PROP_REG                "reg"
#define FDT_PROP_RANGES             "ranges"
#define FDT_PROP_DMA_RANGES         "dma-ranges"
#define FDT_PROP_ADDR_CELLS         "#address-cells"
#define FDT_PROP_SIZE_CELLS         "#size-cells"
#define FDT_PROP_INT_CELLS          "#interrupt-cells"
#define FDT_PROP_CLOCK_CELLS        "#clock-cells"
#define FDT_PROP_INTERRUPTS         "interrupts"
#define FDT_PROP_INT_PARENT         "interrupt-parent"
#define FDT_PROP_INT_CONTROLLER     "interrupt-controller"
#define FDT_PROP_CLOCKS             "clocks"
#define FDT_PROP_CLOCK_NAMES        "clock-names"
#define FDT_PROP_DEVICE_TYPE        "device_type"

/* GIC interrupt types */
#define GIC_SPI                 0   /* Shared Peripheral Interrupt */
#define GIC_PPI                 1   /* Private Peripheral Interrupt */

/* GIC interrupt flags */
#define IRQ_TYPE_EDGE_RISING    1
#define IRQ_TYPE_EDGE_FALLING   2
#define IRQ_TYPE_LEVEL_HIGH     4
#define IRQ_TYPE_LEVEL_LOW      8

/* Default addresses (virt machine layout) */
#define VIRT_GIC_DIST_BASE      0x08000000ULL
#define VIRT_GIC_CPU_BASE       0x08010000ULL
#define VIRT_GIC_REDIST_BASE    0x080A0000ULL
#define VIRT_UART_BASE          0x09000000ULL
#define VIRT_RTC_BASE           0x09010000ULL
#define VIRT_VIRTIO_BASE        0x0A000000ULL
#define VIRT_PCIE_ECAM_BASE     0x10000000ULL
#define VIRT_PCIE_MMIO_BASE     0x10000000ULL
#define VIRT_PCIE_PIO_BASE      0x3EFF0000ULL
#define VIRT_DRAM_BASE          0x40000000ULL

/* ===========================================================================
 * FDT Header
 * ===========================================================================
 */

typedef struct fdt_header {
    uint32_t    magic;
    uint32_t    totalsize;
    uint32_t    off_dt_struct;
    uint32_t    off_dt_strings;
    uint32_t    off_mem_rsvmap;
    uint32_t    version;
    uint32_t    last_comp_version;
    uint32_t    boot_cpuid_phys;
    uint32_t    size_dt_strings;
    uint32_t    size_dt_struct;
} __attribute__((packed)) fdt_header_t;

/* Memory reservation entry */
typedef struct fdt_reserve_entry {
    uint64_t    address;
    uint64_t    size;
} __attribute__((packed)) fdt_reserve_entry_t;

/* ===========================================================================
 * FDT Builder Context
 * ===========================================================================
 */

typedef struct fdt_builder {
    /* Output buffer */
    uint8_t         *buffer;
    size_t          buffer_size;
    
    /* Block pointers */
    uint8_t         *struct_start;
    uint8_t         *struct_ptr;
    uint8_t         *strings_start;
    uint8_t         *strings_ptr;
    fdt_reserve_entry_t *resv_start;
    int             resv_count;
    
    /* Phandle counter */
    uint32_t        next_phandle;
    
    /* VM configuration */
    int             num_cpus;
    uint64_t        ram_base;
    uint64_t        ram_size;
    int             gic_version;        /* 2 or 3 */
    
    /* Saved phandles */
    uint32_t        gic_phandle;
    uint32_t        cpu_phandles[256];
    
    /* Virtio devices */
    struct {
        uint64_t    base;
        uint32_t    irq;
        const char  *type;
    } virtio_devs[32];
    int             virtio_count;
    
} fdt_builder_t;

/* ===========================================================================
 * Byte Order Helpers (FDT is big-endian)
 * ===========================================================================
 */

static inline uint32_t cpu_to_fdt32(uint32_t val)
{
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    return __builtin_bswap32(val);
#else
    return val;
#endif
}

static inline uint64_t cpu_to_fdt64(uint64_t val)
{
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    return __builtin_bswap64(val);
#else
    return val;
#endif
}

/* ===========================================================================
 * String Table
 * ===========================================================================
 */

/**
 * Add string to strings block, return offset
 */
static uint32_t fdt_add_string(fdt_builder_t *fdt, const char *str)
{
    uint8_t *start = fdt->strings_start;
    uint8_t *ptr = start;
    size_t len = strlen(str) + 1;
    
    /* Search for existing string */
    while (ptr < fdt->strings_ptr) {
        if (strcmp((char *)ptr, str) == 0) {
            return ptr - start;
        }
        ptr += strlen((char *)ptr) + 1;
    }
    
    /* Add new string */
    uint32_t offset = fdt->strings_ptr - start;
    memcpy(fdt->strings_ptr, str, len);
    fdt->strings_ptr += len;
    
    return offset;
}

/* ===========================================================================
 * Structure Block Helpers
 * ===========================================================================
 */

/**
 * Align structure pointer to 4 bytes
 */
static void fdt_align_struct(fdt_builder_t *fdt)
{
    uintptr_t ptr = (uintptr_t)fdt->struct_ptr;
    ptr = (ptr + 3) & ~3;
    fdt->struct_ptr = (uint8_t *)ptr;
}

/**
 * Write 32-bit value to structure
 */
static void fdt_write32(fdt_builder_t *fdt, uint32_t val)
{
    *(uint32_t *)fdt->struct_ptr = cpu_to_fdt32(val);
    fdt->struct_ptr += 4;
}

/**
 * Write 64-bit value to structure
 */
static void fdt_write64(fdt_builder_t *fdt, uint64_t val)
{
    *(uint64_t *)fdt->struct_ptr = cpu_to_fdt64(val);
    fdt->struct_ptr += 8;
}

/**
 * Begin a node
 */
static void fdt_begin_node(fdt_builder_t *fdt, const char *name)
{
    size_t len = strlen(name) + 1;
    
    fdt_write32(fdt, FDT_BEGIN_NODE);
    memcpy(fdt->struct_ptr, name, len);
    fdt->struct_ptr += len;
    fdt_align_struct(fdt);
}

/**
 * End a node
 */
static void fdt_end_node(fdt_builder_t *fdt)
{
    fdt_write32(fdt, FDT_END_NODE);
}

/**
 * Add property with raw data
 */
static void fdt_property(fdt_builder_t *fdt, const char *name,
                         const void *data, size_t len)
{
    uint32_t nameoff = fdt_add_string(fdt, name);
    
    fdt_write32(fdt, FDT_PROP);
    fdt_write32(fdt, len);
    fdt_write32(fdt, nameoff);
    
    if (len > 0 && data) {
        memcpy(fdt->struct_ptr, data, len);
        fdt->struct_ptr += len;
        fdt_align_struct(fdt);
    }
}

/**
 * Add string property
 */
static void fdt_property_string(fdt_builder_t *fdt, const char *name,
                                const char *str)
{
    fdt_property(fdt, name, str, strlen(str) + 1);
}

/**
 * Add u32 property
 */
static void fdt_property_u32(fdt_builder_t *fdt, const char *name, uint32_t val)
{
    uint32_t be_val = cpu_to_fdt32(val);
    fdt_property(fdt, name, &be_val, sizeof(be_val));
}

/**
 * Add u64 property
 */
static void fdt_property_u64(fdt_builder_t *fdt, const char *name, uint64_t val)
{
    uint64_t be_val = cpu_to_fdt64(val);
    fdt_property(fdt, name, &be_val, sizeof(be_val));
}

/**
 * Add empty property
 */
static void fdt_property_empty(fdt_builder_t *fdt, const char *name)
{
    fdt_property(fdt, name, NULL, 0);
}

/**
 * Add cells property (array of u32)
 */
static void fdt_property_cells(fdt_builder_t *fdt, const char *name,
                               const uint32_t *cells, int count)
{
    uint32_t *be_cells = alloca(count * sizeof(uint32_t));
    
    for (int i = 0; i < count; i++) {
        be_cells[i] = cpu_to_fdt32(cells[i]);
    }
    
    fdt_property(fdt, name, be_cells, count * sizeof(uint32_t));
}

/* ===========================================================================
 * Node Builders
 * ===========================================================================
 */

/**
 * Build root node
 */
static void fdt_build_root(fdt_builder_t *fdt)
{
    fdt_begin_node(fdt, "");
    
    fdt_property_string(fdt, FDT_PROP_COMPATIBLE, "linux,dummy-virt");
    fdt_property_string(fdt, FDT_PROP_MODEL, "QuantaVirt Virtual Machine");
    fdt_property_u32(fdt, FDT_PROP_ADDR_CELLS, 2);
    fdt_property_u32(fdt, FDT_PROP_SIZE_CELLS, 2);
    fdt_property_u32(fdt, FDT_PROP_INT_CELLS, 3);
}

/**
 * Build /chosen node
 */
static void fdt_build_chosen(fdt_builder_t *fdt, const char *cmdline)
{
    fdt_begin_node(fdt, "chosen");
    
    if (cmdline && *cmdline) {
        fdt_property_string(fdt, "bootargs", cmdline);
    }
    
    /* Console output */
    fdt_property_string(fdt, "stdout-path", "/pl011@9000000");
    
    fdt_end_node(fdt);
}

/**
 * Build /memory node
 */
static void fdt_build_memory(fdt_builder_t *fdt)
{
    char name[32];
    uint32_t reg[4];
    
    snprintf(name, sizeof(name), "memory@%lx", fdt->ram_base);
    fdt_begin_node(fdt, name);
    
    fdt_property_string(fdt, FDT_PROP_DEVICE_TYPE, "memory");
    
    reg[0] = fdt->ram_base >> 32;
    reg[1] = fdt->ram_base & 0xFFFFFFFF;
    reg[2] = fdt->ram_size >> 32;
    reg[3] = fdt->ram_size & 0xFFFFFFFF;
    fdt_property_cells(fdt, FDT_PROP_REG, reg, 4);
    
    fdt_end_node(fdt);
}

/**
 * Build /cpus node
 */
static void fdt_build_cpus(fdt_builder_t *fdt)
{
    char name[32];
    
    fdt_begin_node(fdt, "cpus");
    
    fdt_property_u32(fdt, FDT_PROP_ADDR_CELLS, 1);
    fdt_property_u32(fdt, FDT_PROP_SIZE_CELLS, 0);
    
    for (int i = 0; i < fdt->num_cpus; i++) {
        snprintf(name, sizeof(name), "cpu@%d", i);
        fdt_begin_node(fdt, name);
        
        fdt_property_string(fdt, FDT_PROP_DEVICE_TYPE, "cpu");
        fdt_property_string(fdt, FDT_PROP_COMPATIBLE, "arm,cortex-a72");
        fdt_property_u32(fdt, FDT_PROP_REG, i);
        fdt_property_string(fdt, "enable-method", "psci");
        
        /* Assign phandle */
        fdt->cpu_phandles[i] = fdt->next_phandle++;
        fdt_property_u32(fdt, FDT_PROP_PHANDLE, fdt->cpu_phandles[i]);
        
        fdt_end_node(fdt);
    }
    
    fdt_end_node(fdt);
}

/**
 * Build /psci node (Power State Coordination Interface)
 */
static void fdt_build_psci(fdt_builder_t *fdt)
{
    fdt_begin_node(fdt, "psci");
    
    fdt_property_string(fdt, FDT_PROP_COMPATIBLE, "arm,psci-1.0");
    fdt_property_string(fdt, "method", "hvc");
    
    /* PSCI function IDs */
    fdt_property_u32(fdt, "cpu_suspend", 0xC4000001);
    fdt_property_u32(fdt, "cpu_off", 0x84000002);
    fdt_property_u32(fdt, "cpu_on", 0xC4000003);
    fdt_property_u32(fdt, "migrate", 0xC4000005);
    
    fdt_end_node(fdt);
}

/**
 * Build /timer node (ARM architected timer)
 */
static void fdt_build_timer(fdt_builder_t *fdt)
{
    uint32_t interrupts[12];
    
    fdt_begin_node(fdt, "timer");
    
    fdt_property_string(fdt, FDT_PROP_COMPATIBLE, "arm,armv8-timer");
    
    /* Timer interrupts: secure, non-secure, virtual, hypervisor */
    interrupts[0] = GIC_PPI;
    interrupts[1] = 13;  /* Secure physical timer */
    interrupts[2] = IRQ_TYPE_LEVEL_LOW;
    
    interrupts[3] = GIC_PPI;
    interrupts[4] = 14;  /* Non-secure physical timer */
    interrupts[5] = IRQ_TYPE_LEVEL_LOW;
    
    interrupts[6] = GIC_PPI;
    interrupts[7] = 11;  /* Virtual timer */
    interrupts[8] = IRQ_TYPE_LEVEL_LOW;
    
    interrupts[9] = GIC_PPI;
    interrupts[10] = 10; /* Hypervisor timer */
    interrupts[11] = IRQ_TYPE_LEVEL_LOW;
    
    fdt_property_cells(fdt, FDT_PROP_INTERRUPTS, interrupts, 12);
    fdt_property_u32(fdt, FDT_PROP_INT_PARENT, fdt->gic_phandle);
    fdt_property_empty(fdt, "always-on");
    
    fdt_end_node(fdt);
}

/**
 * Build GICv2 node
 */
static void fdt_build_gicv2(fdt_builder_t *fdt)
{
    uint32_t reg[8];
    
    fdt_begin_node(fdt, "intc@8000000");
    
    fdt_property_string(fdt, FDT_PROP_COMPATIBLE, "arm,cortex-a15-gic");
    fdt_property_empty(fdt, FDT_PROP_INT_CONTROLLER);
    fdt_property_u32(fdt, FDT_PROP_INT_CELLS, 3);
    
    /* Distributor and CPU interface */
    reg[0] = VIRT_GIC_DIST_BASE >> 32;
    reg[1] = VIRT_GIC_DIST_BASE & 0xFFFFFFFF;
    reg[2] = 0;
    reg[3] = 0x10000;
    
    reg[4] = VIRT_GIC_CPU_BASE >> 32;
    reg[5] = VIRT_GIC_CPU_BASE & 0xFFFFFFFF;
    reg[6] = 0;
    reg[7] = 0x10000;
    
    fdt_property_cells(fdt, FDT_PROP_REG, reg, 8);
    
    fdt->gic_phandle = fdt->next_phandle++;
    fdt_property_u32(fdt, FDT_PROP_PHANDLE, fdt->gic_phandle);
    
    fdt_end_node(fdt);
}

/**
 * Build GICv3 node
 */
static void fdt_build_gicv3(fdt_builder_t *fdt)
{
    uint32_t reg[8];
    
    fdt_begin_node(fdt, "intc@8000000");
    
    fdt_property_string(fdt, FDT_PROP_COMPATIBLE, "arm,gic-v3");
    fdt_property_empty(fdt, FDT_PROP_INT_CONTROLLER);
    fdt_property_u32(fdt, FDT_PROP_INT_CELLS, 3);
    fdt_property_u32(fdt, "#redistribution-regions", 1);
    
    /* Distributor and redistributor */
    reg[0] = VIRT_GIC_DIST_BASE >> 32;
    reg[1] = VIRT_GIC_DIST_BASE & 0xFFFFFFFF;
    reg[2] = 0;
    reg[3] = 0x10000;
    
    reg[4] = VIRT_GIC_REDIST_BASE >> 32;
    reg[5] = VIRT_GIC_REDIST_BASE & 0xFFFFFFFF;
    reg[6] = 0;
    reg[7] = fdt->num_cpus * 0x20000;  /* 128KB per CPU */
    
    fdt_property_cells(fdt, FDT_PROP_REG, reg, 8);
    
    fdt->gic_phandle = fdt->next_phandle++;
    fdt_property_u32(fdt, FDT_PROP_PHANDLE, fdt->gic_phandle);
    
    fdt_end_node(fdt);
}

/**
 * Build /pl011 UART node
 */
static void fdt_build_uart(fdt_builder_t *fdt)
{
    uint32_t reg[4];
    uint32_t interrupts[3];
    
    fdt_begin_node(fdt, "pl011@9000000");
    
    fdt_property_string(fdt, FDT_PROP_COMPATIBLE, "arm,pl011");
    
    reg[0] = VIRT_UART_BASE >> 32;
    reg[1] = VIRT_UART_BASE & 0xFFFFFFFF;
    reg[2] = 0;
    reg[3] = 0x1000;
    fdt_property_cells(fdt, FDT_PROP_REG, reg, 4);
    
    interrupts[0] = GIC_SPI;
    interrupts[1] = 1;  /* SPI 1 */
    interrupts[2] = IRQ_TYPE_LEVEL_HIGH;
    fdt_property_cells(fdt, FDT_PROP_INTERRUPTS, interrupts, 3);
    
    fdt_property_u32(fdt, FDT_PROP_INT_PARENT, fdt->gic_phandle);
    
    fdt_end_node(fdt);
}

/**
 * Build /rtc node
 */
static void fdt_build_rtc(fdt_builder_t *fdt)
{
    uint32_t reg[4];
    uint32_t interrupts[3];
    
    fdt_begin_node(fdt, "rtc@9010000");
    
    fdt_property_string(fdt, FDT_PROP_COMPATIBLE, "arm,pl031");
    
    reg[0] = VIRT_RTC_BASE >> 32;
    reg[1] = VIRT_RTC_BASE & 0xFFFFFFFF;
    reg[2] = 0;
    reg[3] = 0x1000;
    fdt_property_cells(fdt, FDT_PROP_REG, reg, 4);
    
    interrupts[0] = GIC_SPI;
    interrupts[1] = 2;  /* SPI 2 */
    interrupts[2] = IRQ_TYPE_LEVEL_HIGH;
    fdt_property_cells(fdt, FDT_PROP_INTERRUPTS, interrupts, 3);
    
    fdt_property_u32(fdt, FDT_PROP_INT_PARENT, fdt->gic_phandle);
    
    fdt_end_node(fdt);
}

/**
 * Build VirtIO MMIO device nodes
 */
static void fdt_build_virtio_devices(fdt_builder_t *fdt)
{
    char name[64];
    uint32_t reg[4];
    uint32_t interrupts[3];
    
    for (int i = 0; i < fdt->virtio_count; i++) {
        uint64_t base = fdt->virtio_devs[i].base;
        uint32_t irq = fdt->virtio_devs[i].irq;
        
        snprintf(name, sizeof(name), "virtio_mmio@%lx", base);
        fdt_begin_node(fdt, name);
        
        fdt_property_string(fdt, FDT_PROP_COMPATIBLE, "virtio,mmio");
        
        reg[0] = base >> 32;
        reg[1] = base & 0xFFFFFFFF;
        reg[2] = 0;
        reg[3] = 0x200;
        fdt_property_cells(fdt, FDT_PROP_REG, reg, 4);
        
        interrupts[0] = GIC_SPI;
        interrupts[1] = irq;
        interrupts[2] = IRQ_TYPE_EDGE_RISING;
        fdt_property_cells(fdt, FDT_PROP_INTERRUPTS, interrupts, 3);
        
        fdt_property_u32(fdt, FDT_PROP_INT_PARENT, fdt->gic_phandle);
        fdt_property_empty(fdt, "dma-coherent");
        
        fdt_end_node(fdt);
    }
}

/**
 * Build PCI host bridge node
 */
static void fdt_build_pcie(fdt_builder_t *fdt)
{
    uint32_t reg[4];
    uint32_t ranges[21];  /* 3 ranges: config, IO, MMIO */
    uint32_t bus_range[2];
    
    fdt_begin_node(fdt, "pcie@10000000");
    
    fdt_property_string(fdt, FDT_PROP_COMPATIBLE, "pci-host-ecam-generic");
    fdt_property_string(fdt, FDT_PROP_DEVICE_TYPE, "pci");
    
    /* ECAM config space */
    reg[0] = VIRT_PCIE_ECAM_BASE >> 32;
    reg[1] = VIRT_PCIE_ECAM_BASE & 0xFFFFFFFF;
    reg[2] = 0;
    reg[3] = 0x10000000;  /* 256MB */
    fdt_property_cells(fdt, FDT_PROP_REG, reg, 4);
    
    bus_range[0] = 0;
    bus_range[1] = 255;
    fdt_property_cells(fdt, "bus-range", bus_range, 2);
    
    fdt_property_u32(fdt, FDT_PROP_ADDR_CELLS, 3);
    fdt_property_u32(fdt, FDT_PROP_SIZE_CELLS, 2);
    
    /* Ranges: IO space, 32-bit MMIO, 64-bit MMIO */
    int idx = 0;
    
    /* IO space */
    ranges[idx++] = 0x01000000;  /* IO space */
    ranges[idx++] = 0;
    ranges[idx++] = 0;
    ranges[idx++] = VIRT_PCIE_PIO_BASE >> 32;
    ranges[idx++] = VIRT_PCIE_PIO_BASE & 0xFFFFFFFF;
    ranges[idx++] = 0;
    ranges[idx++] = 0x10000;  /* 64KB */
    
    /* 32-bit MMIO */
    ranges[idx++] = 0x02000000;  /* 32-bit memory */
    ranges[idx++] = 0;
    ranges[idx++] = 0x10000000;
    ranges[idx++] = 0;
    ranges[idx++] = 0x10000000;
    ranges[idx++] = 0;
    ranges[idx++] = 0x2EFF0000;
    
    /* 64-bit MMIO */
    ranges[idx++] = 0x03000000;  /* 64-bit memory */
    ranges[idx++] = 0x00000001;
    ranges[idx++] = 0x00000000;
    ranges[idx++] = 0x00000001;
    ranges[idx++] = 0x00000000;
    ranges[idx++] = 0x00000001;
    ranges[idx++] = 0x00000000;
    
    fdt_property_cells(fdt, FDT_PROP_RANGES, ranges, idx);
    
    fdt_property_empty(fdt, "dma-coherent");
    
    /* MSI controller reference would go here */
    
    fdt_end_node(fdt);
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

/**
 * Create FDT builder
 */
fdt_builder_t *fdt_builder_create(void *buffer, size_t buffer_size)
{
    fdt_builder_t *fdt;
    size_t resv_size = 16 * sizeof(fdt_reserve_entry_t);
    
    fdt = kzalloc(sizeof(fdt_builder_t), GFP_KERNEL);
    if (!fdt) {
        return NULL;
    }
    
    fdt->buffer = buffer;
    fdt->buffer_size = buffer_size;
    
    /* Layout: header | reservations | strings | structure */
    fdt->resv_start = (fdt_reserve_entry_t *)(buffer + sizeof(fdt_header_t));
    fdt->strings_start = (uint8_t *)fdt->resv_start + resv_size;
    fdt->strings_ptr = fdt->strings_start;
    fdt->struct_start = fdt->strings_start + 4096;  /* 4KB for strings */
    fdt->struct_ptr = fdt->struct_start;
    
    /* Defaults */
    fdt->next_phandle = 1;
    fdt->num_cpus = 1;
    fdt->ram_base = VIRT_DRAM_BASE;
    fdt->ram_size = 128 * 1024 * 1024;
    fdt->gic_version = 3;
    
    return fdt;
}

/**
 * Destroy FDT builder
 */
void fdt_builder_destroy(fdt_builder_t *fdt)
{
    kfree(fdt);
}

/**
 * Set VM configuration
 */
void fdt_builder_set_config(fdt_builder_t *fdt, int num_cpus,
                            uint64_t ram_base, uint64_t ram_size,
                            int gic_version)
{
    fdt->num_cpus = num_cpus;
    fdt->ram_base = ram_base;
    fdt->ram_size = ram_size;
    fdt->gic_version = gic_version;
}

/**
 * Add VirtIO MMIO device
 */
int fdt_builder_add_virtio(fdt_builder_t *fdt, uint64_t base, uint32_t irq,
                           const char *type)
{
    if (fdt->virtio_count >= 32) {
        return -ENOMEM;
    }
    
    fdt->virtio_devs[fdt->virtio_count].base = base;
    fdt->virtio_devs[fdt->virtio_count].irq = irq;
    fdt->virtio_devs[fdt->virtio_count].type = type;
    fdt->virtio_count++;
    
    return 0;
}

/**
 * Add memory reservation
 */
int fdt_builder_add_reservation(fdt_builder_t *fdt, uint64_t address,
                                uint64_t size)
{
    if (fdt->resv_count >= 15) {
        return -ENOMEM;
    }
    
    fdt->resv_start[fdt->resv_count].address = cpu_to_fdt64(address);
    fdt->resv_start[fdt->resv_count].size = cpu_to_fdt64(size);
    fdt->resv_count++;
    
    return 0;
}

/**
 * Build complete FDT
 */
int fdt_builder_build(fdt_builder_t *fdt, const char *cmdline)
{
    fdt_header_t *hdr = (fdt_header_t *)fdt->buffer;
    
    pr_info("fdt: Building device tree for %d CPUs, %lu MB RAM, GICv%d\n",
            fdt->num_cpus, fdt->ram_size / (1024 * 1024), fdt->gic_version);
    
    /* Build structure block */
    fdt_build_root(fdt);
    fdt_build_chosen(fdt, cmdline);
    fdt_build_memory(fdt);
    fdt_build_cpus(fdt);
    fdt_build_psci(fdt);
    
    if (fdt->gic_version == 2) {
        fdt_build_gicv2(fdt);
    } else {
        fdt_build_gicv3(fdt);
    }
    
    fdt_build_timer(fdt);
    fdt_build_uart(fdt);
    fdt_build_rtc(fdt);
    fdt_build_virtio_devices(fdt);
    fdt_build_pcie(fdt);
    
    fdt_end_node(fdt);  /* End root node */
    fdt_write32(fdt, FDT_END);
    
    /* Terminate reservation map */
    fdt->resv_start[fdt->resv_count].address = 0;
    fdt->resv_start[fdt->resv_count].size = 0;
    
    /* Fill in header */
    memset(hdr, 0, sizeof(*hdr));
    hdr->magic = cpu_to_fdt32(FDT_MAGIC);
    hdr->version = cpu_to_fdt32(FDT_VERSION);
    hdr->last_comp_version = cpu_to_fdt32(FDT_LAST_COMP_VERSION);
    hdr->off_mem_rsvmap = cpu_to_fdt32((uint8_t *)fdt->resv_start - fdt->buffer);
    hdr->off_dt_struct = cpu_to_fdt32(fdt->struct_start - fdt->buffer);
    hdr->off_dt_strings = cpu_to_fdt32(fdt->strings_start - fdt->buffer);
    hdr->size_dt_struct = cpu_to_fdt32(fdt->struct_ptr - fdt->struct_start);
    hdr->size_dt_strings = cpu_to_fdt32(fdt->strings_ptr - fdt->strings_start);
    hdr->totalsize = cpu_to_fdt32(fdt->struct_ptr - fdt->buffer);
    
    pr_info("fdt: Built %lu bytes\n", (unsigned long)(fdt->struct_ptr - fdt->buffer));
    
    return 0;
}

/**
 * Get total size of FDT
 */
size_t fdt_builder_get_size(fdt_builder_t *fdt)
{
    return fdt->struct_ptr - fdt->buffer;
}
