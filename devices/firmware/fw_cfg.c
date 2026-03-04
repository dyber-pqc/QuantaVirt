/* ===========================================================================
 * QuantaVirt Hypervisor - QEMU fw_cfg Device
 * File: devices/firmware/fw_cfg.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Implements the QEMU fw_cfg (firmware configuration) device interface.
 *
 * fw_cfg Overview:
 *   - Simple interface for passing data from hypervisor to guest firmware
 *   - Used by SeaBIOS, OVMF (EDK2), and Linux directly
 *   - Supports both legacy I/O port and MMIO access
 *   - DMA interface for efficient bulk transfers
 *
 * Access Methods:
 *   1. Legacy I/O ports (x86):
 *      - 0x510: Selector (write)
 *      - 0x511: Data (read/write)
 *      - 0x514: DMA address (write, 64-bit big-endian)
 *
 *   2. MMIO (ARM/other):
 *      - Base + 0x00: Data (8 bytes)
 *      - Base + 0x08: Selector (2 bytes)
 *      - Base + 0x10: DMA address (8 bytes)
 *
 * Standard Entries:
 *   0x0000: Signature ("QEMU")
 *   0x0001: Interface ID
 *   0x0002: Reserved
 *   0x0003: File directory
 *   0x0005: Machine ID
 *   0x000F: Boot menu timeout
 *   0x0019: File directory size
 *   0x0020+: Architecture-specific entries
 *   0x8000+: File-backed entries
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

/* I/O ports */
#define FW_CFG_PORT_SEL         0x510
#define FW_CFG_PORT_DATA        0x511
#define FW_CFG_PORT_DMA_LO      0x514
#define FW_CFG_PORT_DMA_HI      0x518

/* MMIO offsets */
#define FW_CFG_MMIO_DATA        0x00
#define FW_CFG_MMIO_SEL         0x08
#define FW_CFG_MMIO_DMA         0x10

/* Selector keys */
#define FW_CFG_SIGNATURE        0x0000
#define FW_CFG_ID               0x0001
#define FW_CFG_UUID             0x0002
#define FW_CFG_RAM_SIZE         0x0003
#define FW_CFG_NOGRAPHIC        0x0004
#define FW_CFG_NB_CPUS          0x0005
#define FW_CFG_MACHINE_ID       0x0006
#define FW_CFG_KERNEL_ADDR      0x0007
#define FW_CFG_KERNEL_SIZE      0x0008
#define FW_CFG_KERNEL_CMDLINE   0x0009
#define FW_CFG_INITRD_ADDR      0x000A
#define FW_CFG_INITRD_SIZE      0x000B
#define FW_CFG_BOOT_DEVICE      0x000C
#define FW_CFG_NUMA             0x000D
#define FW_CFG_BOOT_MENU        0x000E
#define FW_CFG_MAX_CPUS         0x000F
#define FW_CFG_KERNEL_ENTRY     0x0010
#define FW_CFG_KERNEL_DATA      0x0011
#define FW_CFG_INITRD_DATA      0x0012
#define FW_CFG_CMDLINE_ADDR     0x0013
#define FW_CFG_CMDLINE_SIZE     0x0014
#define FW_CFG_CMDLINE_DATA     0x0015
#define FW_CFG_SETUP_ADDR       0x0016
#define FW_CFG_SETUP_SIZE       0x0017
#define FW_CFG_SETUP_DATA       0x0018
#define FW_CFG_FILE_DIR         0x0019

/* Architecture-specific (x86) */
#define FW_CFG_ACPI_TABLES      0x8000
#define FW_CFG_SMBIOS_ENTRIES   0x8001
#define FW_CFG_IRQ0_OVERRIDE    0x8002
#define FW_CFG_E820_TABLE       0x8003

/* File entry base */
#define FW_CFG_FILE_FIRST       0x0020

/* Feature bits */
#define FW_CFG_VERSION          0x01
#define FW_CFG_VERSION_DMA      0x02

/* DMA control bits */
#define FW_CFG_DMA_CTL_ERROR    (1 << 0)
#define FW_CFG_DMA_CTL_READ     (1 << 1)
#define FW_CFG_DMA_CTL_SKIP     (1 << 2)
#define FW_CFG_DMA_CTL_SELECT   (1 << 3)
#define FW_CFG_DMA_CTL_WRITE    (1 << 4)

/* Limits */
#define FW_CFG_MAX_ENTRIES      256
#define FW_CFG_MAX_FILES        64
#define FW_CFG_FILE_NAME_LEN    56

/* Machine IDs */
#define FW_CFG_MACHINE_PC       0
#define FW_CFG_MACHINE_ISA      1
#define FW_CFG_MACHINE_Q35      2

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* File directory entry (in guest memory) */
typedef struct fw_cfg_file {
    uint32_t        size;           /* Big-endian */
    uint16_t        select;         /* Big-endian */
    uint16_t        reserved;
    char            name[FW_CFG_FILE_NAME_LEN];
} __attribute__((packed)) fw_cfg_file_t;

/* DMA access structure (in guest memory) */
typedef struct fw_cfg_dma_access {
    uint32_t        control;        /* Big-endian */
    uint32_t        length;         /* Big-endian */
    uint64_t        address;        /* Big-endian */
} __attribute__((packed)) fw_cfg_dma_access_t;

/* Entry in fw_cfg device */
typedef struct fw_cfg_entry {
    uint8_t         *data;
    size_t          size;
    bool            allocated;      /* True if data was allocated */
} fw_cfg_entry_t;

/* fw_cfg device state */
typedef struct fw_cfg_device {
    /* Entries indexed by selector */
    fw_cfg_entry_t  entries[FW_CFG_MAX_ENTRIES];
    
    /* File entries */
    struct {
        char        name[FW_CFG_FILE_NAME_LEN];
        uint8_t     *data;
        size_t      size;
        uint16_t    selector;
    } files[FW_CFG_MAX_FILES];
    int             file_count;
    
    /* Current state */
    uint16_t        cur_selector;
    uint32_t        cur_offset;
    
    /* DMA state */
    uint64_t        dma_addr;
    bool            dma_enabled;
    
    /* Guest memory access */
    int (*mem_read)(void *opaque, uint64_t addr, void *data, size_t len);
    int (*mem_write)(void *opaque, uint64_t addr, const void *data, size_t len);
    void            *mem_opaque;
    
    /* Configuration */
    uint8_t         uuid[16];
    uint64_t        ram_size;
    uint16_t        num_cpus;
    uint16_t        max_cpus;
    uint16_t        machine_id;
    bool            nographic;
    uint16_t        boot_menu;
    
    /* Kernel boot */
    struct {
        uint64_t    addr;
        uint32_t    size;
        uint8_t     *data;
    } kernel;
    
    struct {
        uint64_t    addr;
        uint32_t    size;
        uint8_t     *data;
    } initrd;
    
    struct {
        uint64_t    addr;
        uint32_t    size;
        char        *data;
    } cmdline;
    
    /* File directory cache */
    uint8_t         *file_dir_data;
    size_t          file_dir_size;
    
    /* Statistics */
    uint64_t        read_count;
    uint64_t        write_count;
    uint64_t        dma_count;
    
} fw_cfg_device_t;

/* ===========================================================================
 * Byte Order Helpers
 * ===========================================================================
 */

static inline uint16_t be16_to_cpu(uint16_t val)
{
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    return __builtin_bswap16(val);
#else
    return val;
#endif
}

static inline uint32_t be32_to_cpu(uint32_t val)
{
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    return __builtin_bswap32(val);
#else
    return val;
#endif
}

static inline uint64_t be64_to_cpu(uint64_t val)
{
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    return __builtin_bswap64(val);
#else
    return val;
#endif
}

static inline uint16_t cpu_to_be16(uint16_t val)
{
    return be16_to_cpu(val);
}

static inline uint32_t cpu_to_be32(uint32_t val)
{
    return be32_to_cpu(val);
}

static inline uint64_t cpu_to_be64(uint64_t val)
{
    return be64_to_cpu(val);
}

/* ===========================================================================
 * Entry Management
 * ===========================================================================
 */

/**
 * Set entry data (static reference)
 */
static void fw_cfg_set_entry(fw_cfg_device_t *fw, uint16_t key,
                             void *data, size_t size)
{
    if (key >= FW_CFG_MAX_ENTRIES) {
        return;
    }
    
    /* Free previous allocation */
    if (fw->entries[key].allocated && fw->entries[key].data) {
        kfree(fw->entries[key].data);
    }
    
    fw->entries[key].data = data;
    fw->entries[key].size = size;
    fw->entries[key].allocated = false;
}

/**
 * Set entry data (copy)
 */
static void fw_cfg_set_entry_copy(fw_cfg_device_t *fw, uint16_t key,
                                  const void *data, size_t size)
{
    uint8_t *copy;
    
    if (key >= FW_CFG_MAX_ENTRIES) {
        return;
    }
    
    copy = kmalloc(size, GFP_KERNEL);
    if (!copy) {
        return;
    }
    
    memcpy(copy, data, size);
    
    /* Free previous allocation */
    if (fw->entries[key].allocated && fw->entries[key].data) {
        kfree(fw->entries[key].data);
    }
    
    fw->entries[key].data = copy;
    fw->entries[key].size = size;
    fw->entries[key].allocated = true;
}

/**
 * Get current entry data
 */
static uint8_t fw_cfg_read_byte(fw_cfg_device_t *fw)
{
    fw_cfg_entry_t *entry;
    uint8_t val = 0;
    
    if (fw->cur_selector >= FW_CFG_MAX_ENTRIES) {
        return 0;
    }
    
    entry = &fw->entries[fw->cur_selector];
    
    if (entry->data && fw->cur_offset < entry->size) {
        val = entry->data[fw->cur_offset];
        fw->cur_offset++;
    }
    
    return val;
}

/* ===========================================================================
 * File Directory
 * ===========================================================================
 */

/**
 * Rebuild file directory
 */
static void fw_cfg_rebuild_file_dir(fw_cfg_device_t *fw)
{
    size_t size;
    uint8_t *data;
    uint32_t count_be;
    fw_cfg_file_t *entry;
    int i;
    
    /* Calculate size */
    size = sizeof(uint32_t) + fw->file_count * sizeof(fw_cfg_file_t);
    
    /* Allocate */
    data = kmalloc(size, GFP_KERNEL);
    if (!data) {
        return;
    }
    
    /* Write count */
    count_be = cpu_to_be32(fw->file_count);
    memcpy(data, &count_be, sizeof(count_be));
    
    /* Write entries */
    entry = (fw_cfg_file_t *)(data + sizeof(uint32_t));
    for (i = 0; i < fw->file_count; i++) {
        entry->size = cpu_to_be32(fw->files[i].size);
        entry->select = cpu_to_be16(fw->files[i].selector);
        entry->reserved = 0;
        strncpy(entry->name, fw->files[i].name, FW_CFG_FILE_NAME_LEN);
        entry++;
    }
    
    /* Free old directory */
    if (fw->file_dir_data) {
        kfree(fw->file_dir_data);
    }
    
    fw->file_dir_data = data;
    fw->file_dir_size = size;
    
    /* Update entry */
    fw_cfg_set_entry(fw, FW_CFG_FILE_DIR, data, size);
}

/**
 * Add file to fw_cfg
 */
int fw_cfg_add_file(fw_cfg_device_t *fw, const char *name,
                    void *data, size_t size)
{
    int idx;
    uint16_t selector;
    
    if (fw->file_count >= FW_CFG_MAX_FILES) {
        return -ENOMEM;
    }
    
    idx = fw->file_count;
    selector = FW_CFG_FILE_FIRST + idx;
    
    strncpy(fw->files[idx].name, name, FW_CFG_FILE_NAME_LEN - 1);
    fw->files[idx].data = data;
    fw->files[idx].size = size;
    fw->files[idx].selector = selector;
    
    /* Add as entry */
    fw_cfg_set_entry(fw, selector, data, size);
    
    fw->file_count++;
    
    /* Rebuild directory */
    fw_cfg_rebuild_file_dir(fw);
    
    pr_debug("fw_cfg: Added file '%s' (size=%zu, sel=0x%04x)\n",
             name, size, selector);
    
    return 0;
}

/* ===========================================================================
 * DMA Operations
 * ===========================================================================
 */

/**
 * Handle DMA request
 */
static void fw_cfg_dma_handle(fw_cfg_device_t *fw)
{
    fw_cfg_dma_access_t dma;
    uint32_t control;
    uint32_t length;
    uint64_t address;
    fw_cfg_entry_t *entry;
    
    if (!fw->dma_enabled || fw->dma_addr == 0) {
        return;
    }
    
    fw->dma_count++;
    
    /* Read DMA descriptor from guest memory */
    if (fw->mem_read(fw->mem_opaque, fw->dma_addr, &dma, sizeof(dma)) < 0) {
        return;
    }
    
    control = be32_to_cpu(dma.control);
    length = be32_to_cpu(dma.length);
    address = be64_to_cpu(dma.address);
    
    /* Clear DMA address */
    fw->dma_addr = 0;
    
    /* Handle select */
    if (control & FW_CFG_DMA_CTL_SELECT) {
        fw->cur_selector = (control >> 16) & 0xFFFF;
        fw->cur_offset = 0;
    }
    
    if (fw->cur_selector >= FW_CFG_MAX_ENTRIES) {
        /* Set error */
        dma.control = cpu_to_be32(FW_CFG_DMA_CTL_ERROR);
        fw->mem_write(fw->mem_opaque, fw->dma_addr, &dma, sizeof(dma));
        return;
    }
    
    entry = &fw->entries[fw->cur_selector];
    
    if (control & FW_CFG_DMA_CTL_READ) {
        /* Read from fw_cfg to guest */
        if (entry->data && fw->cur_offset < entry->size) {
            size_t avail = entry->size - fw->cur_offset;
            if (length > avail) {
                length = avail;
            }
            
            fw->mem_write(fw->mem_opaque, address,
                          entry->data + fw->cur_offset, length);
            fw->cur_offset += length;
        }
    } else if (control & FW_CFG_DMA_CTL_WRITE) {
        /* Write to fw_cfg (limited support) */
        pr_debug("fw_cfg: DMA write not fully supported\n");
    } else if (control & FW_CFG_DMA_CTL_SKIP) {
        /* Skip bytes */
        fw->cur_offset += length;
    }
    
    /* Signal completion */
    dma.control = 0;
    fw->mem_write(fw->mem_opaque, fw->dma_addr, &dma.control, sizeof(dma.control));
}

/* ===========================================================================
 * I/O Handlers
 * ===========================================================================
 */

/**
 * Handle PIO read
 */
uint32_t fw_cfg_pio_read(void *opaque, uint16_t port, int size)
{
    fw_cfg_device_t *fw = opaque;
    uint32_t val = 0;
    
    fw->read_count++;
    
    switch (port) {
    case FW_CFG_PORT_DATA:
        if (size == 1) {
            val = fw_cfg_read_byte(fw);
        } else {
            /* Multi-byte read */
            for (int i = 0; i < size; i++) {
                val |= (uint32_t)fw_cfg_read_byte(fw) << (i * 8);
            }
        }
        break;
        
    default:
        break;
    }
    
    return val;
}

/**
 * Handle PIO write
 */
void fw_cfg_pio_write(void *opaque, uint16_t port, uint32_t val, int size)
{
    fw_cfg_device_t *fw = opaque;
    
    fw->write_count++;
    
    switch (port) {
    case FW_CFG_PORT_SEL:
        fw->cur_selector = val & 0xFFFF;
        fw->cur_offset = 0;
        break;
        
    case FW_CFG_PORT_DMA_HI:
        fw->dma_addr = ((uint64_t)be32_to_cpu(val) << 32) |
                       (fw->dma_addr & 0xFFFFFFFF);
        break;
        
    case FW_CFG_PORT_DMA_LO:
        fw->dma_addr = (fw->dma_addr & 0xFFFFFFFF00000000ULL) |
                       be32_to_cpu(val);
        fw_cfg_dma_handle(fw);
        break;
        
    default:
        break;
    }
}

/**
 * Handle MMIO read
 */
uint64_t fw_cfg_mmio_read(void *opaque, uint64_t offset, int size)
{
    fw_cfg_device_t *fw = opaque;
    uint64_t val = 0;
    
    fw->read_count++;
    
    switch (offset) {
    case FW_CFG_MMIO_DATA:
        for (int i = 0; i < size && i < 8; i++) {
            val |= (uint64_t)fw_cfg_read_byte(fw) << (i * 8);
        }
        break;
        
    default:
        break;
    }
    
    return val;
}

/**
 * Handle MMIO write
 */
void fw_cfg_mmio_write(void *opaque, uint64_t offset, uint64_t val, int size)
{
    fw_cfg_device_t *fw = opaque;
    
    fw->write_count++;
    
    switch (offset) {
    case FW_CFG_MMIO_SEL:
        fw->cur_selector = be16_to_cpu(val & 0xFFFF);
        fw->cur_offset = 0;
        break;
        
    case FW_CFG_MMIO_DMA:
        fw->dma_addr = be64_to_cpu(val);
        fw_cfg_dma_handle(fw);
        break;
        
    default:
        break;
    }
}

/* ===========================================================================
 * Initialization
 * ===========================================================================
 */

/**
 * Initialize built-in entries
 */
static void fw_cfg_init_entries(fw_cfg_device_t *fw)
{
    static const char signature[] = "QEMU";
    static uint32_t id;
    static uint64_t ram_size_be;
    static uint16_t num_cpus_be, max_cpus_be, machine_id_be;
    static uint16_t nographic_be, boot_menu_be;
    
    /* Signature */
    fw_cfg_set_entry(fw, FW_CFG_SIGNATURE, (void *)signature, 4);
    
    /* ID with features */
    id = FW_CFG_VERSION | FW_CFG_VERSION_DMA;
    fw_cfg_set_entry_copy(fw, FW_CFG_ID, &id, sizeof(id));
    
    /* UUID */
    fw_cfg_set_entry(fw, FW_CFG_UUID, fw->uuid, 16);
    
    /* RAM size (big-endian) */
    ram_size_be = cpu_to_be64(fw->ram_size);
    fw_cfg_set_entry_copy(fw, FW_CFG_RAM_SIZE, &ram_size_be, sizeof(ram_size_be));
    
    /* CPU counts */
    num_cpus_be = cpu_to_be16(fw->num_cpus);
    max_cpus_be = cpu_to_be16(fw->max_cpus);
    fw_cfg_set_entry_copy(fw, FW_CFG_NB_CPUS, &num_cpus_be, sizeof(num_cpus_be));
    fw_cfg_set_entry_copy(fw, FW_CFG_MAX_CPUS, &max_cpus_be, sizeof(max_cpus_be));
    
    /* Machine ID */
    machine_id_be = cpu_to_be16(fw->machine_id);
    fw_cfg_set_entry_copy(fw, FW_CFG_MACHINE_ID, &machine_id_be, sizeof(machine_id_be));
    
    /* Nographic */
    nographic_be = cpu_to_be16(fw->nographic ? 1 : 0);
    fw_cfg_set_entry_copy(fw, FW_CFG_NOGRAPHIC, &nographic_be, sizeof(nographic_be));
    
    /* Boot menu */
    boot_menu_be = cpu_to_be16(fw->boot_menu);
    fw_cfg_set_entry_copy(fw, FW_CFG_BOOT_MENU, &boot_menu_be, sizeof(boot_menu_be));
    
    fw->dma_enabled = true;
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

/**
 * Create fw_cfg device
 */
fw_cfg_device_t *fw_cfg_create(void)
{
    fw_cfg_device_t *fw;
    
    fw = kzalloc(sizeof(fw_cfg_device_t), GFP_KERNEL);
    if (!fw) {
        return NULL;
    }
    
    /* Defaults */
    fw->ram_size = 128 * 1024 * 1024;
    fw->num_cpus = 1;
    fw->max_cpus = 1;
    fw->machine_id = FW_CFG_MACHINE_Q35;
    
    /* Generate random UUID */
    for (int i = 0; i < 16; i++) {
        fw->uuid[i] = (uint8_t)(i * 17 + 0x42);  /* Placeholder */
    }
    
    fw_cfg_init_entries(fw);
    
    pr_info("fw_cfg: Created device\n");
    
    return fw;
}

/**
 * Destroy fw_cfg device
 */
void fw_cfg_destroy(fw_cfg_device_t *fw)
{
    if (!fw) {
        return;
    }
    
    /* Free allocated entries */
    for (int i = 0; i < FW_CFG_MAX_ENTRIES; i++) {
        if (fw->entries[i].allocated && fw->entries[i].data) {
            kfree(fw->entries[i].data);
        }
    }
    
    if (fw->file_dir_data) {
        kfree(fw->file_dir_data);
    }
    
    pr_info("fw_cfg: Destroyed (reads=%llu writes=%llu dma=%llu)\n",
            fw->read_count, fw->write_count, fw->dma_count);
    
    kfree(fw);
}

/**
 * Reset fw_cfg device
 */
void fw_cfg_reset(fw_cfg_device_t *fw)
{
    if (!fw) {
        return;
    }
    
    fw->cur_selector = 0;
    fw->cur_offset = 0;
    fw->dma_addr = 0;
}

/**
 * Set memory access callbacks
 */
void fw_cfg_set_memory_callbacks(fw_cfg_device_t *fw,
                                 int (*read)(void *opaque, uint64_t addr,
                                             void *data, size_t len),
                                 int (*write)(void *opaque, uint64_t addr,
                                              const void *data, size_t len),
                                 void *opaque)
{
    fw->mem_read = read;
    fw->mem_write = write;
    fw->mem_opaque = opaque;
}

/**
 * Configure VM parameters
 */
void fw_cfg_set_config(fw_cfg_device_t *fw, uint64_t ram_size,
                       uint16_t num_cpus, uint16_t max_cpus,
                       uint16_t machine_id)
{
    fw->ram_size = ram_size;
    fw->num_cpus = num_cpus;
    fw->max_cpus = max_cpus;
    fw->machine_id = machine_id;
    
    /* Reinitialize entries */
    fw_cfg_init_entries(fw);
}

/**
 * Set kernel for direct boot
 */
int fw_cfg_set_kernel(fw_cfg_device_t *fw, uint64_t addr,
                      void *data, size_t size)
{
    static uint64_t addr_be;
    static uint32_t size_be;
    
    fw->kernel.addr = addr;
    fw->kernel.size = size;
    fw->kernel.data = data;
    
    addr_be = cpu_to_be64(addr);
    size_be = cpu_to_be32(size);
    
    fw_cfg_set_entry_copy(fw, FW_CFG_KERNEL_ADDR, &addr_be, sizeof(addr_be));
    fw_cfg_set_entry_copy(fw, FW_CFG_KERNEL_SIZE, &size_be, sizeof(size_be));
    fw_cfg_set_entry(fw, FW_CFG_KERNEL_DATA, data, size);
    
    return 0;
}

/**
 * Set initrd for direct boot
 */
int fw_cfg_set_initrd(fw_cfg_device_t *fw, uint64_t addr,
                      void *data, size_t size)
{
    static uint64_t addr_be;
    static uint32_t size_be;
    
    fw->initrd.addr = addr;
    fw->initrd.size = size;
    fw->initrd.data = data;
    
    addr_be = cpu_to_be64(addr);
    size_be = cpu_to_be32(size);
    
    fw_cfg_set_entry_copy(fw, FW_CFG_INITRD_ADDR, &addr_be, sizeof(addr_be));
    fw_cfg_set_entry_copy(fw, FW_CFG_INITRD_SIZE, &size_be, sizeof(size_be));
    fw_cfg_set_entry(fw, FW_CFG_INITRD_DATA, data, size);
    
    return 0;
}

/**
 * Set kernel command line
 */
int fw_cfg_set_cmdline(fw_cfg_device_t *fw, uint64_t addr, const char *cmdline)
{
    static uint64_t addr_be;
    static uint32_t size_be;
    size_t len;
    
    len = strlen(cmdline) + 1;
    
    fw->cmdline.addr = addr;
    fw->cmdline.size = len;
    fw->cmdline.data = (char *)cmdline;
    
    addr_be = cpu_to_be64(addr);
    size_be = cpu_to_be32(len);
    
    fw_cfg_set_entry_copy(fw, FW_CFG_CMDLINE_ADDR, &addr_be, sizeof(addr_be));
    fw_cfg_set_entry_copy(fw, FW_CFG_CMDLINE_SIZE, &size_be, sizeof(size_be));
    fw_cfg_set_entry(fw, FW_CFG_CMDLINE_DATA, (void *)cmdline, len);
    
    return 0;
}

/**
 * Dump fw_cfg state
 */
void fw_cfg_dump(fw_cfg_device_t *fw)
{
    if (!fw) {
        return;
    }
    
    pr_info("fw_cfg State:\n");
    pr_info("  Current: sel=0x%04x offset=%u\n",
            fw->cur_selector, fw->cur_offset);
    pr_info("  DMA: enabled=%d addr=0x%llx\n",
            fw->dma_enabled, fw->dma_addr);
    pr_info("  Files: %d\n", fw->file_count);
    pr_info("  Stats: reads=%llu writes=%llu dma=%llu\n",
            fw->read_count, fw->write_count, fw->dma_count);
    
    for (int i = 0; i < fw->file_count; i++) {
        pr_info("    [0x%04x] %s (%zu bytes)\n",
                fw->files[i].selector, fw->files[i].name, fw->files[i].size);
    }
}
