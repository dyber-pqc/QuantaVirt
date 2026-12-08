/* ===========================================================================
 * QuantaVirt Hypervisor - PCI Device Passthrough
 * File: devices/bus/pci/passthrough.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Passes physical PCI/PCIe devices directly to guest VMs.
 *
 * Device passthrough (also known as "PCI assignment" or "VFIO") allows
 * guests to directly access physical hardware for near-native performance.
 *
 * Requirements:
 *   - IOMMU (Intel VT-d or AMD-Vi) for DMA remapping
 *   - Device must be unbound from host drivers
 *   - For GPU passthrough: ACS support for proper isolation
 *
 * Capabilities:
 *   - Full device access (config space, BARs, interrupts)
 *   - DMA through IOMMU translation
 *   - MSI/MSI-X interrupt remapping
 *   - Hot-add/hot-remove support
 *   - Device reset for guest reboot
 *
 * Limitations:
 *   - One device per guest (no sharing without SR-IOV)
 *   - Requires compatible hardware
 *   - Host cannot use device while assigned
 * ===========================================================================
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/eventfd.h>

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/debug.h>
#include <quantavirt/pci.h>
#include <quantavirt/iommu.h>

/* ===========================================================================
 * VFIO Stub Definitions (for non-Linux / freestanding builds)
 * ===========================================================================
 */
#ifndef VFIO_GROUP_SET_CONTAINER

#define VFIO_GET_API_VERSION        0
#define VFIO_API_VERSION            0
#define VFIO_CHECK_EXTENSION        1
#define VFIO_TYPE1_IOMMU            1
#define VFIO_GROUP_SET_CONTAINER    2
#define VFIO_SET_IOMMU              3
#define VFIO_GROUP_GET_STATUS       4
#define VFIO_GROUP_GET_DEVICE_FD    5
#define VFIO_DEVICE_GET_INFO        6
#define VFIO_DEVICE_GET_REGION_INFO 7
#define VFIO_DEVICE_GET_IRQ_INFO    8
#define VFIO_DEVICE_SET_IRQS        9
#define VFIO_DEVICE_RESET           10
#define VFIO_TYPE1v2_IOMMU          11
#define VFIO_IOMMU_MAP_DMA          12
#define VFIO_IOMMU_UNMAP_DMA        13

#define VFIO_DEVICE_FLAGS_RESET     (1 << 0)
#define VFIO_DEVICE_FLAGS_PCI       (1 << 1)
#define VFIO_REGION_INFO_FLAG_READ  (1 << 0)
#define VFIO_REGION_INFO_FLAG_WRITE (1 << 1)
#define VFIO_REGION_INFO_FLAG_MMAP  (1 << 2)
#define VFIO_REGION_INFO_FLAG_CAPS  (1 << 3)
#define VFIO_IRQ_INFO_EVENTFD       (1 << 0)
#define VFIO_IRQ_SET_DATA_EVENTFD   (1 << 0)
#define VFIO_IRQ_SET_ACTION_TRIGGER (1 << 1)
#define VFIO_GROUP_FLAGS_VIABLE     (1 << 0)

#define VFIO_PCI_CONFIG_REGION_INDEX 7
#define VFIO_PCI_BAR0_REGION_INDEX   0
#define VFIO_PCI_INTX_IRQ_INDEX      0
#define VFIO_PCI_MSI_IRQ_INDEX       1
#define VFIO_PCI_MSIX_IRQ_INDEX      2
#define VFIO_PCI_NUM_REGIONS         9
#define VFIO_PCI_NUM_IRQS            3

struct vfio_device_info {
    uint32_t argsz;
    uint32_t flags;
    uint32_t num_regions;
    uint32_t num_irqs;
};

struct vfio_region_info {
    uint32_t argsz;
    uint32_t flags;
    uint32_t index;
    uint32_t cap_offset;
    uint64_t size;
    uint64_t offset;
};

struct vfio_irq_info {
    uint32_t argsz;
    uint32_t flags;
    uint32_t index;
    uint32_t count;
};

struct vfio_irq_set {
    uint32_t argsz;
    uint32_t flags;
    uint32_t index;
    uint32_t start;
    uint32_t count;
};

struct vfio_group_status {
    uint32_t argsz;
    uint32_t flags;
};

#endif /* VFIO_GROUP_SET_CONTAINER */

/* ===========================================================================
 * POSIX Stubs (for non-Linux / freestanding builds)
 * ===========================================================================
 */
#ifndef __linux__

#ifndef O_RDWR
#define O_RDWR      2
#endif
#ifndef O_WRONLY
#define O_WRONLY    1
#endif
#ifndef O_CLOEXEC
#define O_CLOEXEC   0
#endif
#ifndef EFD_CLOEXEC
#define EFD_CLOEXEC 0
#endif

#ifndef PROT_READ
#define PROT_READ   1
#define PROT_WRITE  2
#define MAP_SHARED  1
#define MAP_FAILED  ((void *)-1)
#endif

#ifndef _SSIZE_T_DEFINED
typedef long ssize_t;
#define _SSIZE_T_DEFINED
#endif

static inline int open(const char *path, int flags)
{
    (void)path; (void)flags;
    return -1;
}

static inline int close(int fd)
{
    (void)fd;
    return 0;
}

static inline ssize_t write(int fd, const void *buf, size_t count)
{
    (void)fd; (void)buf; (void)count;
    return -1;
}

static inline ssize_t pread(int fd, void *buf, size_t count, long offset)
{
    (void)fd; (void)buf; (void)count; (void)offset;
    return -1;
}

static inline ssize_t pwrite(int fd, const void *buf, size_t count, long offset)
{
    (void)fd; (void)buf; (void)count; (void)offset;
    return -1;
}

static inline ssize_t readlink(const char *path, char *buf, size_t bufsiz)
{
    (void)path; (void)buf; (void)bufsiz;
    return -1;
}

static inline int ioctl(int fd, unsigned long request, ...)
{
    (void)fd; (void)request;
    return -1;
}

static inline void *mmap(void *addr, size_t len, int prot, int flags,
                          int fd, long off)
{
    (void)addr; (void)len; (void)prot; (void)flags; (void)fd; (void)off;
    return MAP_FAILED;
}

static inline int munmap(void *addr, size_t len)
{
    (void)addr; (void)len;
    return 0;
}

static inline int eventfd(unsigned int initval, int flags)
{
    (void)initval; (void)flags;
    return -1;
}

#endif /* __linux__ */

/* Forward declarations for static functions (pci_device_t is from pci.h) */
static int pt_device_init(pci_device_t *dev);
static void pt_device_reset(pci_device_t *dev);
static void pt_device_destroy(pci_device_t *dev);
/* pt_handle_bar_write forward-declared after passthrough_device_t below */

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

/* VFIO device paths */
#define VFIO_BASE_PATH          "/dev/vfio"
#define VFIO_GROUP_PATH         "/dev/vfio/%d"
#define VFIO_CONTAINER_PATH     "/dev/vfio/vfio"

/* Sysfs paths */
#define PCI_SYSFS_PATH          "/sys/bus/pci/devices"
#define PCI_DRIVER_OVERRIDE     "driver_override"
#define PCI_DRIVER_UNBIND       "driver/unbind"
#define PCI_DRIVER_BIND         "drivers_probe"

/* Config space access types */
#define PT_CONFIG_EMU           0   /* Emulated (filtered) */
#define PT_CONFIG_PASS          1   /* Passed through directly */
#define PT_CONFIG_VIRT          2   /* Virtualized (modified) */

/* BAR mapping types */
#define PT_BAR_UNMAPPED         0   /* Not mapped */
#define PT_BAR_MAPPED           1   /* Mapped to guest */
#define PT_BAR_EMULATED         2   /* Emulated by hypervisor */

/* ===========================================================================
 * Passthrough Device State
 * ===========================================================================
 */

typedef struct pt_bar {
    uint64_t        host_addr;      /* Host physical address */
    uint64_t        guest_addr;     /* Guest physical address */
    uint64_t        size;           /* BAR size */
    void            *host_vaddr;    /* Host virtual mapping (for MMIO) */
    int             type;           /* PT_BAR_* */
    bool            is_io;          /* I/O BAR (vs memory) */
    bool            is_64bit;       /* 64-bit BAR */
    bool            prefetchable;   /* Prefetchable memory */
} pt_bar_t;

typedef struct pt_irq {
    int             host_irq;       /* Host IRQ number */
    int             guest_irq;      /* Guest IRQ number */
    bool            msi_enabled;    /* MSI is active */
    bool            msix_enabled;   /* MSI-X is active */
    int             num_vectors;    /* Number of MSI/MSI-X vectors */
    
    /* MSI-X mapping */
    struct {
        uint64_t    host_addr;
        uint32_t    host_data;
        uint64_t    guest_addr;
        uint32_t    guest_data;
        bool        masked;
    } *msix_vectors;
} pt_irq_t;

typedef struct pt_config_reg {
    uint32_t        offset;
    uint8_t         size;
    uint8_t         type;           /* PT_CONFIG_* */
    uint32_t        mask;           /* Bits to pass through */
    uint32_t        emu_value;      /* Emulated value */
} pt_config_reg_t;

typedef struct passthrough_device {
    /* PCI device (guest view) */
    pci_device_t    *dev;
    
    /* Host device location */
    uint16_t        host_domain;
    uint8_t         host_bus;
    uint8_t         host_slot;
    uint8_t         host_func;
    char            host_bdf[16];   /* "0000:00:00.0" */
    
    /* Host device identifiers */
    uint16_t        host_vendor;
    uint16_t        host_device;
    uint8_t         host_class;
    uint8_t         host_subclass;
    
    /* VFIO handles */
    int             container_fd;
    int             group_fd;
    int             device_fd;
    int             iommu_group;
    
    /* BAR mappings */
    pt_bar_t        bars[6];
    
    /* Interrupt configuration */
    pt_irq_t        irq;
    
    /* Config space handling */
    pt_config_reg_t *config_regs;
    int             num_config_regs;
    uint8_t         config_cache[4096];
    
    /* IOMMU domain */
    void            *iommu_domain;
    
    /* State */
    bool            bound;          /* Device is bound to VFIO */
    bool            configured;     /* Guest has configured device */
    bool            enabled;        /* Device is active */
    
    /* Power state */
    uint8_t         power_state;    /* D0-D3 */
    
    /* Statistics */
    uint64_t        config_reads;
    uint64_t        config_writes;
    uint64_t        mmio_reads;
    uint64_t        mmio_writes;
    uint64_t        interrupts;
    
} passthrough_device_t;

/* Forward declaration (needs passthrough_device_t) */
static void pt_handle_bar_write(passthrough_device_t *pt, int bar, uint32_t val);

/* ===========================================================================
 * Host Device Discovery
 * ===========================================================================
 */

/**
 * Parse PCI BDF (Bus:Device.Function) string
 *
 * @param bdf       BDF string (e.g., "0000:03:00.0")
 * @param domain    Output: PCI domain
 * @param bus       Output: Bus number
 * @param slot      Output: Device/slot number
 * @param func      Output: Function number
 * @return          0 on success
 */
int pt_parse_bdf(const char *bdf, uint16_t *domain, uint8_t *bus,
                 uint8_t *slot, uint8_t *func)
{
    unsigned int d, b, s, f;
    
    if (!bdf || !domain || !bus || !slot || !func) {
        return -EINVAL;
    }
    
    /* Try full format: DDDD:BB:SS.F */
    if (sscanf(bdf, "%x:%x:%x.%x", &d, &b, &s, &f) == 4) {
        *domain = d;
        *bus = b;
        *slot = s;
        *func = f;
        return 0;
    }
    
    /* Try short format: BB:SS.F (assume domain 0) */
    if (sscanf(bdf, "%x:%x.%x", &b, &s, &f) == 3) {
        *domain = 0;
        *bus = b;
        *slot = s;
        *func = f;
        return 0;
    }
    
    return -EINVAL;
}

/**
 * Format PCI BDF string
 */
void pt_format_bdf(char *buf, size_t size, uint16_t domain, uint8_t bus,
                   uint8_t slot, uint8_t func)
{
    snprintf(buf, size, "%04x:%02x:%02x.%x", domain, bus, slot, func);
}

/**
 * Get IOMMU group for a device
 *
 * @param domain    PCI domain
 * @param bus       Bus number
 * @param slot      Device number
 * @param func      Function number
 * @return          IOMMU group number or negative on error
 */
int pt_get_iommu_group(uint16_t domain, uint8_t bus, uint8_t slot, uint8_t func)
{
    char path[256];
    char link[256];
    ssize_t len;
    char *group_str;
    int group;
    
    snprintf(path, sizeof(path), 
             "%s/%04x:%02x:%02x.%x/iommu_group",
             PCI_SYSFS_PATH, domain, bus, slot, func);
    
    /* Read symlink to get group path */
    len = readlink(path, link, sizeof(link) - 1);
    if (len < 0) {
        pr_err("pt: Cannot read IOMMU group for %04x:%02x:%02x.%x: %d\n",
               domain, bus, slot, func, (int)len);
        return -ENODEV;
    }
    link[len] = '\0';
    
    /* Extract group number from path like "../../../kernel/iommu_groups/13" */
    group_str = strrchr(link, '/');
    if (!group_str) {
        return -EINVAL;
    }
    
    group = atoi(group_str + 1);
    
    pr_debug("pt: Device %04x:%02x:%02x.%x is in IOMMU group %d\n",
             domain, bus, slot, func, group);
    
    return group;
}

/* ===========================================================================
 * VFIO Setup
 * ===========================================================================
 */

/**
 * Unbind device from host driver
 */
static int pt_unbind_driver(passthrough_device_t *pt)
{
    char path[256];
    int fd, ret;
    
    /* Set driver_override to vfio-pci */
    snprintf(path, sizeof(path), "%s/%s/%s",
             PCI_SYSFS_PATH, pt->host_bdf, PCI_DRIVER_OVERRIDE);
    
    fd = open(path, O_WRONLY);
    if (fd >= 0) {
        const char *driver = "vfio-pci";
        write(fd, driver, strlen(driver));
        close(fd);
    }
    
    /* Unbind from current driver */
    snprintf(path, sizeof(path), "%s/%s/%s",
             PCI_SYSFS_PATH, pt->host_bdf, PCI_DRIVER_UNBIND);
    
    fd = open(path, O_WRONLY);
    if (fd >= 0) {
        write(fd, pt->host_bdf, strlen(pt->host_bdf));
        close(fd);
    }
    
    /* Bind to vfio-pci */
    snprintf(path, sizeof(path), "/sys/bus/pci/%s",
             PCI_DRIVER_BIND);
    
    fd = open(path, O_WRONLY);
    if (fd >= 0) {
        write(fd, pt->host_bdf, strlen(pt->host_bdf));
        close(fd);
    }
    
    return 0;
}

/**
 * Open VFIO container and group
 */
static int pt_open_vfio(passthrough_device_t *pt)
{
    char group_path[64];
    int ret;
    
    /* Open container */
    pt->container_fd = open(VFIO_CONTAINER_PATH, O_RDWR);
    if (pt->container_fd < 0) {
        pr_err("pt: Cannot open VFIO container: %d\n", pt->container_fd);
        return pt->container_fd;
    }
    
    /* Check VFIO API version */
    ret = ioctl(pt->container_fd, VFIO_GET_API_VERSION);
    if (ret != VFIO_API_VERSION) {
        pr_err("pt: VFIO API version mismatch: %d vs %d\n",
               ret, VFIO_API_VERSION);
        close(pt->container_fd);
        return -EINVAL;
    }
    
    /* Check IOMMU type support */
    ret = ioctl(pt->container_fd, VFIO_CHECK_EXTENSION, VFIO_TYPE1_IOMMU);
    if (ret != 1) {
        pr_err("pt: VFIO Type1 IOMMU not supported\n");
        close(pt->container_fd);
        return -ENOTSUP;
    }
    
    /* Open IOMMU group */
    snprintf(group_path, sizeof(group_path), VFIO_GROUP_PATH, pt->iommu_group);
    
    pt->group_fd = open(group_path, O_RDWR);
    if (pt->group_fd < 0) {
        pr_err("pt: Cannot open VFIO group %d: %d\n", 
               pt->iommu_group, pt->group_fd);
        close(pt->container_fd);
        return pt->group_fd;
    }
    
    /* Check group viability */
    struct vfio_group_status group_status = { 
        .argsz = sizeof(group_status) 
    };
    
    ret = ioctl(pt->group_fd, VFIO_GROUP_GET_STATUS, &group_status);
    if (ret < 0) {
        pr_err("pt: Cannot get group status: %d\n", ret);
        close(pt->group_fd);
        close(pt->container_fd);
        return ret;
    }
    
    if (!(group_status.flags & VFIO_GROUP_FLAGS_VIABLE)) {
        pr_err("pt: VFIO group %d is not viable\n", pt->iommu_group);
        close(pt->group_fd);
        close(pt->container_fd);
        return -EINVAL;
    }
    
    /* Set container for group */
    ret = ioctl(pt->group_fd, VFIO_GROUP_SET_CONTAINER, &pt->container_fd);
    if (ret < 0) {
        pr_err("pt: Cannot set container for group: %d\n", ret);
        close(pt->group_fd);
        close(pt->container_fd);
        return ret;
    }
    
    /* Enable IOMMU */
    ret = ioctl(pt->container_fd, VFIO_SET_IOMMU, VFIO_TYPE1_IOMMU);
    if (ret < 0) {
        pr_err("pt: Cannot set IOMMU type: %d\n", ret);
        close(pt->group_fd);
        close(pt->container_fd);
        return ret;
    }
    
    /* Get device fd */
    pt->device_fd = ioctl(pt->group_fd, VFIO_GROUP_GET_DEVICE_FD, pt->host_bdf);
    if (pt->device_fd < 0) {
        pr_err("pt: Cannot get device fd for %s: %d\n", 
               pt->host_bdf, pt->device_fd);
        close(pt->group_fd);
        close(pt->container_fd);
        return pt->device_fd;
    }
    
    pr_info("pt: Opened VFIO device %s (container=%d, group=%d, device=%d)\n",
            pt->host_bdf, pt->container_fd, pt->group_fd, pt->device_fd);
    
    return 0;
}

/* ===========================================================================
 * Device Information
 * ===========================================================================
 */

/**
 * Read device information from VFIO
 */
static int pt_read_device_info(passthrough_device_t *pt)
{
    struct vfio_device_info dev_info = {
        .argsz = sizeof(dev_info)
    };
    struct vfio_region_info reg_info;
    int ret;
    uint32_t i;
    
    ret = ioctl(pt->device_fd, VFIO_DEVICE_GET_INFO, &dev_info);
    if (ret < 0) {
        return ret;
    }
    
    pr_info("pt: Device info: flags=0x%x, num_regions=%d, num_irqs=%d\n",
            dev_info.flags, dev_info.num_regions, dev_info.num_irqs);
    
    /* Read BAR information */
    for (i = 0; i < 6 && i < dev_info.num_regions; i++) {
        memset(&reg_info, 0, sizeof(reg_info));
        reg_info.argsz = sizeof(reg_info);
        reg_info.index = VFIO_PCI_BAR0_REGION_INDEX + i;
        
        ret = ioctl(pt->device_fd, VFIO_DEVICE_GET_REGION_INFO, &reg_info);
        if (ret < 0) {
            continue;
        }
        
        if (reg_info.size == 0) {
            continue;
        }
        
        pt->bars[i].size = reg_info.size;
        pt->bars[i].host_addr = reg_info.offset;
        pt->bars[i].is_io = (reg_info.flags & VFIO_REGION_INFO_FLAG_CAPS) ? false : true;
        
        pr_debug("pt: BAR%d: size=0x%lx offset=0x%lx flags=0x%x\n",
                 i, reg_info.size, reg_info.offset, reg_info.flags);
    }
    
    /* Read config space */
    memset(&reg_info, 0, sizeof(reg_info));
    reg_info.argsz = sizeof(reg_info);
    reg_info.index = VFIO_PCI_CONFIG_REGION_INDEX;
    
    ret = ioctl(pt->device_fd, VFIO_DEVICE_GET_REGION_INFO, &reg_info);
    if (ret == 0 && reg_info.size > 0) {
        /* Read config space */
        pread(pt->device_fd, pt->config_cache, 
              sizeof(pt->config_cache), reg_info.offset);
        
        pt->host_vendor = *(uint16_t *)&pt->config_cache[PCI_VENDOR_ID];
        pt->host_device = *(uint16_t *)&pt->config_cache[PCI_DEVICE_ID];
        pt->host_class = pt->config_cache[PCI_CLASS];
        pt->host_subclass = pt->config_cache[PCI_SUBCLASS];
        
        pr_info("pt: Device %04x:%04x class %02x:%02x\n",
                pt->host_vendor, pt->host_device,
                pt->host_class, pt->host_subclass);
    }
    
    return 0;
}

/* ===========================================================================
 * Config Space Handling
 * ===========================================================================
 */

/**
 * Read config space (pass through to host with filtering)
 */
static uint32_t pt_config_read(pci_device_t *dev, uint32_t offset, int size)
{
    passthrough_device_t *pt = (passthrough_device_t *)dev->priv;
    uint32_t val;
    struct vfio_region_info reg_info = {
        .argsz = sizeof(reg_info),
        .index = VFIO_PCI_CONFIG_REGION_INDEX
    };
    
    if (!pt || pt->device_fd < 0) {
        return 0xFFFFFFFF;
    }
    
    pt->config_reads++;
    
    /* Read from host device */
    if (ioctl(pt->device_fd, VFIO_DEVICE_GET_REGION_INFO, &reg_info) == 0) {
        pread(pt->device_fd, &val, size, reg_info.offset + offset);
    } else {
        /* Fall back to cache */
        switch (size) {
        case 1: val = pt->config_cache[offset]; break;
        case 2: val = *(uint16_t *)&pt->config_cache[offset]; break;
        case 4: val = *(uint32_t *)&pt->config_cache[offset]; break;
        default: val = 0xFFFFFFFF;
        }
    }
    
    /* Apply filtering/emulation for certain registers */
    switch (offset) {
    case PCI_COMMAND:
        /* Always report capabilities as seen by guest */
        break;
        
    case PCI_INTERRUPT_LINE:
        /* Return guest IRQ, not host */
        val = (val & ~0xFF) | pt->irq.guest_irq;
        break;
    }
    
    return val;
}

/**
 * Write config space (pass through to host with filtering)
 */
static void pt_config_write(pci_device_t *dev, uint32_t offset, 
                            uint32_t val, int size)
{
    passthrough_device_t *pt = (passthrough_device_t *)dev->priv;
    struct vfio_region_info reg_info = {
        .argsz = sizeof(reg_info),
        .index = VFIO_PCI_CONFIG_REGION_INDEX
    };
    
    if (!pt || pt->device_fd < 0) {
        return;
    }
    
    pt->config_writes++;
    
    /* Filter/modify certain writes */
    switch (offset) {
    case PCI_COMMAND:
        /* Track enable state */
        pt->enabled = (val & (PCI_CMD_IO_SPACE | PCI_CMD_MEM_SPACE)) != 0;
        break;
        
    case PCI_INTERRUPT_LINE:
        /* Store guest IRQ but don't write to host */
        pt->irq.guest_irq = val & 0xFF;
        return;
        
    case PCI_BAR0:
    case PCI_BAR0 + 4:
    case PCI_BAR0 + 8:
    case PCI_BAR0 + 12:
    case PCI_BAR0 + 16:
    case PCI_BAR0 + 20:
        /* BAR programming - handle specially */
        pt_handle_bar_write(pt, (offset - PCI_BAR0) / 4, val);
        return;
    }
    
    /* Pass through to host */
    if (ioctl(pt->device_fd, VFIO_DEVICE_GET_REGION_INFO, &reg_info) == 0) {
        pwrite(pt->device_fd, &val, size, reg_info.offset + offset);
    }
    
    /* Update cache */
    switch (size) {
    case 1: pt->config_cache[offset] = val; break;
    case 2: *(uint16_t *)&pt->config_cache[offset] = val; break;
    case 4: *(uint32_t *)&pt->config_cache[offset] = val; break;
    }
}

/* ===========================================================================
 * BAR Handling
 * ===========================================================================
 */

/**
 * Handle BAR write from guest
 */
static void pt_handle_bar_write(passthrough_device_t *pt, int bar, uint32_t val)
{
    pt_bar_t *b = &pt->bars[bar];
    
    if (b->size == 0) {
        return;  /* BAR not present */
    }
    
    /* Check if this is a size probe (all 1s) */
    if (val == 0xFFFFFFFF) {
        /* Return size mask */
        return;
    }
    
    /* Update guest address */
    uint64_t old_guest_addr = b->guest_addr;
    if (b->is_io) {
        b->guest_addr = val & PCI_BAR_IO_ADDR_MASK;
    } else {
        b->guest_addr = val & PCI_BAR_MEM_ADDR_MASK;
    }

    pr_debug("pt: BAR%d guest address set to 0x%lx\n", bar, b->guest_addr);

    /* Move the IOMMU mapping: drop the OLD guest address (it used to unmap
     * the new one, leaving a stale guest->device-BAR mapping behind). */
    if (b->type == PT_BAR_MAPPED && pt->iommu_domain &&
        old_guest_addr != b->guest_addr) {
        if (old_guest_addr)
            iommu_unmap(pt->iommu_domain, old_guest_addr, b->size);
        iommu_map(pt->iommu_domain, b->guest_addr, b->host_addr, b->size,
                  IOMMU_READ | IOMMU_WRITE);
    }
}

/* ===========================================================================
 * Interrupt Handling
 * ===========================================================================
 */

/**
 * Enable MSI-X for passthrough device
 */
static int pt_enable_msix(passthrough_device_t *pt, int num_vectors)
{
    struct vfio_irq_set *irq_set;
    int *fds;
    size_t size;
    int i, ret;
    
    size = sizeof(*irq_set) + num_vectors * sizeof(int);
    irq_set = kzalloc(size, GFP_KERNEL);
    if (!irq_set) {
        return -ENOMEM;
    }
    
    fds = (int *)(irq_set + 1);
    
    /* Create eventfds for each vector */
    for (i = 0; i < num_vectors; i++) {
        fds[i] = eventfd(0, EFD_CLOEXEC);
        if (fds[i] < 0) {
            ret = fds[i];
            goto cleanup;
        }
    }
    
    /* Configure VFIO to use these eventfds */
    irq_set->argsz = size;
    irq_set->flags = VFIO_IRQ_SET_DATA_EVENTFD | VFIO_IRQ_SET_ACTION_TRIGGER;
    irq_set->index = VFIO_PCI_MSIX_IRQ_INDEX;
    irq_set->start = 0;
    irq_set->count = num_vectors;
    
    ret = ioctl(pt->device_fd, VFIO_DEVICE_SET_IRQS, irq_set);
    if (ret < 0) {
        pr_err("pt: Failed to set MSI-X IRQs: %d\n", ret);
        goto cleanup;
    }
    
    pt->irq.msix_enabled = true;
    pt->irq.num_vectors = num_vectors;
    
    pr_info("pt: Enabled MSI-X with %d vectors\n", num_vectors);
    
    kfree(irq_set);
    return 0;
    
cleanup:
    for (i = 0; i < num_vectors && fds[i] >= 0; i++) {
        close(fds[i]);
    }
    kfree(irq_set);
    return ret;
}

/* ===========================================================================
 * Device Operations
 * ===========================================================================
 */

static const pci_device_ops_t pt_device_ops = {
    .config_read = pt_config_read,
    .config_write = pt_config_write,
    .init = pt_device_init,
    .reset = pt_device_reset,
    .destroy = pt_device_destroy,
};

static int pt_device_init(pci_device_t *dev)
{
    /* Initialization handled during pt_device_create */
    return 0;
}

static void pt_device_reset(pci_device_t *dev)
{
    passthrough_device_t *pt = (passthrough_device_t *)dev->priv;
    
    if (!pt || pt->device_fd < 0) {
        return;
    }
    
    /* Reset physical device */
    ioctl(pt->device_fd, VFIO_DEVICE_RESET);
    
    /* Re-read config space */
    pt_read_device_info(pt);
    
    pr_info("pt: Reset device %s\n", pt->host_bdf);
}

static void pt_device_destroy(pci_device_t *dev)
{
    passthrough_device_t *pt = (passthrough_device_t *)dev->priv;
    int i;
    
    if (!pt) {
        return;
    }
    
    /* Unmap BARs */
    for (i = 0; i < 6; i++) {
        if (pt->bars[i].host_vaddr) {
            munmap(pt->bars[i].host_vaddr, pt->bars[i].size);
        }
    }
    
    /* Close VFIO handles */
    if (pt->device_fd >= 0) {
        close(pt->device_fd);
    }
    if (pt->group_fd >= 0) {
        close(pt->group_fd);
    }
    if (pt->container_fd >= 0) {
        close(pt->container_fd);
    }
    
    /* Free MSI-X vector info */
    if (pt->irq.msix_vectors) {
        kfree(pt->irq.msix_vectors);
    }
    
    pr_info("pt: Destroyed passthrough device %s\n", pt->host_bdf);
    
    kfree(pt);
    dev->priv = NULL;
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

/**
 * Create a passthrough device
 *
 * @param host_bdf  Host device BDF (e.g., "0000:03:00.0")
 * @return          PCI device for registration, or NULL on error
 */
pci_device_t *pt_device_create(const char *host_bdf)
{
    passthrough_device_t *pt;
    pci_device_t *dev;
    int ret;
    
    pt = kzalloc(sizeof(passthrough_device_t), GFP_KERNEL);
    if (!pt) {
        return NULL;
    }
    
    /* Parse BDF */
    ret = pt_parse_bdf(host_bdf, &pt->host_domain, &pt->host_bus,
                       &pt->host_slot, &pt->host_func);
    if (ret < 0) {
        pr_err("pt: Invalid BDF: %s\n", host_bdf);
        kfree(pt);
        return NULL;
    }
    
    pt_format_bdf(pt->host_bdf, sizeof(pt->host_bdf),
                  pt->host_domain, pt->host_bus, pt->host_slot, pt->host_func);
    
    /* Get IOMMU group */
    pt->iommu_group = pt_get_iommu_group(pt->host_domain, pt->host_bus,
                                         pt->host_slot, pt->host_func);
    if (pt->iommu_group < 0) {
        pr_err("pt: Device %s has no IOMMU group\n", pt->host_bdf);
        kfree(pt);
        return NULL;
    }
    
    pt->container_fd = -1;
    pt->group_fd = -1;
    pt->device_fd = -1;
    
    /* Unbind from host driver */
    ret = pt_unbind_driver(pt);
    if (ret < 0) {
        pr_warn("pt: Failed to unbind driver: %d\n", ret);
        /* Continue anyway */
    }
    
    /* Open VFIO */
    ret = pt_open_vfio(pt);
    if (ret < 0) {
        kfree(pt);
        return NULL;
    }
    
    /* Read device info */
    ret = pt_read_device_info(pt);
    if (ret < 0) {
        close(pt->device_fd);
        close(pt->group_fd);
        close(pt->container_fd);
        kfree(pt);
        return NULL;
    }
    
    /* Create PCI device */
    dev = pci_device_alloc(pt->host_bdf, pt->host_vendor, pt->host_device,
                           pt->host_class, pt->host_subclass, &pt_device_ops);
    if (!dev) {
        close(pt->device_fd);
        close(pt->group_fd);
        close(pt->container_fd);
        kfree(pt);
        return NULL;
    }

    dev->priv = pt;
    dev->is_passthrough = true;
    pt->dev = dev;
    pt->bound = true;

    /* Copy config space to device */
    memcpy(dev->config, pt->config_cache, 256);
    
    /* Setup BARs */
    for (int i = 0; i < 6; i++) {
        if (pt->bars[i].size > 0) {
            if (pt->bars[i].is_io) {
                pci_bar_setup_io(dev, i, pt->bars[i].size);
            } else {
                pci_bar_setup_mem(dev, i, pt->bars[i].size, false, false);
            }
            pt->bars[i].type = PT_BAR_MAPPED;
        }
    }
    
    pr_info("pt: Created passthrough device %s (%04x:%04x)\n",
            pt->host_bdf, pt->host_vendor, pt->host_device);
    
    return dev;
}

/**
 * Dump passthrough device info
 */
void pt_device_dump(pci_device_t *dev)
{
    passthrough_device_t *pt;
    int i;
    
    if (!dev || !dev->priv) {
        return;
    }
    
    pt = (passthrough_device_t *)dev->priv;
    
    pr_info("Passthrough Device: %s\n", pt->host_bdf);
    pr_info("  Vendor: %04x  Device: %04x\n", pt->host_vendor, pt->host_device);
    pr_info("  IOMMU Group: %d\n", pt->iommu_group);
    pr_info("  State: %s\n", pt->enabled ? "enabled" : "disabled");
    pr_info("  Config R/W: %lu/%lu\n", pt->config_reads, pt->config_writes);
    pr_info("  MMIO R/W: %lu/%lu\n", pt->mmio_reads, pt->mmio_writes);
    pr_info("  Interrupts: %lu\n", pt->interrupts);

    for (i = 0; i < 6; i++) {
        if (pt->bars[i].size > 0) {
            pr_info("  BAR%d: host=0x%lx guest=0x%lx size=0x%lx %s\n",
                    i, pt->bars[i].host_addr, pt->bars[i].guest_addr,
                    pt->bars[i].size,
                    pt->bars[i].is_io ? "I/O" : "MEM");
        }
    }
}
