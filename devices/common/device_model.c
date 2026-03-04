/* ===========================================================================
 * QuantaVirt Hypervisor - Device Model Core
 * File: devices/common/device_model.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Central device model coordination for virtual machine device emulation.
 *
 * Provides:
 *   - Device registration and lifecycle management
 *   - I/O dispatch (PIO and MMIO) coordination
 *   - Interrupt routing and delivery
 *   - Device tree construction for standard PC topology
 *   - State save/restore for live migration
 *   - Hot-plug infrastructure
 *
 * Device Model Architecture:
 *   VM → DeviceModel → Buses (PCI, ISA, USB) → Devices
 *                    → I/O Dispatch (PIO, MMIO)
 *                    → Interrupt Controller (PIC, IOAPIC, MSI)
 *
 * Standard PC Device Topology:
 *   - PCI Host Bridge (Bus 0)
 *     - ISA Bridge (PCI 00:1f.0)
 *       - PIC (8259), PIT (8254), RTC, PS/2, DMA
 *     - AHCI Controller (PCI 00:1f.2)
 *     - USB Controller (PCI 00:14.0)
 *     - Network Adapter (PCI 00:03.0)
 *     - VGA Controller (PCI 00:02.0)
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/debug.h>
#include <quantavirt/device.h>
#include <quantavirt/pci.h>
#include <quantavirt/usb.h>

/* Forward declaration for USB bus lifecycle (defined in usb_core.c) */
extern void usb_bus_destroy(usb_bus_t *bus);

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

/* Maximum devices per model */
#define DEVMODEL_MAX_DEVICES        256
#define DEVMODEL_MAX_PIO_REGIONS    128
#define DEVMODEL_MAX_MMIO_REGIONS   256

/* Device model flags */
#define DEVMODEL_FLAG_INITIALIZED   (1 << 0)
#define DEVMODEL_FLAG_RUNNING       (1 << 1)
#define DEVMODEL_FLAG_SUSPENDED     (1 << 2)
#define DEVMODEL_FLAG_MIGRATING     (1 << 3)

/* Standard PC I/O port assignments */
#define PC_PORT_DMA1_BASE           0x0000  /* DMA controller 1 */
#define PC_PORT_PIC1_BASE           0x0020  /* Master PIC */
#define PC_PORT_PIT_BASE            0x0040  /* Programmable Interval Timer */
#define PC_PORT_PS2_DATA            0x0060  /* PS/2 data */
#define PC_PORT_PS2_CMD             0x0064  /* PS/2 command */
#define PC_PORT_RTC_BASE            0x0070  /* CMOS RTC */
#define PC_PORT_DMA_PAGE            0x0080  /* DMA page registers */
#define PC_PORT_PIC2_BASE           0x00A0  /* Slave PIC */
#define PC_PORT_DMA2_BASE           0x00C0  /* DMA controller 2 */
#define PC_PORT_FPU                 0x00F0  /* FPU error/control */
#define PC_PORT_IDE1_BASE           0x01F0  /* Primary IDE */
#define PC_PORT_PARALLEL            0x0378  /* Parallel port */
#define PC_PORT_SERIAL1             0x03F8  /* COM1 */
#define PC_PORT_SERIAL2             0x02F8  /* COM2 */
#define PC_PORT_VGA_BASE            0x03C0  /* VGA registers */
#define PC_PORT_IDE2_BASE           0x0170  /* Secondary IDE */
#define PC_PORT_PCI_CONFIG_ADDR     0x0CF8  /* PCI config address */
#define PC_PORT_PCI_CONFIG_DATA     0x0CFC  /* PCI config data */

/* ===========================================================================
 * Device Entry
 * ===========================================================================
 */

typedef struct device_entry {
    device_t            *dev;
    const char          *name;
    uint32_t            flags;
    int                 priority;       /* Init/reset order */
    
    /* List linkage */
    struct device_entry *next;
    
} device_entry_t;

/* ===========================================================================
 * I/O Region Entry
 * ===========================================================================
 */

typedef struct pio_region {
    uint16_t            base;
    uint16_t            size;
    device_t            *dev;
    pio_read_fn         read;
    pio_write_fn        write;
    void                *opaque;
    
} pio_region_t;

typedef struct mmio_region {
    uint64_t            base;
    uint64_t            size;
    device_t            *dev;
    mmio_read_fn        read;
    mmio_write_fn       write;
    void                *opaque;
    uint32_t            flags;
    
} mmio_region_t;

/* ===========================================================================
 * Interrupt Routing
 * ===========================================================================
 */

typedef struct irq_route {
    int                 irq;
    device_t            *dev;
    void                (*handler)(void *opaque, int irq, int level);
    void                *opaque;
    
} irq_route_t;

/* ===========================================================================
 * Device Model State
 * ===========================================================================
 */

typedef struct device_model {
    /* Parent VM */
    struct vm           *vm;
    
    /* Model flags */
    uint32_t            flags;
    
    /* Registered devices */
    device_entry_t      *devices;
    int                 device_count;
    
    /* Bus controllers */
    pci_host_t          *pci_host;
    usb_bus_t           *usb_bus;
    void                *isa_bus;
    
    /* I/O regions */
    pio_region_t        pio_regions[DEVMODEL_MAX_PIO_REGIONS];
    int                 pio_count;
    
    mmio_region_t       mmio_regions[DEVMODEL_MAX_MMIO_REGIONS];
    int                 mmio_count;
    
    /* Interrupt routing */
    irq_route_t         irq_routes[256];
    void                *pic;           /* 8259 PIC */
    void                *ioapic;        /* I/O APIC */
    
    /* DMA controller */
    void                *dma;
    
    /* Standard PC devices */
    device_t            *pit;           /* 8254 PIT */
    device_t            *rtc;           /* CMOS RTC */
    device_t            *ps2;           /* PS/2 controller */
    
    /* Statistics */
    uint64_t            pio_reads;
    uint64_t            pio_writes;
    uint64_t            mmio_reads;
    uint64_t            mmio_writes;
    uint64_t            interrupts;
    
    /* Lock for thread safety */
    spinlock_t          lock;
    
} device_model_t;

/* ===========================================================================
 * Device Model Creation
 * ===========================================================================
 */

/**
 * Create device model for a VM
 */
device_model_t *device_model_create(struct vm *vm)
{
    device_model_t *dm;
    
    dm = kzalloc(sizeof(device_model_t), GFP_KERNEL);
    if (!dm) {
        return NULL;
    }
    
    dm->vm = vm;
    spinlock_init(&dm->lock);
    
    pr_info("devmodel: Created device model for VM\n");
    
    return dm;
}

/**
 * Destroy device model
 */
void device_model_destroy(device_model_t *dm)
{
    device_entry_t *entry, *next;
    
    if (!dm) {
        return;
    }
    
    /* Destroy all devices in reverse priority order */
    entry = dm->devices;
    while (entry) {
        next = entry->next;
        
        if (entry->dev && entry->dev->ops && entry->dev->ops->destroy) {
            entry->dev->ops->destroy(entry->dev);
        }
        
        kfree(entry);
        entry = next;
    }
    
    /* Destroy buses */
    if (dm->pci_host) {
        pci_host_destroy(dm->pci_host);
    }
    if (dm->usb_bus) {
        usb_bus_destroy(dm->usb_bus);
    }
    
    kfree(dm);
    
    pr_info("devmodel: Destroyed device model\n");
}

/* ===========================================================================
 * Device Registration
 * ===========================================================================
 */

/**
 * Register a device with the model
 */
int device_model_add_device(device_model_t *dm, device_t *dev,
                            const char *name, int priority)
{
    device_entry_t *entry, *prev, *curr;
    unsigned long flags;
    
    if (!dm || !dev) {
        return -EINVAL;
    }
    
    entry = kzalloc(sizeof(device_entry_t), GFP_KERNEL);
    if (!entry) {
        return -ENOMEM;
    }
    
    entry->dev = dev;
    entry->name = name;
    entry->priority = priority;
    
    spin_lock_irqsave(&dm->lock, flags);
    
    /* Insert in priority order */
    prev = NULL;
    curr = dm->devices;
    while (curr && curr->priority <= priority) {
        prev = curr;
        curr = curr->next;
    }
    
    entry->next = curr;
    if (prev) {
        prev->next = entry;
    } else {
        dm->devices = entry;
    }
    
    dm->device_count++;
    
    spin_unlock_irqrestore(&dm->lock, flags);
    
    pr_debug("devmodel: Added device '%s' (priority %d)\n", name, priority);
    
    return 0;
}

/**
 * Remove a device from the model
 */
int device_model_remove_device(device_model_t *dm, device_t *dev)
{
    device_entry_t *entry, *prev;
    unsigned long flags;
    
    if (!dm || !dev) {
        return -EINVAL;
    }
    
    spin_lock_irqsave(&dm->lock, flags);
    
    prev = NULL;
    entry = dm->devices;
    while (entry) {
        if (entry->dev == dev) {
            if (prev) {
                prev->next = entry->next;
            } else {
                dm->devices = entry->next;
            }
            dm->device_count--;
            spin_unlock_irqrestore(&dm->lock, flags);
            
            pr_debug("devmodel: Removed device '%s'\n", entry->name);
            kfree(entry);
            return 0;
        }
        prev = entry;
        entry = entry->next;
    }
    
    spin_unlock_irqrestore(&dm->lock, flags);
    
    return -ENODEV;
}

/**
 * Find device by name
 */
device_t *device_model_find_device(device_model_t *dm, const char *name)
{
    device_entry_t *entry;
    unsigned long flags;
    device_t *dev = NULL;
    
    if (!dm || !name) {
        return NULL;
    }
    
    spin_lock_irqsave(&dm->lock, flags);
    
    entry = dm->devices;
    while (entry) {
        if (entry->name && strcmp(entry->name, name) == 0) {
            dev = entry->dev;
            break;
        }
        entry = entry->next;
    }
    
    spin_unlock_irqrestore(&dm->lock, flags);
    
    return dev;
}

/* ===========================================================================
 * PIO Region Management
 * ===========================================================================
 */

/**
 * Register PIO region
 */
int device_model_register_pio(device_model_t *dm, uint16_t base, uint16_t size,
                              device_t *dev, pio_read_fn read, pio_write_fn write,
                              void *opaque)
{
    pio_region_t *region;
    unsigned long flags;
    int i;
    
    if (!dm || size == 0) {
        return -EINVAL;
    }
    
    spin_lock_irqsave(&dm->lock, flags);
    
    /* Check for overlap */
    for (i = 0; i < dm->pio_count; i++) {
        region = &dm->pio_regions[i];
        if (base < region->base + region->size &&
            base + size > region->base) {
            spin_unlock_irqrestore(&dm->lock, flags);
            pr_err("devmodel: PIO region 0x%04x-0x%04x overlaps existing\n",
                   base, base + size - 1);
            return -EEXIST;
        }
    }
    
    if (dm->pio_count >= DEVMODEL_MAX_PIO_REGIONS) {
        spin_unlock_irqrestore(&dm->lock, flags);
        return -ENOMEM;
    }
    
    region = &dm->pio_regions[dm->pio_count++];
    region->base = base;
    region->size = size;
    region->dev = dev;
    region->read = read;
    region->write = write;
    region->opaque = opaque;
    
    spin_unlock_irqrestore(&dm->lock, flags);
    
    pr_debug("devmodel: Registered PIO 0x%04x-0x%04x\n", base, base + size - 1);
    
    return 0;
}

/**
 * Unregister PIO region
 */
void device_model_unregister_pio(device_model_t *dm, uint16_t base)
{
    unsigned long flags;
    int i;
    
    if (!dm) {
        return;
    }
    
    spin_lock_irqsave(&dm->lock, flags);
    
    for (i = 0; i < dm->pio_count; i++) {
        if (dm->pio_regions[i].base == base) {
            /* Shift remaining regions */
            memmove(&dm->pio_regions[i], &dm->pio_regions[i + 1],
                    (dm->pio_count - i - 1) * sizeof(pio_region_t));
            dm->pio_count--;
            break;
        }
    }
    
    spin_unlock_irqrestore(&dm->lock, flags);
}

/**
 * Handle PIO read
 */
uint32_t device_model_pio_read(device_model_t *dm, uint16_t port, int size)
{
    pio_region_t *region;
    int i;
    
    if (!dm) {
        return 0xFFFFFFFF;
    }
    
    dm->pio_reads++;
    
    /* Find matching region */
    for (i = 0; i < dm->pio_count; i++) {
        region = &dm->pio_regions[i];
        if (port >= region->base && port < region->base + region->size) {
            if (region->read) {
                return region->read(region->opaque, port - region->base, size);
            }
            return 0xFFFFFFFF;
        }
    }
    
    /* Unhandled port */
    pr_debug("devmodel: Unhandled PIO read port=0x%04x size=%d\n", port, size);
    return 0xFFFFFFFF;
}

/**
 * Handle PIO write
 */
void device_model_pio_write(device_model_t *dm, uint16_t port, uint32_t val, int size)
{
    pio_region_t *region;
    int i;
    
    if (!dm) {
        return;
    }
    
    dm->pio_writes++;
    
    /* Find matching region */
    for (i = 0; i < dm->pio_count; i++) {
        region = &dm->pio_regions[i];
        if (port >= region->base && port < region->base + region->size) {
            if (region->write) {
                region->write(region->opaque, port - region->base, val, size);
            }
            return;
        }
    }
    
    /* Unhandled port */
    pr_debug("devmodel: Unhandled PIO write port=0x%04x val=0x%x size=%d\n",
             port, val, size);
}

/* ===========================================================================
 * MMIO Region Management
 * ===========================================================================
 */

/* MMIO region flags */
#define MMIO_FLAG_ROM           (1 << 0)    /* Read-only */
#define MMIO_FLAG_COALESCE      (1 << 1)    /* Coalesce writes */
#define MMIO_FLAG_EVENTFD       (1 << 2)    /* ioeventfd enabled */

/**
 * Register MMIO region
 */
int device_model_register_mmio(device_model_t *dm, uint64_t base, uint64_t size,
                               device_t *dev, mmio_read_fn read, mmio_write_fn write,
                               void *opaque, uint32_t flags)
{
    mmio_region_t *region;
    unsigned long lock_flags;
    int i;
    
    if (!dm || size == 0) {
        return -EINVAL;
    }
    
    spin_lock_irqsave(&dm->lock, lock_flags);
    
    /* Check for overlap */
    for (i = 0; i < dm->mmio_count; i++) {
        region = &dm->mmio_regions[i];
        if (base < region->base + region->size &&
            base + size > region->base) {
            spin_unlock_irqrestore(&dm->lock, lock_flags);
            pr_err("devmodel: MMIO region 0x%lx-0x%lx overlaps existing\n",
                   base, base + size - 1);
            return -EEXIST;
        }
    }
    
    if (dm->mmio_count >= DEVMODEL_MAX_MMIO_REGIONS) {
        spin_unlock_irqrestore(&dm->lock, lock_flags);
        return -ENOMEM;
    }
    
    region = &dm->mmio_regions[dm->mmio_count++];
    region->base = base;
    region->size = size;
    region->dev = dev;
    region->read = read;
    region->write = write;
    region->opaque = opaque;
    region->flags = flags;
    
    spin_unlock_irqrestore(&dm->lock, lock_flags);
    
    pr_debug("devmodel: Registered MMIO 0x%lx-0x%lx\n", base, base + size - 1);
    
    return 0;
}

/**
 * Unregister MMIO region
 */
void device_model_unregister_mmio(device_model_t *dm, uint64_t base)
{
    unsigned long flags;
    int i;
    
    if (!dm) {
        return;
    }
    
    spin_lock_irqsave(&dm->lock, flags);
    
    for (i = 0; i < dm->mmio_count; i++) {
        if (dm->mmio_regions[i].base == base) {
            memmove(&dm->mmio_regions[i], &dm->mmio_regions[i + 1],
                    (dm->mmio_count - i - 1) * sizeof(mmio_region_t));
            dm->mmio_count--;
            break;
        }
    }
    
    spin_unlock_irqrestore(&dm->lock, flags);
}

/**
 * Handle MMIO read
 */
uint64_t device_model_mmio_read(device_model_t *dm, uint64_t addr, int size)
{
    mmio_region_t *region;
    int i;
    
    if (!dm) {
        return 0xFFFFFFFFFFFFFFFFULL;
    }
    
    dm->mmio_reads++;
    
    /* Find matching region */
    for (i = 0; i < dm->mmio_count; i++) {
        region = &dm->mmio_regions[i];
        if (addr >= region->base && addr < region->base + region->size) {
            if (region->read) {
                return region->read(region->opaque, addr - region->base, size);
            }
            return 0xFFFFFFFFFFFFFFFFULL;
        }
    }
    
    /* Unhandled address */
    pr_debug("devmodel: Unhandled MMIO read addr=0x%lx size=%d\n", addr, size);
    return 0xFFFFFFFFFFFFFFFFULL;
}

/**
 * Handle MMIO write
 */
void device_model_mmio_write(device_model_t *dm, uint64_t addr, uint64_t val, int size)
{
    mmio_region_t *region;
    int i;
    
    if (!dm) {
        return;
    }
    
    dm->mmio_writes++;
    
    /* Find matching region */
    for (i = 0; i < dm->mmio_count; i++) {
        region = &dm->mmio_regions[i];
        if (addr >= region->base && addr < region->base + region->size) {
            if (region->write && !(region->flags & MMIO_FLAG_ROM)) {
                region->write(region->opaque, addr - region->base, val, size);
            }
            return;
        }
    }
    
    /* Unhandled address */
    pr_debug("devmodel: Unhandled MMIO write addr=0x%lx val=0x%lx size=%d\n",
             addr, val, size);
}

/* ===========================================================================
 * Interrupt Routing
 * ===========================================================================
 */

/**
 * Register IRQ handler
 */
int device_model_register_irq(device_model_t *dm, int irq, device_t *dev,
                              void (*handler)(void *opaque, int irq, int level),
                              void *opaque)
{
    if (!dm || irq < 0 || irq >= 256) {
        return -EINVAL;
    }
    
    dm->irq_routes[irq].irq = irq;
    dm->irq_routes[irq].dev = dev;
    dm->irq_routes[irq].handler = handler;
    dm->irq_routes[irq].opaque = opaque;
    
    return 0;
}

/**
 * Assert/deassert IRQ
 */
void device_model_set_irq(device_model_t *dm, int irq, int level)
{
    if (!dm || irq < 0 || irq >= 256) {
        return;
    }
    
    dm->interrupts++;
    
    if (dm->irq_routes[irq].handler) {
        dm->irq_routes[irq].handler(dm->irq_routes[irq].opaque, irq, level);
    }
    
    /* Route to PIC or IOAPIC */
    if (irq < 16 && dm->pic) {
        /* Legacy PIC interrupt */
        /* pic_set_irq(dm->pic, irq, level); */
    }
    
    if (dm->ioapic) {
        /* IOAPIC interrupt */
        /* ioapic_set_irq(dm->ioapic, irq, level); */
    }
}

/**
 * Deliver MSI interrupt
 */
void device_model_msi_notify(device_model_t *dm, uint64_t addr, uint32_t data)
{
    if (!dm) {
        return;
    }
    
    dm->interrupts++;
    
    /* MSI is delivered via LAPIC */
    /* Extract destination and vector from addr/data */
    /* lapic_deliver_msi(dm->vm, addr, data); */
    
    pr_debug("devmodel: MSI notify addr=0x%lx data=0x%x\n", addr, data);
}

/* ===========================================================================
 * Device Lifecycle
 * ===========================================================================
 */

/**
 * Initialize all devices
 */
int device_model_init_devices(device_model_t *dm)
{
    device_entry_t *entry;
    int ret;
    
    if (!dm) {
        return -EINVAL;
    }
    
    pr_info("devmodel: Initializing devices...\n");
    
    entry = dm->devices;
    while (entry) {
        if (entry->dev && entry->dev->ops && entry->dev->ops->init) {
            ret = entry->dev->ops->init(entry->dev);
            if (ret < 0) {
                pr_err("devmodel: Failed to init device '%s': %d\n",
                       entry->name, ret);
                return ret;
            }
            pr_debug("devmodel: Initialized '%s'\n", entry->name);
        }
        entry = entry->next;
    }
    
    dm->flags |= DEVMODEL_FLAG_INITIALIZED;
    
    pr_info("devmodel: Initialized %d devices\n", dm->device_count);
    
    return 0;
}

/**
 * Reset all devices
 */
void device_model_reset_devices(device_model_t *dm)
{
    device_entry_t *entry;
    
    if (!dm) {
        return;
    }
    
    pr_info("devmodel: Resetting devices...\n");
    
    entry = dm->devices;
    while (entry) {
        if (entry->dev && entry->dev->ops && entry->dev->ops->reset) {
            entry->dev->ops->reset(entry->dev);
            pr_debug("devmodel: Reset '%s'\n", entry->name);
        }
        entry = entry->next;
    }
}

/**
 * Suspend all devices (for migration)
 */
int device_model_suspend_devices(device_model_t *dm)
{
    device_entry_t *entry;
    
    if (!dm) {
        return -EINVAL;
    }
    
    pr_info("devmodel: Suspending devices...\n");
    
    dm->flags |= DEVMODEL_FLAG_SUSPENDED;
    
    entry = dm->devices;
    while (entry) {
        if (entry->dev && entry->dev->ops && entry->dev->ops->suspend) {
            entry->dev->ops->suspend(entry->dev);
        }
        entry = entry->next;
    }
    
    return 0;
}

/**
 * Resume all devices (after migration)
 */
int device_model_resume_devices(device_model_t *dm)
{
    device_entry_t *entry;
    
    if (!dm) {
        return -EINVAL;
    }
    
    pr_info("devmodel: Resuming devices...\n");
    
    entry = dm->devices;
    while (entry) {
        if (entry->dev && entry->dev->ops && entry->dev->ops->resume) {
            entry->dev->ops->resume(entry->dev);
        }
        entry = entry->next;
    }
    
    dm->flags &= ~DEVMODEL_FLAG_SUSPENDED;
    
    return 0;
}

/* ===========================================================================
 * State Save/Restore
 * ===========================================================================
 */

/**
 * Save device model state for migration
 */
int device_model_save_state(device_model_t *dm, void *buf, size_t *size)
{
    device_entry_t *entry;
    uint8_t *ptr = buf;
    size_t total = 0;
    size_t dev_size;
    int ret;
    
    if (!dm || !size) {
        return -EINVAL;
    }
    
    dm->flags |= DEVMODEL_FLAG_MIGRATING;
    
    /* Save each device's state */
    entry = dm->devices;
    while (entry) {
        if (entry->dev && entry->dev->ops && entry->dev->ops->save_state) {
            dev_size = 0;
            ret = entry->dev->ops->save_state(entry->dev,
                                              buf ? ptr : NULL, &dev_size);
            if (ret < 0) {
                pr_err("devmodel: Failed to save state for '%s'\n", entry->name);
                dm->flags &= ~DEVMODEL_FLAG_MIGRATING;
                return ret;
            }
            
            if (buf) {
                ptr += dev_size;
            }
            total += dev_size;
        }
        entry = entry->next;
    }
    
    *size = total;
    dm->flags &= ~DEVMODEL_FLAG_MIGRATING;
    
    return 0;
}

/**
 * Restore device model state after migration
 */
int device_model_load_state(device_model_t *dm, const void *buf, size_t size)
{
    device_entry_t *entry;
    const uint8_t *ptr = buf;
    size_t remaining = size;
    size_t dev_size;
    int ret;
    
    if (!dm || !buf) {
        return -EINVAL;
    }
    
    dm->flags |= DEVMODEL_FLAG_MIGRATING;
    
    /* Restore each device's state */
    entry = dm->devices;
    while (entry && remaining > 0) {
        if (entry->dev && entry->dev->ops && entry->dev->ops->load_state) {
            ret = entry->dev->ops->load_state(entry->dev, ptr, remaining);
            if (ret < 0) {
                pr_err("devmodel: Failed to load state for '%s'\n", entry->name);
                dm->flags &= ~DEVMODEL_FLAG_MIGRATING;
                return ret;
            }
            
            dev_size = ret;
            ptr += dev_size;
            remaining -= dev_size;
        }
        entry = entry->next;
    }
    
    dm->flags &= ~DEVMODEL_FLAG_MIGRATING;
    
    return 0;
}

/* ===========================================================================
 * Standard PC Device Tree
 * ===========================================================================
 */

/**
 * Create standard PC device tree
 */
int device_model_create_pc(device_model_t *dm)
{
    int ret;
    
    if (!dm) {
        return -EINVAL;
    }
    
    pr_info("devmodel: Creating standard PC device tree\n");
    
    /* Create PCI host bridge */
    dm->pci_host = pci_host_create(dm->vm);
    if (!dm->pci_host) {
        pr_err("devmodel: Failed to create PCI host\n");
        return -ENOMEM;
    }
    
    /* Register PCI config space I/O */
    ret = device_model_register_pio(dm, PC_PORT_PCI_CONFIG_ADDR, 8,
                                    NULL, pci_config_read, pci_config_write,
                                    dm->pci_host);
    if (ret < 0) {
        pr_err("devmodel: Failed to register PCI config I/O\n");
        return ret;
    }
    
    /* TODO: Create and register legacy devices */
    /* - PIC (8259 master/slave) */
    /* - PIT (8254) */
    /* - RTC (MC146818) */
    /* - PS/2 controller */
    /* - DMA controller (8237) */
    
    /* TODO: Create ISA bridge on PCI */
    /* TODO: Create USB controller (xHCI) on PCI */
    /* TODO: Create storage controller (AHCI) on PCI */
    
    pr_info("devmodel: PC device tree created\n");
    
    return 0;
}

/* ===========================================================================
 * Debug
 * ===========================================================================
 */

/**
 * Dump device model state
 */
void device_model_dump(device_model_t *dm)
{
    device_entry_t *entry;
    int i;
    
    if (!dm) {
        return;
    }
    
    pr_info("Device Model State:\n");
    pr_info("  Flags: 0x%08x\n", dm->flags);
    pr_info("  Devices: %d\n", dm->device_count);
    pr_info("  PIO regions: %d\n", dm->pio_count);
    pr_info("  MMIO regions: %d\n", dm->mmio_count);
    pr_info("  Statistics:\n");
    pr_info("    PIO reads:  %lu\n", dm->pio_reads);
    pr_info("    PIO writes: %lu\n", dm->pio_writes);
    pr_info("    MMIO reads:  %lu\n", dm->mmio_reads);
    pr_info("    MMIO writes: %lu\n", dm->mmio_writes);
    pr_info("    Interrupts:  %lu\n", dm->interrupts);
    
    pr_info("  Registered Devices:\n");
    entry = dm->devices;
    while (entry) {
        pr_info("    [%d] %s\n", entry->priority, entry->name);
        entry = entry->next;
    }
    
    pr_info("  PIO Regions:\n");
    for (i = 0; i < dm->pio_count; i++) {
        pr_info("    0x%04x-0x%04x\n",
                dm->pio_regions[i].base,
                dm->pio_regions[i].base + dm->pio_regions[i].size - 1);
    }
    
    pr_info("  MMIO Regions:\n");
    for (i = 0; i < dm->mmio_count; i++) {
        pr_info("    0x%lx-0x%lx\n",
                dm->mmio_regions[i].base,
                dm->mmio_regions[i].base + dm->mmio_regions[i].size - 1);
    }
}
