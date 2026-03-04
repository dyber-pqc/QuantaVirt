/* ===========================================================================
 * QuantaVirt Hypervisor - ISA Bus Core
 * File: devices/bus/isa/isa_core.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * ISA (Industry Standard Architecture) bus emulation.
 *
 * The ISA bus is the legacy x86 bus that connects classic PC devices:
 *   - Serial ports (8250 UART)
 *   - Interrupt controllers (8259 PIC)
 *   - Timers (8254 PIT)
 *   - RTC/CMOS
 *   - PS/2 keyboard/mouse controller
 *   - DMA controller (8237)
 *
 * ISA devices use:
 *   - Port I/O (IN/OUT instructions) in the 0x0000-0xFFFF range
 *   - IRQ lines 0-15 (directly wired to PIC)
 *   - DMA channels 0-7
 *
 * This module provides:
 *   - ISA device registration and lifecycle
 *   - IRQ routing to PIC
 *   - Port I/O region management
 *   - DMA channel allocation
 * ===========================================================================
 */

#include <quantavirt/debug.h>
#include <quantavirt/errno.h>
#include <quantavirt/log.h>
#include <quantavirt/mm.h>
#include <quantavirt/types.h>
#include <quantavirt/vm.h>

/* ===========================================================================
 * ISA Constants
 * ===========================================================================
 */

/* ISA IRQ lines */
#define ISA_IRQ_COUNT 16
#define ISA_IRQ_TIMER 0          /* PIT timer */
#define ISA_IRQ_KEYBOARD 1       /* Keyboard */
#define ISA_IRQ_CASCADE 2        /* Cascade from slave PIC */
#define ISA_IRQ_COM2 3           /* COM2/COM4 */
#define ISA_IRQ_COM1 4           /* COM1/COM3 */
#define ISA_IRQ_LPT2 5           /* LPT2 (or sound card) */
#define ISA_IRQ_FLOPPY 6         /* Floppy disk */
#define ISA_IRQ_LPT1 7           /* LPT1 (spurious) */
#define ISA_IRQ_RTC 8            /* RTC */
#define ISA_IRQ_ACPI 9           /* ACPI / redirected IRQ2 */
#define ISA_IRQ_AVAILABLE1 10    /* Available */
#define ISA_IRQ_AVAILABLE2 11    /* Available */
#define ISA_IRQ_MOUSE 12         /* PS/2 mouse */
#define ISA_IRQ_FPU 13           /* FPU / coprocessor */
#define ISA_IRQ_PRIMARY_IDE 14   /* Primary IDE */
#define ISA_IRQ_SECONDARY_IDE 15 /* Secondary IDE */

/* ISA DMA channels */
#define ISA_DMA_COUNT 8
#define ISA_DMA_MEMORY_REFRESH 0 /* Memory refresh (not usable) */
#define ISA_DMA_AVAILABLE1 1     /* Available (8-bit) */
#define ISA_DMA_FLOPPY 2         /* Floppy disk */
#define ISA_DMA_AVAILABLE2 3     /* Available (8-bit) */
#define ISA_DMA_CASCADE 4        /* Cascade (not usable) */
#define ISA_DMA_AVAILABLE3 5     /* Available (16-bit) */
#define ISA_DMA_AVAILABLE4 6     /* Available (16-bit) */
#define ISA_DMA_AVAILABLE5 7     /* Available (16-bit) */

/* Standard ISA port ranges */
#define ISA_PORT_DMA1_BASE 0x0000 /* DMA controller 1 (channels 0-3) */
#define ISA_PORT_DMA1_PAGE 0x0080 /* DMA page registers */
#define ISA_PORT_PIC1_BASE 0x0020 /* Master PIC */
#define ISA_PORT_PIT_BASE 0x0040  /* PIT timer */
#define ISA_PORT_PS2_BASE 0x0060  /* PS/2 controller */
#define ISA_PORT_RTC_BASE 0x0070  /* RTC/CMOS */
#define ISA_PORT_DMA2_BASE 0x00C0 /* DMA controller 2 (channels 4-7) */
#define ISA_PORT_PIC2_BASE 0x00A0 /* Slave PIC */
#define ISA_PORT_FPU_BASE 0x00F0  /* FPU */
#define ISA_PORT_IDE1_BASE 0x01F0 /* Primary IDE */
#define ISA_PORT_GAME_BASE 0x0200 /* Game port */
#define ISA_PORT_IDE2_BASE 0x0170 /* Secondary IDE */
#define ISA_PORT_LPT1_BASE 0x0378 /* LPT1 */
#define ISA_PORT_COM2_BASE 0x02F8 /* COM2 */
#define ISA_PORT_COM1_BASE 0x03F8 /* COM1 */
#define ISA_PORT_FDC_BASE 0x03F0  /* Floppy controller */
#define ISA_PORT_VGA_BASE 0x03C0  /* VGA */

/* ===========================================================================
 * ISA Device Structure
 * ===========================================================================
 */

/* Forward declarations */
struct isa_bus;
struct isa_device;

/* ISA device types */
typedef enum {
    ISA_DEV_TYPE_UNKNOWN = 0,
    ISA_DEV_TYPE_PIC,     /* 8259 PIC */
    ISA_DEV_TYPE_PIT,     /* 8254 PIT */
    ISA_DEV_TYPE_RTC,     /* RTC/CMOS */
    ISA_DEV_TYPE_UART,    /* 8250/16550 UART */
    ISA_DEV_TYPE_PS2,     /* i8042 PS/2 controller */
    ISA_DEV_TYPE_DMA,     /* 8237 DMA */
    ISA_DEV_TYPE_FDC,     /* Floppy controller */
    ISA_DEV_TYPE_LPT,     /* Parallel port */
    ISA_DEV_TYPE_SPEAKER, /* PC speaker */
    ISA_DEV_TYPE_MAX
} isa_device_type_t;

/* ISA device operations */
typedef struct isa_device_ops {
    /* Lifecycle */
    int (*init)(struct isa_device *dev);
    void (*reset)(struct isa_device *dev);
    void (*destroy)(struct isa_device *dev);

    /* Port I/O */
    uint8_t (*pio_read8)(struct isa_device *dev, uint16_t port);
    void (*pio_write8)(struct isa_device *dev, uint16_t port, uint8_t val);
    uint16_t (*pio_read16)(struct isa_device *dev, uint16_t port);
    void (*pio_write16)(struct isa_device *dev, uint16_t port, uint16_t val);
    uint32_t (*pio_read32)(struct isa_device *dev, uint16_t port);
    void (*pio_write32)(struct isa_device *dev, uint16_t port, uint32_t val);

    /* DMA (for devices that use DMA) */
    void (*dma_read)(struct isa_device *dev, int channel, void *buf,
                     size_t len);
    void (*dma_write)(struct isa_device *dev, int channel, const void *buf,
                      size_t len);

    /* State save/restore */
    int (*save_state)(struct isa_device *dev, void *buf, size_t size);
    int (*load_state)(struct isa_device *dev, const void *buf, size_t size);
    size_t (*get_state_size)(struct isa_device *dev);

    /* Debug */
    void (*dump)(struct isa_device *dev);

} isa_device_ops_t;

/* ISA port region */
typedef struct isa_port_region {
    uint16_t base;                /* Base port */
    uint16_t size;                /* Number of ports */
    struct isa_device *owner;     /* Owning device */
    struct isa_port_region *next; /* Next in list */
} isa_port_region_t;

/* ISA device */
typedef struct isa_device {
    /* Identification */
    const char *name;
    isa_device_type_t type;
    uint32_t id;

    /* Parent bus */
    struct isa_bus *bus;

    /* Operations */
    const isa_device_ops_t *ops;

    /* Resources */
    isa_port_region_t *port_regions; /* Registered port ranges */
    int irq;                         /* IRQ line (-1 if none) */
    int dma_channel;                 /* DMA channel (-1 if none) */

    /* State */
    bool enabled;
    void *priv; /* Device-specific state */

    /* List linkage */
    struct isa_device *next;

} isa_device_t;

/* ===========================================================================
 * ISA Bus Structure
 * ===========================================================================
 */

typedef struct isa_bus {
    /* Parent VM */
    struct vm *vm;

    /* Registered devices */
    isa_device_t *devices;
    uint32_t device_count;

    /* Port I/O dispatch table (64K entries for O(1) lookup) */
    isa_device_t *port_map[65536];

    /* IRQ state */
    struct {
        isa_device_t *owner; /* Device that owns this IRQ */
        bool active;         /* Current IRQ line level */
        uint64_t count;      /* Number of times asserted */
    } irqs[ISA_IRQ_COUNT];

    /* DMA state */
    struct {
        isa_device_t *owner; /* Device that owns this channel */
        bool active;         /* Transfer in progress */
    } dma_channels[ISA_DMA_COUNT];

    /* PIC reference (for IRQ delivery) */
    void *pic;                             /* Pointer to PIC device */
    void (*raise_irq)(void *pic, int irq); /* Callback to raise IRQ */
    void (*lower_irq)(void *pic, int irq); /* Callback to lower IRQ */

    /* Statistics */
    uint64_t pio_reads;
    uint64_t pio_writes;

    /* Initialized flag */
    bool initialized;

} isa_bus_t;

/* ===========================================================================
 * Global State
 * ===========================================================================
 */

/* Device type names */
static const char *isa_device_type_names[] = {
    [ISA_DEV_TYPE_UNKNOWN] = "unknown", [ISA_DEV_TYPE_PIC] = "pic",
    [ISA_DEV_TYPE_PIT] = "pit",         [ISA_DEV_TYPE_RTC] = "rtc",
    [ISA_DEV_TYPE_UART] = "uart",       [ISA_DEV_TYPE_PS2] = "ps2",
    [ISA_DEV_TYPE_DMA] = "dma",         [ISA_DEV_TYPE_FDC] = "fdc",
    [ISA_DEV_TYPE_LPT] = "lpt",         [ISA_DEV_TYPE_SPEAKER] = "speaker",
};

/* ===========================================================================
 * ISA Bus Creation and Destruction
 * ===========================================================================
 */

/**
 * Create an ISA bus for a VM
 *
 * @param vm    VM to create the bus for
 * @return      ISA bus pointer or NULL on error
 */
isa_bus_t *isa_bus_create(struct vm *vm) {
    isa_bus_t *bus;

    if (!vm) {
        return NULL;
    }

    bus = kzalloc(sizeof(isa_bus_t), GFP_KERNEL);
    if (!bus) {
        return NULL;
    }

    bus->vm = vm;
    bus->initialized = true;

    /* Mark reserved IRQs */
    bus->irqs[ISA_IRQ_CASCADE].owner = (isa_device_t *)1; /* Reserved */
    bus->dma_channels[ISA_DMA_MEMORY_REFRESH].owner = (isa_device_t *)1;
    bus->dma_channels[ISA_DMA_CASCADE].owner = (isa_device_t *)1;

    pr_info("isa: Created ISA bus for VM\n");

    return bus;
}

/**
 * Destroy an ISA bus and all attached devices
 *
 * @param bus   ISA bus to destroy
 */
void isa_bus_destroy(isa_bus_t *bus) {
    isa_device_t *dev, *next;

    if (!bus) {
        return;
    }

    /* Destroy all devices */
    dev = bus->devices;
    while (dev) {
        next = dev->next;

        if (dev->ops && dev->ops->destroy) {
            dev->ops->destroy(dev);
        }

        /* Free port regions */
        isa_port_region_t *region = dev->port_regions;
        while (region) {
            isa_port_region_t *next_region = region->next;
            kfree(region);
            region = next_region;
        }

        kfree(dev);
        dev = next;
    }

    pr_info("isa: Destroyed ISA bus (pio_reads=%llu, pio_writes=%llu)\n",
            bus->pio_reads, bus->pio_writes);

    kfree(bus);
}

/**
 * Reset all devices on the ISA bus
 *
 * @param bus   ISA bus to reset
 */
void isa_bus_reset(isa_bus_t *bus) {
    isa_device_t *dev;

    if (!bus) {
        return;
    }

    pr_info("isa: Resetting ISA bus\n");

    /* Reset all devices */
    for (dev = bus->devices; dev; dev = dev->next) {
        if (dev->ops && dev->ops->reset) {
            dev->ops->reset(dev);
        }

        /* Lower any active IRQs */
        if (dev->irq >= 0 && bus->irqs[dev->irq].active) {
            bus->irqs[dev->irq].active = false;
            if (bus->lower_irq) {
                bus->lower_irq(bus->pic, dev->irq);
            }
        }
    }
}

/* ===========================================================================
 * PIC Integration
 * ===========================================================================
 */

/**
 * Set the PIC for IRQ delivery
 *
 * @param bus       ISA bus
 * @param pic       PIC device pointer
 * @param raise     Callback to raise an IRQ
 * @param lower     Callback to lower an IRQ
 */
void isa_bus_set_pic(isa_bus_t *bus, void *pic,
                     void (*raise)(void *pic, int irq),
                     void (*lower)(void *pic, int irq)) {
    if (!bus) {
        return;
    }

    bus->pic = pic;
    bus->raise_irq = raise;
    bus->lower_irq = lower;

    pr_debug("isa: PIC registered for IRQ delivery\n");
}

/* ===========================================================================
 * Device Registration
 * ===========================================================================
 */

/**
 * Allocate an ISA device structure
 *
 * @param name  Device name
 * @param type  Device type
 * @param ops   Device operations
 * @return      Device pointer or NULL on error
 */
isa_device_t *isa_device_alloc(const char *name, isa_device_type_t type,
                               const isa_device_ops_t *ops) {
    static uint32_t next_id = 1;
    isa_device_t *dev;

    dev = kzalloc(sizeof(isa_device_t), GFP_KERNEL);
    if (!dev) {
        return NULL;
    }

    dev->name = name;
    dev->type = type;
    dev->ops = ops;
    dev->id = next_id++;
    dev->irq = -1;
    dev->dma_channel = -1;

    return dev;
}

/**
 * Register an ISA device with the bus
 *
 * @param bus   ISA bus
 * @param dev   Device to register
 * @return      0 on success, negative on error
 */
int isa_device_register(isa_bus_t *bus, isa_device_t *dev) {
    if (!bus || !dev) {
        return -EINVAL;
    }

    /* Link to bus */
    dev->bus = bus;
    dev->next = bus->devices;
    bus->devices = dev;
    bus->device_count++;

    /* Initialize device */
    if (dev->ops && dev->ops->init) {
        int ret = dev->ops->init(dev);
        if (ret < 0) {
            pr_err("isa: Failed to initialize device '%s': %d\n", dev->name,
                   ret);
            /* Remove from list */
            bus->devices = dev->next;
            bus->device_count--;
            return ret;
        }
    }

    dev->enabled = true;

    pr_info("isa: Registered device '%s' (type=%s, irq=%d)\n", dev->name,
            isa_device_type_names[dev->type], dev->irq);

    return 0;
}

/**
 * Unregister an ISA device
 *
 * @param dev   Device to unregister
 */
void isa_device_unregister(isa_device_t *dev) {
    isa_bus_t *bus;
    isa_device_t **pp;

    if (!dev || !dev->bus) {
        return;
    }

    bus = dev->bus;

    /* Remove from device list */
    pp = &bus->devices;
    while (*pp) {
        if (*pp == dev) {
            *pp = dev->next;
            bus->device_count--;
            break;
        }
        pp = &(*pp)->next;
    }

    /* Unregister port regions */
    isa_port_region_t *region = dev->port_regions;
    while (region) {
        for (uint16_t i = 0; i < region->size; i++) {
            bus->port_map[region->base + i] = NULL;
        }
        region = region->next;
    }

    /* Release IRQ */
    if (dev->irq >= 0 && dev->irq < ISA_IRQ_COUNT) {
        bus->irqs[dev->irq].owner = NULL;
        bus->irqs[dev->irq].active = false;
    }

    /* Release DMA channel */
    if (dev->dma_channel >= 0 && dev->dma_channel < ISA_DMA_COUNT) {
        bus->dma_channels[dev->dma_channel].owner = NULL;
    }

    /* Destroy device */
    if (dev->ops && dev->ops->destroy) {
        dev->ops->destroy(dev);
    }

    pr_info("isa: Unregistered device '%s'\n", dev->name);
}

/* ===========================================================================
 * Port I/O Region Management
 * ===========================================================================
 */

/**
 * Register a port I/O region for a device
 *
 * @param dev   Device
 * @param base  Base port
 * @param size  Number of ports
 * @return      0 on success, negative on error
 */
int isa_register_port_region(isa_device_t *dev, uint16_t base, uint16_t size) {
    isa_bus_t *bus;
    isa_port_region_t *region;
    uint16_t i;

    if (!dev || !dev->bus || size == 0) {
        return -EINVAL;
    }

    bus = dev->bus;

    /* Check for conflicts */
    for (i = 0; i < size; i++) {
        if (bus->port_map[base + i] != NULL) {
            pr_err("isa: Port 0x%04x already registered by '%s'\n", base + i,
                   bus->port_map[base + i]->name);
            return -EBUSY;
        }
    }

    /* Allocate region descriptor */
    region = kzalloc(sizeof(isa_port_region_t), GFP_KERNEL);
    if (!region) {
        return -ENOMEM;
    }

    region->base = base;
    region->size = size;
    region->owner = dev;

    /* Register in port map */
    for (i = 0; i < size; i++) {
        bus->port_map[base + i] = dev;
    }

    /* Add to device's region list */
    region->next = dev->port_regions;
    dev->port_regions = region;

    pr_debug("isa: Registered ports 0x%04x-0x%04x for '%s'\n", base,
             base + size - 1, dev->name);

    return 0;
}

/**
 * Unregister a port I/O region
 *
 * @param dev   Device
 * @param base  Base port of region to unregister
 */
void isa_unregister_port_region(isa_device_t *dev, uint16_t base) {
    isa_bus_t *bus;
    isa_port_region_t **pp, *region;

    if (!dev || !dev->bus) {
        return;
    }

    bus = dev->bus;

    /* Find and remove region */
    pp = &dev->port_regions;
    while (*pp) {
        if ((*pp)->base == base) {
            region = *pp;
            *pp = region->next;

            /* Clear port map entries */
            for (uint16_t i = 0; i < region->size; i++) {
                bus->port_map[region->base + i] = NULL;
            }

            pr_debug("isa: Unregistered ports 0x%04x-0x%04x\n", region->base,
                     region->base + region->size - 1);

            kfree(region);
            return;
        }
        pp = &(*pp)->next;
    }
}

/* ===========================================================================
 * IRQ Management
 * ===========================================================================
 */

/**
 * Request an IRQ for a device
 *
 * @param dev   Device
 * @param irq   IRQ number (0-15)
 * @return      0 on success, negative on error
 */
int isa_request_irq(isa_device_t *dev, int irq) {
    isa_bus_t *bus;

    if (!dev || !dev->bus) {
        return -EINVAL;
    }

    if (irq < 0 || irq >= ISA_IRQ_COUNT) {
        return -EINVAL;
    }

    bus = dev->bus;

    /* Check if IRQ is available */
    if (bus->irqs[irq].owner != NULL) {
        pr_err("isa: IRQ %d already owned by '%s'\n", irq,
               bus->irqs[irq].owner == (isa_device_t *)1
                   ? "system"
                   : bus->irqs[irq].owner->name);
        return -EBUSY;
    }

    bus->irqs[irq].owner = dev;
    dev->irq = irq;

    pr_debug("isa: Assigned IRQ %d to '%s'\n", irq, dev->name);

    return 0;
}

/**
 * Release an IRQ
 *
 * @param dev   Device
 */
void isa_release_irq(isa_device_t *dev) {
    isa_bus_t *bus;

    if (!dev || !dev->bus || dev->irq < 0) {
        return;
    }

    bus = dev->bus;

    if (dev->irq < ISA_IRQ_COUNT) {
        /* Lower IRQ if active */
        if (bus->irqs[dev->irq].active && bus->lower_irq) {
            bus->lower_irq(bus->pic, dev->irq);
        }

        bus->irqs[dev->irq].owner = NULL;
        bus->irqs[dev->irq].active = false;
    }

    dev->irq = -1;
}

/**
 * Assert an IRQ (raise the interrupt line)
 *
 * @param dev   Device raising the IRQ
 */
void isa_raise_irq(isa_device_t *dev) {
    isa_bus_t *bus;

    if (!dev || !dev->bus || dev->irq < 0) {
        return;
    }

    bus = dev->bus;

    if (!bus->irqs[dev->irq].active) {
        bus->irqs[dev->irq].active = true;
        bus->irqs[dev->irq].count++;

        if (bus->raise_irq) {
            bus->raise_irq(bus->pic, dev->irq);
        }
    }
}

/**
 * Deassert an IRQ (lower the interrupt line)
 *
 * @param dev   Device lowering the IRQ
 */
void isa_lower_irq(isa_device_t *dev) {
    isa_bus_t *bus;

    if (!dev || !dev->bus || dev->irq < 0) {
        return;
    }

    bus = dev->bus;

    if (bus->irqs[dev->irq].active) {
        bus->irqs[dev->irq].active = false;

        if (bus->lower_irq) {
            bus->lower_irq(bus->pic, dev->irq);
        }
    }
}

/**
 * Pulse an IRQ (raise then immediately lower)
 *
 * @param dev   Device
 */
void isa_pulse_irq(isa_device_t *dev) {
    isa_raise_irq(dev);
    isa_lower_irq(dev);
}

/* ===========================================================================
 * Port I/O Dispatch
 * ===========================================================================
 */

/**
 * Handle a port I/O read from guest
 *
 * @param bus   ISA bus
 * @param port  Port number
 * @param size  Access size (1, 2, or 4)
 * @return      Value read
 */
uint32_t isa_pio_read(isa_bus_t *bus, uint16_t port, int size) {
    isa_device_t *dev;
    uint32_t value = 0xFFFFFFFF; /* Default: no device */

    if (!bus) {
        return value;
    }

    bus->pio_reads++;

    dev = bus->port_map[port];
    if (!dev || !dev->enabled || !dev->ops) {
        /* No device - return all 1s */
        return (size == 1) ? 0xFF : (size == 2) ? 0xFFFF : 0xFFFFFFFF;
    }

    switch (size) {
    case 1:
        if (dev->ops->pio_read8) {
            value = dev->ops->pio_read8(dev, port);
        }
        break;
    case 2:
        if (dev->ops->pio_read16) {
            value = dev->ops->pio_read16(dev, port);
        } else if (dev->ops->pio_read8) {
            /* Synthesize 16-bit read from two 8-bit reads */
            value = dev->ops->pio_read8(dev, port);
            value |= (uint32_t)dev->ops->pio_read8(dev, port + 1) << 8;
        }
        break;
    case 4:
        if (dev->ops->pio_read32) {
            value = dev->ops->pio_read32(dev, port);
        } else if (dev->ops->pio_read16) {
            value = dev->ops->pio_read16(dev, port);
            value |= (uint32_t)dev->ops->pio_read16(dev, port + 2) << 16;
        } else if (dev->ops->pio_read8) {
            value = dev->ops->pio_read8(dev, port);
            value |= (uint32_t)dev->ops->pio_read8(dev, port + 1) << 8;
            value |= (uint32_t)dev->ops->pio_read8(dev, port + 2) << 16;
            value |= (uint32_t)dev->ops->pio_read8(dev, port + 3) << 24;
        }
        break;
    }

    return value;
}

/**
 * Handle a port I/O write from guest
 *
 * @param bus   ISA bus
 * @param port  Port number
 * @param size  Access size (1, 2, or 4)
 * @param value Value to write
 */
void isa_pio_write(isa_bus_t *bus, uint16_t port, int size, uint32_t value) {
    isa_device_t *dev;

    if (!bus) {
        return;
    }

    bus->pio_writes++;

    dev = bus->port_map[port];
    if (!dev || !dev->enabled || !dev->ops) {
        /* No device - ignore write */
        return;
    }

    switch (size) {
    case 1:
        if (dev->ops->pio_write8) {
            dev->ops->pio_write8(dev, port, value & 0xFF);
        }
        break;
    case 2:
        if (dev->ops->pio_write16) {
            dev->ops->pio_write16(dev, port, value & 0xFFFF);
        } else if (dev->ops->pio_write8) {
            dev->ops->pio_write8(dev, port, value & 0xFF);
            dev->ops->pio_write8(dev, port + 1, (value >> 8) & 0xFF);
        }
        break;
    case 4:
        if (dev->ops->pio_write32) {
            dev->ops->pio_write32(dev, port, value);
        } else if (dev->ops->pio_write16) {
            dev->ops->pio_write16(dev, port, value & 0xFFFF);
            dev->ops->pio_write16(dev, port + 2, (value >> 16) & 0xFFFF);
        } else if (dev->ops->pio_write8) {
            dev->ops->pio_write8(dev, port, value & 0xFF);
            dev->ops->pio_write8(dev, port + 1, (value >> 8) & 0xFF);
            dev->ops->pio_write8(dev, port + 2, (value >> 16) & 0xFF);
            dev->ops->pio_write8(dev, port + 3, (value >> 24) & 0xFF);
        }
        break;
    }
}

/* ===========================================================================
 * DMA Channel Management
 * ===========================================================================
 */

/**
 * Request a DMA channel for a device
 *
 * @param dev       Device
 * @param channel   DMA channel (0-7)
 * @return          0 on success, negative on error
 */
int isa_request_dma(isa_device_t *dev, int channel) {
    isa_bus_t *bus;

    if (!dev || !dev->bus) {
        return -EINVAL;
    }

    if (channel < 0 || channel >= ISA_DMA_COUNT) {
        return -EINVAL;
    }

    bus = dev->bus;

    if (bus->dma_channels[channel].owner != NULL) {
        return -EBUSY;
    }

    bus->dma_channels[channel].owner = dev;
    dev->dma_channel = channel;

    pr_debug("isa: Assigned DMA channel %d to '%s'\n", channel, dev->name);

    return 0;
}

/**
 * Release a DMA channel
 *
 * @param dev   Device
 */
void isa_release_dma(isa_device_t *dev) {
    isa_bus_t *bus;

    if (!dev || !dev->bus || dev->dma_channel < 0) {
        return;
    }

    bus = dev->bus;

    if (dev->dma_channel < ISA_DMA_COUNT) {
        bus->dma_channels[dev->dma_channel].owner = NULL;
        bus->dma_channels[dev->dma_channel].active = false;
    }

    dev->dma_channel = -1;
}

/* ===========================================================================
 * Debug
 * ===========================================================================
 */

/**
 * Dump ISA bus state
 *
 * @param bus   ISA bus
 */
void isa_bus_dump(isa_bus_t *bus) {
    isa_device_t *dev;
    int i;

    if (!bus) {
        return;
    }

    pr_info("=== ISA Bus State ===\n");
    pr_info("Devices: %u\n", bus->device_count);
    pr_info("PIO reads: %llu, writes: %llu\n", bus->pio_reads, bus->pio_writes);

    /* List devices */
    pr_info("\nRegistered Devices:\n");
    for (dev = bus->devices; dev; dev = dev->next) {
        pr_info("  %s (type=%s, irq=%d, dma=%d)\n", dev->name,
                isa_device_type_names[dev->type], dev->irq, dev->dma_channel);

        /* List port regions */
        isa_port_region_t *region;
        for (region = dev->port_regions; region; region = region->next) {
            pr_info("    Ports: 0x%04x-0x%04x\n", region->base,
                    region->base + region->size - 1);
        }

        /* Dump device-specific state */
        if (dev->ops && dev->ops->dump) {
            dev->ops->dump(dev);
        }
    }

    /* IRQ state */
    pr_info("\nIRQ State:\n");
    for (i = 0; i < ISA_IRQ_COUNT; i++) {
        if (bus->irqs[i].owner) {
            const char *name = (bus->irqs[i].owner == (isa_device_t *)1)
                                   ? "reserved"
                                   : bus->irqs[i].owner->name;
            pr_info("  IRQ%d: %s%s (count=%llu)\n", i, name,
                    bus->irqs[i].active ? " [ACTIVE]" : "", bus->irqs[i].count);
        }
    }

    /* DMA state */
    pr_info("\nDMA Channels:\n");
    for (i = 0; i < ISA_DMA_COUNT; i++) {
        if (bus->dma_channels[i].owner) {
            const char *name = (bus->dma_channels[i].owner == (isa_device_t *)1)
                                   ? "reserved"
                                   : bus->dma_channels[i].owner->name;
            pr_info("  DMA%d: %s%s\n", i, name,
                    bus->dma_channels[i].active ? " [ACTIVE]" : "");
        }
    }
}

/**
 * Get device type name
 *
 * @param type  Device type
 * @return      Type name string
 */
const char *isa_device_type_name(isa_device_type_t type) {
    if (type >= ISA_DEV_TYPE_MAX) {
        return "invalid";
    }
    return isa_device_type_names[type];
}