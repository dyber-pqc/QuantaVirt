/* ===========================================================================
 * QuantaVirt Hypervisor - USB Bus Core
 * File: devices/bus/usb/usb_core.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * USB (Universal Serial Bus) emulation core infrastructure.
 *
 * Provides:
 *   - USB device abstraction and lifecycle management
 *   - USB bus and port management
 *   - Transfer descriptor handling (Control, Bulk, Interrupt, Isochronous)
 *   - Device enumeration and address assignment
 *   - Standard USB requests handling
 *   - Hub emulation support
 *
 * USB Architecture:
 *   - Host Controller (xHCI, EHCI, etc.) interfaces with guest OS
 *   - Root Hub provides downstream ports
 *   - USB Devices attach to ports
 *   - Endpoints handle data transfer
 *
 * USB Speeds:
 *   - Low Speed:   1.5 Mbps (USB 1.0)
 *   - Full Speed:  12 Mbps (USB 1.1)
 *   - High Speed:  480 Mbps (USB 2.0)
 *   - Super Speed: 5 Gbps (USB 3.0)
 *   - Super Speed+: 10/20 Gbps (USB 3.1/3.2)
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/debug.h>
#include <quantavirt/usb.h>

/* ===========================================================================
 * USB type definitions (constants, descriptors, structs) are provided
 * by <quantavirt/usb.h> included above.
 * ===========================================================================
 */

/* Ensure USB_SPEED_UNKNOWN is available for the speed names array below */
#ifndef USB_SPEED_UNKNOWN
#define USB_SPEED_UNKNOWN       0
#define USB_SPEED_LOW           1   /* 1.5 Mbps */
#define USB_SPEED_FULL          2   /* 12 Mbps */
#define USB_SPEED_HIGH          3   /* 480 Mbps */
#define USB_SPEED_SUPER         4   /* 5 Gbps */
#define USB_SPEED_SUPER_PLUS    5   /* 10+ Gbps */

/* USB Directions */
#define USB_DIR_OUT             0x00
#define USB_DIR_IN              0x80

/* USB Request Types */
#define USB_TYPE_STANDARD       0x00
#define USB_TYPE_CLASS          0x20
#define USB_TYPE_VENDOR         0x40
#define USB_TYPE_RESERVED       0x60

/* USB Request Recipients */
#define USB_RECIP_DEVICE        0x00
#define USB_RECIP_INTERFACE     0x01
#define USB_RECIP_ENDPOINT      0x02
#define USB_RECIP_OTHER         0x03

/* Standard USB Requests */
#define USB_REQ_GET_STATUS          0x00
#define USB_REQ_CLEAR_FEATURE       0x01
#define USB_REQ_SET_FEATURE         0x03
#define USB_REQ_SET_ADDRESS         0x05
#define USB_REQ_GET_DESCRIPTOR      0x06
#define USB_REQ_SET_DESCRIPTOR      0x07
#define USB_REQ_GET_CONFIGURATION   0x08
#define USB_REQ_SET_CONFIGURATION   0x09
#define USB_REQ_GET_INTERFACE       0x0A
#define USB_REQ_SET_INTERFACE       0x0B
#define USB_REQ_SYNCH_FRAME         0x0C

/* Descriptor Types */
#define USB_DT_DEVICE               0x01
#define USB_DT_CONFIG               0x02
#define USB_DT_STRING               0x03
#define USB_DT_INTERFACE            0x04
#define USB_DT_ENDPOINT             0x05
#define USB_DT_DEVICE_QUALIFIER     0x06
#define USB_DT_OTHER_SPEED_CONFIG   0x07
#define USB_DT_INTERFACE_POWER      0x08
#define USB_DT_OTG                  0x09
#define USB_DT_DEBUG                0x0A
#define USB_DT_INTERFACE_ASSOC      0x0B
#define USB_DT_BOS                  0x0F
#define USB_DT_DEVICE_CAPABILITY    0x10
#define USB_DT_SS_EP_COMPANION      0x30

/* Endpoint Types */
#define USB_ENDPOINT_XFER_CONTROL   0x00
#define USB_ENDPOINT_XFER_ISOC      0x01
#define USB_ENDPOINT_XFER_BULK      0x02
#define USB_ENDPOINT_XFER_INT       0x03

/* Device/Interface Classes */
#define USB_CLASS_PER_INTERFACE     0x00
#define USB_CLASS_AUDIO             0x01
#define USB_CLASS_COMM              0x02
#define USB_CLASS_HID               0x03
#define USB_CLASS_PHYSICAL          0x05
#define USB_CLASS_IMAGE             0x06
#define USB_CLASS_PRINTER           0x07
#define USB_CLASS_MASS_STORAGE      0x08
#define USB_CLASS_HUB               0x09
#define USB_CLASS_CDC_DATA          0x0A
#define USB_CLASS_SMART_CARD        0x0B
#define USB_CLASS_CONTENT_SEC       0x0D
#define USB_CLASS_VIDEO             0x0E
#define USB_CLASS_HEALTHCARE        0x0F
#define USB_CLASS_AV                0x10
#define USB_CLASS_BILLBOARD         0x11
#define USB_CLASS_CBRIDGE           0x12
#define USB_CLASS_DIAGNOSTIC        0xDC
#define USB_CLASS_WIRELESS          0xE0
#define USB_CLASS_MISC              0xEF
#define USB_CLASS_APP_SPEC          0xFE
#define USB_CLASS_VENDOR_SPEC       0xFF

/* Transfer Status */
#define USB_RET_SUCCESS             0
#define USB_RET_NODEV              -1
#define USB_RET_NAK                -2
#define USB_RET_STALL              -3
#define USB_RET_BABBLE             -4
#define USB_RET_IOERROR            -5
#define USB_RET_ASYNC              -6
#define USB_RET_ADD_TO_QUEUE       -7

/* Limits */
#define USB_MAX_ENDPOINTS           32
#define USB_MAX_INTERFACES          32
#define USB_MAX_DEVICES             127
#define USB_MAX_PORTS               15

/* ===========================================================================
 * USB Descriptors
 * ===========================================================================
 */

/* Device Descriptor */
typedef struct usb_device_descriptor {
    uint8_t     bLength;
    uint8_t     bDescriptorType;
    uint16_t    bcdUSB;
    uint8_t     bDeviceClass;
    uint8_t     bDeviceSubClass;
    uint8_t     bDeviceProtocol;
    uint8_t     bMaxPacketSize0;
    uint16_t    idVendor;
    uint16_t    idProduct;
    uint16_t    bcdDevice;
    uint8_t     iManufacturer;
    uint8_t     iProduct;
    uint8_t     iSerialNumber;
    uint8_t     bNumConfigurations;
} __attribute__((packed)) usb_device_descriptor_t;

/* Configuration Descriptor */
typedef struct usb_config_descriptor {
    uint8_t     bLength;
    uint8_t     bDescriptorType;
    uint16_t    wTotalLength;
    uint8_t     bNumInterfaces;
    uint8_t     bConfigurationValue;
    uint8_t     iConfiguration;
    uint8_t     bmAttributes;
    uint8_t     bMaxPower;
} __attribute__((packed)) usb_config_descriptor_t;

/* Interface Descriptor */
typedef struct usb_interface_descriptor {
    uint8_t     bLength;
    uint8_t     bDescriptorType;
    uint8_t     bInterfaceNumber;
    uint8_t     bAlternateSetting;
    uint8_t     bNumEndpoints;
    uint8_t     bInterfaceClass;
    uint8_t     bInterfaceSubClass;
    uint8_t     bInterfaceProtocol;
    uint8_t     iInterface;
} __attribute__((packed)) usb_interface_descriptor_t;

/* Endpoint Descriptor */
typedef struct usb_endpoint_descriptor {
    uint8_t     bLength;
    uint8_t     bDescriptorType;
    uint8_t     bEndpointAddress;
    uint8_t     bmAttributes;
    uint16_t    wMaxPacketSize;
    uint8_t     bInterval;
} __attribute__((packed)) usb_endpoint_descriptor_t;

/* String Descriptor */
typedef struct usb_string_descriptor {
    uint8_t     bLength;
    uint8_t     bDescriptorType;
    uint16_t    wData[1];  /* UTF-16LE encoded string */
} __attribute__((packed)) usb_string_descriptor_t;

/* Setup Packet */
typedef struct usb_setup_packet {
    uint8_t     bmRequestType;
    uint8_t     bRequest;
    uint16_t    wValue;
    uint16_t    wIndex;
    uint16_t    wLength;
} __attribute__((packed)) usb_setup_packet_t;

/* ===========================================================================
 * USB Endpoint
 * ===========================================================================
 */

struct usb_device;

typedef struct usb_endpoint {
    struct usb_device   *dev;
    uint8_t             addr;           /* Endpoint address (with direction) */
    uint8_t             type;           /* Transfer type */
    uint16_t            max_packet;     /* Maximum packet size */
    uint8_t             interval;       /* Polling interval */
    bool                halted;         /* Endpoint is halted (STALL) */
    
    /* Isochronous specific */
    uint8_t             mult;           /* High-bandwidth multiplier */
    uint8_t             max_burst;      /* SuperSpeed max burst */
    
    /* Callback for data */
    void (*handle_data)(struct usb_endpoint *ep, uint8_t *data, int len);
    
    /* Pending transfer */
    void                *pending;
    
} usb_endpoint_t;

/* ===========================================================================
 * USB Device
 * ===========================================================================
 */

/* Forward declarations */
struct usb_bus;
struct usb_port;

/* USB Device Operations */
typedef struct usb_device_ops {
    /* Lifecycle */
    int (*init)(struct usb_device *dev);
    void (*reset)(struct usb_device *dev);
    void (*destroy)(struct usb_device *dev);
    
    /* Attach/detach from port */
    void (*attach)(struct usb_device *dev);
    void (*detach)(struct usb_device *dev);
    
    /* Control transfer handling */
    int (*handle_control)(struct usb_device *dev, usb_setup_packet_t *setup,
                          uint8_t *data, int *len);
    
    /* Data transfer handling */
    int (*handle_data)(struct usb_device *dev, usb_endpoint_t *ep,
                       uint8_t *data, int len, bool in);
    
    /* State save/restore */
    int (*save_state)(struct usb_device *dev, void *buf, size_t size);
    int (*load_state)(struct usb_device *dev, const void *buf, size_t size);
    
} usb_device_ops_t;

/* USB Device State */
typedef enum usb_device_state {
    USB_STATE_NOTATTACHED = 0,
    USB_STATE_ATTACHED,
    USB_STATE_POWERED,
    USB_STATE_DEFAULT,
    USB_STATE_ADDRESS,
    USB_STATE_CONFIGURED,
    USB_STATE_SUSPENDED,
} usb_device_state_t;

/* USB Device */
typedef struct usb_device {
    /* Identification */
    const char          *name;
    uint16_t            vendor_id;
    uint16_t            product_id;
    uint8_t             device_class;
    uint8_t             device_subclass;
    uint8_t             device_protocol;
    
    /* USB address and speed */
    uint8_t             addr;           /* Device address (1-127) */
    uint8_t             speed;          /* USB_SPEED_* */
    
    /* State */
    usb_device_state_t  state;
    uint8_t             configuration;  /* Current configuration */
    
    /* Descriptors */
    usb_device_descriptor_t *device_desc;
    usb_config_descriptor_t **config_descs;
    int                 num_configs;
    const char          **strings;
    int                 num_strings;
    
    /* Endpoints */
    usb_endpoint_t      ep0;            /* Control endpoint */
    usb_endpoint_t      *endpoints[USB_MAX_ENDPOINTS];
    int                 num_endpoints;
    
    /* Connection */
    struct usb_bus      *bus;
    struct usb_port     *port;
    
    /* Operations */
    const usb_device_ops_t *ops;
    
    /* Device-specific data */
    void                *priv;
    
    /* Setup transaction state */
    usb_setup_packet_t  setup;
    uint8_t             setup_buf[4096];
    int                 setup_len;
    int                 setup_index;
    int                 setup_state;
    
    /* Remote wakeup */
    bool                remote_wakeup;
    
    /* Statistics */
    uint64_t            ctrl_transfers;
    uint64_t            bulk_transfers;
    uint64_t            int_transfers;
    uint64_t            isoc_transfers;
    
    /* List linkage */
    struct usb_device   *next;
    
} usb_device_t;

/* ===========================================================================
 * USB Port
 * ===========================================================================
 */

/* Port Status bits */
#define USB_PORT_STAT_CONNECTION    (1 << 0)
#define USB_PORT_STAT_ENABLE        (1 << 1)
#define USB_PORT_STAT_SUSPEND       (1 << 2)
#define USB_PORT_STAT_OVERCURRENT   (1 << 3)
#define USB_PORT_STAT_RESET         (1 << 4)
#define USB_PORT_STAT_POWER         (1 << 8)
#define USB_PORT_STAT_LOW_SPEED     (1 << 9)
#define USB_PORT_STAT_HIGH_SPEED    (1 << 10)
#define USB_PORT_STAT_SUPER_SPEED   (1 << 11)

/* Port Status Change bits */
#define USB_PORT_STAT_C_CONNECTION  (1 << 0)
#define USB_PORT_STAT_C_ENABLE      (1 << 1)
#define USB_PORT_STAT_C_SUSPEND     (1 << 2)
#define USB_PORT_STAT_C_OVERCURRENT (1 << 3)
#define USB_PORT_STAT_C_RESET       (1 << 4)

typedef struct usb_port {
    struct usb_bus      *bus;
    int                 index;          /* Port number (1-based) */
    
    /* Attached device */
    usb_device_t        *device;
    
    /* Port status */
    uint16_t            status;
    uint16_t            change;
    
    /* Speed capability */
    uint8_t             speed_mask;     /* Supported speeds */
    
} usb_port_t;

/* ===========================================================================
 * USB Bus
 * ===========================================================================
 */

typedef struct usb_bus {
    /* Parent VM */
    struct vm           *vm;
    
    /* Bus number */
    int                 bus_num;
    
    /* Host controller type */
    const char          *hc_type;       /* "xhci", "ehci", etc. */
    void                *hc;            /* Host controller reference */
    
    /* Root hub ports */
    usb_port_t          *ports;
    int                 num_ports;
    
    /* Connected devices */
    usb_device_t        *devices[USB_MAX_DEVICES + 1];
    int                 device_count;
    uint8_t             next_addr;      /* Next device address to assign */
    
    /* Host controller callbacks */
    void (*port_status_changed)(void *hc, int port);
    void (*device_attached)(void *hc, usb_device_t *dev);
    void (*device_detached)(void *hc, usb_device_t *dev);
    
    /* Statistics */
    uint64_t            resets;
    
} usb_bus_t;

/* ===========================================================================
 * USB Transfer
 * ===========================================================================
 */

typedef struct usb_transfer {
    usb_device_t        *dev;
    usb_endpoint_t      *ep;
    
    /* Transfer type */
    uint8_t             type;           /* Control, Bulk, Int, Isoc */
    uint8_t             direction;      /* IN or OUT */
    
    /* Data buffer */
    uint8_t             *buffer;
    int                 length;
    int                 actual_length;
    
    /* For control transfers */
    usb_setup_packet_t  setup;
    
    /* Status */
    int                 status;
    bool                complete;
    
    /* Callback */
    void (*callback)(struct usb_transfer *xfer);
    void                *callback_arg;
    
} usb_transfer_t;
#endif /* USB_SPEED_UNKNOWN */

/* Forward declarations for functions defined later in this file */
void usb_device_detach(usb_device_t *dev);
void usb_device_destroy(usb_device_t *dev);
void usb_device_reset(usb_device_t *dev);
usb_bus_t *usb_bus_create(struct vm *vm, int num_ports);
void usb_bus_destroy(usb_bus_t *bus);
int usb_handle_control(usb_device_t *dev, usb_setup_packet_t *setup,
                       uint8_t *data, int *len);
usb_endpoint_t *usb_device_find_endpoint(usb_device_t *dev, uint8_t addr);

/* min macro for generic use */
#ifndef min
#define min(a, b) ((a) < (b) ? (a) : (b))
#endif

/* ===========================================================================
 * Speed Helpers
 * ===========================================================================
 */

static const char *usb_speed_names[] = {
    [USB_SPEED_UNKNOWN]     = "Unknown",
    [USB_SPEED_LOW]         = "Low (1.5 Mbps)",
    [USB_SPEED_FULL]        = "Full (12 Mbps)",
    [USB_SPEED_HIGH]        = "High (480 Mbps)",
    [USB_SPEED_SUPER]       = "Super (5 Gbps)",
    [USB_SPEED_SUPER_PLUS]  = "Super+ (10+ Gbps)",
};

const char *usb_speed_name(uint8_t speed)
{
    if (speed < sizeof(usb_speed_names) / sizeof(usb_speed_names[0])) {
        return usb_speed_names[speed];
    }
    return "Invalid";
}

/* Get max packet size for endpoint 0 based on speed */
int usb_ep0_max_packet(uint8_t speed)
{
    switch (speed) {
    case USB_SPEED_LOW:         return 8;
    case USB_SPEED_FULL:        return 64;
    case USB_SPEED_HIGH:        return 64;
    case USB_SPEED_SUPER:       return 512;
    case USB_SPEED_SUPER_PLUS:  return 512;
    default:                    return 8;
    }
}

/* ===========================================================================
 * USB Bus Management
 * ===========================================================================
 */

/**
 * Create a USB bus
 */
usb_bus_t *usb_bus_create(struct vm *vm, int num_ports)
{
    usb_bus_t *bus;
    int i;
    
    if (!vm || num_ports < 1 || num_ports > USB_MAX_PORTS) {
        return NULL;
    }
    
    bus = kzalloc(sizeof(usb_bus_t), GFP_KERNEL);
    if (!bus) {
        return NULL;
    }
    
    bus->ports = kzalloc(sizeof(usb_port_t) * num_ports, GFP_KERNEL);
    if (!bus->ports) {
        kfree(bus);
        return NULL;
    }
    
    bus->vm = vm;
    bus->num_ports = num_ports;
    bus->next_addr = 1;
    
    /* Initialize ports */
    for (i = 0; i < num_ports; i++) {
        bus->ports[i].bus = bus;
        bus->ports[i].index = i + 1;  /* 1-based port numbers */
        bus->ports[i].status = USB_PORT_STAT_POWER;  /* Powered by default */
        bus->ports[i].speed_mask = 0xFF;  /* Support all speeds */
    }
    
    pr_info("usb: Created USB bus with %d ports\n", num_ports);
    
    return bus;
}

/**
 * Destroy a USB bus
 */
void usb_bus_destroy(usb_bus_t *bus)
{
    int i;
    
    if (!bus) {
        return;
    }
    
    /* Detach and destroy all devices */
    for (i = 1; i <= USB_MAX_DEVICES; i++) {
        if (bus->devices[i]) {
            usb_device_detach(bus->devices[i]);
            usb_device_destroy(bus->devices[i]);
        }
    }
    
    kfree(bus->ports);
    kfree(bus);
    
    pr_info("usb: Destroyed USB bus\n");
}

/**
 * Reset USB bus
 */
void usb_bus_reset(usb_bus_t *bus)
{
    int i;
    
    if (!bus) {
        return;
    }
    
    bus->resets++;
    
    /* Reset all ports */
    for (i = 0; i < bus->num_ports; i++) {
        if (bus->ports[i].device) {
            usb_device_reset(bus->ports[i].device);
        }
        bus->ports[i].status = USB_PORT_STAT_POWER;
        bus->ports[i].change = 0;
    }
    
    /* Reset address assignment */
    bus->next_addr = 1;
    
    pr_debug("usb: Bus reset\n");
}

/**
 * Allocate a device address
 */
static uint8_t usb_bus_alloc_address(usb_bus_t *bus)
{
    uint8_t addr;
    int i;
    
    /* Find first free address */
    for (i = 0; i < USB_MAX_DEVICES; i++) {
        addr = (bus->next_addr + i - 1) % USB_MAX_DEVICES + 1;
        if (!bus->devices[addr]) {
            bus->next_addr = addr + 1;
            if (bus->next_addr > USB_MAX_DEVICES) {
                bus->next_addr = 1;
            }
            return addr;
        }
    }
    
    return 0;  /* No addresses available */
}

/* ===========================================================================
 * USB Port Management
 * ===========================================================================
 */

/**
 * Get port by index (1-based)
 */
usb_port_t *usb_bus_get_port(usb_bus_t *bus, int port_num)
{
    if (!bus || port_num < 1 || port_num > bus->num_ports) {
        return NULL;
    }
    return &bus->ports[port_num - 1];
}

/**
 * Set port power
 */
void usb_port_set_power(usb_port_t *port, bool powered)
{
    if (!port) {
        return;
    }
    
    if (powered) {
        port->status |= USB_PORT_STAT_POWER;
    } else {
        port->status &= ~USB_PORT_STAT_POWER;
        /* Powering off disconnects device */
        if (port->device) {
            usb_device_detach(port->device);
        }
    }
}

/**
 * Reset port
 */
void usb_port_reset(usb_port_t *port)
{
    if (!port) {
        return;
    }
    
    port->status |= USB_PORT_STAT_RESET;
    
    if (port->device) {
        usb_device_reset(port->device);
        
        /* Enable port after reset */
        port->status |= USB_PORT_STAT_ENABLE;
        
        /* Set speed indicator */
        port->status &= ~(USB_PORT_STAT_LOW_SPEED | USB_PORT_STAT_HIGH_SPEED |
                          USB_PORT_STAT_SUPER_SPEED);
        switch (port->device->speed) {
        case USB_SPEED_LOW:
            port->status |= USB_PORT_STAT_LOW_SPEED;
            break;
        case USB_SPEED_HIGH:
            port->status |= USB_PORT_STAT_HIGH_SPEED;
            break;
        case USB_SPEED_SUPER:
        case USB_SPEED_SUPER_PLUS:
            port->status |= USB_PORT_STAT_SUPER_SPEED;
            break;
        }
    }
    
    port->status &= ~USB_PORT_STAT_RESET;
    port->change |= USB_PORT_STAT_C_RESET;
    
    /* Notify host controller */
    if (port->bus->port_status_changed) {
        port->bus->port_status_changed(port->bus->hc, port->index);
    }
}

/* ===========================================================================
 * USB Device Management
 * ===========================================================================
 */

/**
 * Allocate a USB device
 */
usb_device_t *usb_device_alloc(const char *name, uint16_t vendor_id,
                               uint16_t product_id, uint8_t speed,
                               const usb_device_ops_t *ops)
{
    usb_device_t *dev;
    
    dev = kzalloc(sizeof(usb_device_t), GFP_KERNEL);
    if (!dev) {
        return NULL;
    }
    
    dev->name = name;
    dev->vendor_id = vendor_id;
    dev->product_id = product_id;
    dev->speed = speed;
    dev->ops = ops;
    dev->state = USB_STATE_NOTATTACHED;
    
    /* Initialize endpoint 0 */
    dev->ep0.dev = dev;
    dev->ep0.addr = 0;
    dev->ep0.type = USB_ENDPOINT_XFER_CONTROL;
    dev->ep0.max_packet = usb_ep0_max_packet(speed);
    
    return dev;
}

/**
 * Attach device to a port
 */
int usb_device_attach(usb_device_t *dev, usb_port_t *port)
{
    if (!dev || !port) {
        return -EINVAL;
    }
    
    if (port->device) {
        return -EBUSY;  /* Port already has a device */
    }
    
    if (!(port->status & USB_PORT_STAT_POWER)) {
        return -ENODEV;  /* Port not powered */
    }
    
    dev->port = port;
    dev->bus = port->bus;
    port->device = dev;
    
    /* Update port status */
    port->status |= USB_PORT_STAT_CONNECTION;
    port->change |= USB_PORT_STAT_C_CONNECTION;
    
    dev->state = USB_STATE_ATTACHED;
    
    /* Call device attach handler */
    if (dev->ops && dev->ops->attach) {
        dev->ops->attach(dev);
    }
    
    /* Notify host controller */
    if (port->bus->port_status_changed) {
        port->bus->port_status_changed(port->bus->hc, port->index);
    }
    
    if (port->bus->device_attached) {
        port->bus->device_attached(port->bus->hc, dev);
    }
    
    pr_info("usb: Attached %s to port %d (%s)\n",
            dev->name, port->index, usb_speed_name(dev->speed));
    
    return 0;
}

/**
 * Detach device from port
 */
void usb_device_detach(usb_device_t *dev)
{
    usb_port_t *port;
    
    if (!dev || !dev->port) {
        return;
    }
    
    port = dev->port;
    
    /* Call device detach handler */
    if (dev->ops && dev->ops->detach) {
        dev->ops->detach(dev);
    }
    
    /* Notify host controller */
    if (port->bus->device_detached) {
        port->bus->device_detached(port->bus->hc, dev);
    }
    
    /* Update port status */
    port->status &= ~(USB_PORT_STAT_CONNECTION | USB_PORT_STAT_ENABLE);
    port->change |= USB_PORT_STAT_C_CONNECTION;
    
    /* Remove device from bus */
    if (dev->addr > 0 && dev->addr <= USB_MAX_DEVICES) {
        port->bus->devices[dev->addr] = NULL;
        port->bus->device_count--;
    }
    
    port->device = NULL;
    dev->port = NULL;
    dev->bus = NULL;
    dev->addr = 0;
    dev->state = USB_STATE_NOTATTACHED;
    
    /* Notify host controller of port change */
    if (port->bus->port_status_changed) {
        port->bus->port_status_changed(port->bus->hc, port->index);
    }
    
    pr_info("usb: Detached %s from port %d\n", dev->name, port->index);
}

/**
 * Reset device
 */
void usb_device_reset(usb_device_t *dev)
{
    if (!dev) {
        return;
    }
    
    /* Reset address to default */
    if (dev->addr > 0 && dev->bus) {
        dev->bus->devices[dev->addr] = NULL;
    }
    dev->addr = 0;
    
    /* Reset configuration */
    dev->configuration = 0;
    
    /* Reset endpoint 0 */
    dev->ep0.halted = false;
    dev->ep0.max_packet = usb_ep0_max_packet(dev->speed);
    
    /* Clear setup state */
    dev->setup_state = 0;
    dev->setup_len = 0;
    dev->setup_index = 0;
    
    dev->state = USB_STATE_DEFAULT;
    
    /* Call device-specific reset */
    if (dev->ops && dev->ops->reset) {
        dev->ops->reset(dev);
    }
    
    pr_debug("usb: Reset device %s\n", dev->name);
}

/**
 * Destroy device
 */
void usb_device_destroy(usb_device_t *dev)
{
    int i;
    
    if (!dev) {
        return;
    }
    
    /* Detach if attached */
    if (dev->port) {
        usb_device_detach(dev);
    }
    
    /* Call device-specific destroy */
    if (dev->ops && dev->ops->destroy) {
        dev->ops->destroy(dev);
    }
    
    /* Free endpoints */
    for (i = 0; i < USB_MAX_ENDPOINTS; i++) {
        if (dev->endpoints[i]) {
            kfree(dev->endpoints[i]);
        }
    }
    
    /* Free descriptors */
    if (dev->device_desc) {
        kfree(dev->device_desc);
    }
    if (dev->config_descs) {
        for (i = 0; i < dev->num_configs; i++) {
            kfree(dev->config_descs[i]);
        }
        kfree(dev->config_descs);
    }
    
    kfree(dev);
}

/* ===========================================================================
 * Standard USB Request Handling
 * ===========================================================================
 */

/**
 * Handle GET_DESCRIPTOR request
 */
static int usb_handle_get_descriptor(usb_device_t *dev, usb_setup_packet_t *setup,
                                     uint8_t *data, int *len)
{
    uint8_t type = setup->wValue >> 8;
    uint8_t index = setup->wValue & 0xFF;
    int ret = -1;
    
    switch (type) {
    case USB_DT_DEVICE:
        if (dev->device_desc) {
            *len = min((int)setup->wLength, (int)sizeof(usb_device_descriptor_t));
            memcpy(data, dev->device_desc, *len);
            ret = 0;
        }
        break;
        
    case USB_DT_CONFIG:
        if (index < dev->num_configs && dev->config_descs[index]) {
            uint16_t total = dev->config_descs[index]->wTotalLength;
            *len = min((int)setup->wLength, (int)total);
            memcpy(data, dev->config_descs[index], *len);
            ret = 0;
        }
        break;
        
    case USB_DT_STRING:
        if (index == 0) {
            /* Language ID descriptor */
            data[0] = 4;
            data[1] = USB_DT_STRING;
            data[2] = 0x09;  /* English (US) */
            data[3] = 0x04;
            *len = min((int)setup->wLength, 4);
            ret = 0;
        } else if (index <= dev->num_strings && dev->strings[index - 1]) {
            const char *str = dev->strings[index - 1];
            int slen = strlen(str);
            int i;
            
            data[0] = 2 + slen * 2;
            data[1] = USB_DT_STRING;
            for (i = 0; i < slen && i < (setup->wLength - 2) / 2; i++) {
                data[2 + i * 2] = str[i];
                data[2 + i * 2 + 1] = 0;
            }
            *len = min((int)setup->wLength, 2 + slen * 2);
            ret = 0;
        }
        break;
        
    case USB_DT_DEVICE_QUALIFIER:
        /* Only for High-Speed devices */
        if (dev->speed == USB_SPEED_HIGH) {
            data[0] = 10;
            data[1] = USB_DT_DEVICE_QUALIFIER;
            data[2] = 0x00;  /* USB 2.0 */
            data[3] = 0x02;
            data[4] = dev->device_class;
            data[5] = dev->device_subclass;
            data[6] = dev->device_protocol;
            data[7] = 64;    /* Max packet size */
            data[8] = dev->num_configs;
            data[9] = 0;
            *len = min((int)setup->wLength, 10);
            ret = 0;
        }
        break;
    }
    
    return ret;
}

/**
 * Handle SET_ADDRESS request
 */
static int usb_handle_set_address(usb_device_t *dev, usb_setup_packet_t *setup)
{
    uint8_t addr = setup->wValue & 0x7F;
    
    if (addr == 0 || addr > USB_MAX_DEVICES) {
        return -1;
    }
    
    if (!dev->bus) {
        return -1;
    }
    
    /* Assign address */
    dev->addr = addr;
    dev->bus->devices[addr] = dev;
    dev->bus->device_count++;
    dev->state = USB_STATE_ADDRESS;
    
    pr_debug("usb: %s assigned address %d\n", dev->name, addr);
    
    return 0;
}

/**
 * Handle SET_CONFIGURATION request
 */
static int usb_handle_set_configuration(usb_device_t *dev, usb_setup_packet_t *setup)
{
    uint8_t config = setup->wValue & 0xFF;
    
    if (config == 0) {
        /* Deconfigure device */
        dev->configuration = 0;
        dev->state = USB_STATE_ADDRESS;
        return 0;
    }
    
    /* Find configuration */
    for (int i = 0; i < dev->num_configs; i++) {
        if (dev->config_descs[i]->bConfigurationValue == config) {
            dev->configuration = config;
            dev->state = USB_STATE_CONFIGURED;
            pr_debug("usb: %s configured with config %d\n", dev->name, config);
            return 0;
        }
    }
    
    return -1;  /* Configuration not found */
}

/**
 * Handle standard control request
 */
int usb_handle_control(usb_device_t *dev, usb_setup_packet_t *setup,
                       uint8_t *data, int *len)
{
    uint8_t type = setup->bmRequestType & USB_TYPE_VENDOR;
    int ret = -1;
    
    *len = 0;
    
    /* Try device-specific handler first */
    if (dev->ops && dev->ops->handle_control) {
        ret = dev->ops->handle_control(dev, setup, data, len);
        if (ret >= 0) {
            return ret;
        }
    }
    
    /* Handle standard requests */
    if (type != USB_TYPE_STANDARD) {
        return USB_RET_STALL;
    }
    
    switch (setup->bRequest) {
    case USB_REQ_GET_STATUS:
        data[0] = 0;
        data[1] = 0;
        if (dev->remote_wakeup) {
            data[0] |= 0x02;
        }
        *len = 2;
        ret = 0;
        break;
        
    case USB_REQ_CLEAR_FEATURE:
        if (setup->wValue == 1) {  /* DEVICE_REMOTE_WAKEUP */
            dev->remote_wakeup = false;
            ret = 0;
        }
        break;
        
    case USB_REQ_SET_FEATURE:
        if (setup->wValue == 1) {  /* DEVICE_REMOTE_WAKEUP */
            dev->remote_wakeup = true;
            ret = 0;
        }
        break;
        
    case USB_REQ_SET_ADDRESS:
        ret = usb_handle_set_address(dev, setup);
        break;
        
    case USB_REQ_GET_DESCRIPTOR:
        ret = usb_handle_get_descriptor(dev, setup, data, len);
        break;
        
    case USB_REQ_GET_CONFIGURATION:
        data[0] = dev->configuration;
        *len = 1;
        ret = 0;
        break;
        
    case USB_REQ_SET_CONFIGURATION:
        ret = usb_handle_set_configuration(dev, setup);
        break;
        
    case USB_REQ_GET_INTERFACE:
        data[0] = 0;
        *len = 1;
        ret = 0;
        break;
        
    case USB_REQ_SET_INTERFACE:
        ret = 0;  /* Accept but ignore */
        break;
    }
    
    if (ret < 0) {
        return USB_RET_STALL;
    }
    
    dev->ctrl_transfers++;
    return USB_RET_SUCCESS;
}

/* ===========================================================================
 * Endpoint Management
 * ===========================================================================
 */

/**
 * Add endpoint to device
 */
int usb_device_add_endpoint(usb_device_t *dev, uint8_t addr, uint8_t type,
                            uint16_t max_packet, uint8_t interval)
{
    usb_endpoint_t *ep;
    int ep_num = addr & 0x0F;
    int ep_idx = (ep_num * 2) + ((addr & USB_DIR_IN) ? 1 : 0);
    
    if (!dev || ep_idx >= USB_MAX_ENDPOINTS) {
        return -EINVAL;
    }
    
    if (dev->endpoints[ep_idx]) {
        return -EEXIST;
    }
    
    ep = kzalloc(sizeof(usb_endpoint_t), GFP_KERNEL);
    if (!ep) {
        return -ENOMEM;
    }
    
    ep->dev = dev;
    ep->addr = addr;
    ep->type = type;
    ep->max_packet = max_packet;
    ep->interval = interval;
    
    dev->endpoints[ep_idx] = ep;
    dev->num_endpoints++;
    
    return 0;
}

/**
 * Find endpoint by address
 */
usb_endpoint_t *usb_device_find_endpoint(usb_device_t *dev, uint8_t addr)
{
    int ep_num = addr & 0x0F;
    int ep_idx;
    
    if (!dev) {
        return NULL;
    }
    
    if (ep_num == 0) {
        return &dev->ep0;
    }
    
    ep_idx = (ep_num * 2) + ((addr & USB_DIR_IN) ? 1 : 0);
    
    if (ep_idx >= USB_MAX_ENDPOINTS) {
        return NULL;
    }
    
    return dev->endpoints[ep_idx];
}

/* ===========================================================================
 * Debug
 * ===========================================================================
 */

/**
 * Dump USB device info
 */
void usb_device_dump(usb_device_t *dev)
{
    int i;
    
    if (!dev) {
        return;
    }
    
    pr_info("USB Device: %s\n", dev->name);
    pr_info("  VID:PID: %04x:%04x\n", dev->vendor_id, dev->product_id);
    pr_info("  Speed: %s\n", usb_speed_name(dev->speed));
    pr_info("  Address: %d\n", dev->addr);
    pr_info("  State: %d\n", dev->state);
    pr_info("  Configuration: %d\n", dev->configuration);
    
    pr_info("  Transfers: ctrl=%lu bulk=%lu int=%lu isoc=%lu\n",
            dev->ctrl_transfers, dev->bulk_transfers,
            dev->int_transfers, dev->isoc_transfers);
    
    pr_info("  Endpoints:\n");
    pr_info("    EP0: max_packet=%d\n", dev->ep0.max_packet);
    
    for (i = 0; i < USB_MAX_ENDPOINTS; i++) {
        if (dev->endpoints[i]) {
            usb_endpoint_t *ep = dev->endpoints[i];
            const char *type_str = "unknown";
            
            switch (ep->type) {
            case USB_ENDPOINT_XFER_CONTROL: type_str = "control"; break;
            case USB_ENDPOINT_XFER_BULK:    type_str = "bulk"; break;
            case USB_ENDPOINT_XFER_INT:     type_str = "interrupt"; break;
            case USB_ENDPOINT_XFER_ISOC:    type_str = "isochronous"; break;
            }
            
            pr_info("    EP%d %s: %s max_packet=%d interval=%d\n",
                    ep->addr & 0x0F,
                    (ep->addr & USB_DIR_IN) ? "IN" : "OUT",
                    type_str, ep->max_packet, ep->interval);
        }
    }
}

/**
 * Dump USB bus info
 */
void usb_bus_dump(usb_bus_t *bus)
{
    int i;
    
    if (!bus) {
        return;
    }
    
    pr_info("USB Bus %d (%s): %d ports, %d devices\n",
            bus->bus_num, bus->hc_type ? bus->hc_type : "unknown",
            bus->num_ports, bus->device_count);
    
    for (i = 0; i < bus->num_ports; i++) {
        usb_port_t *port = &bus->ports[i];
        
        pr_info("  Port %d: status=0x%04x change=0x%04x",
                port->index, port->status, port->change);
        
        if (port->device) {
            pr_info(" -> %s (addr %d)\n", 
                    port->device->name, port->device->addr);
        } else {
            pr_info(" (empty)\n");
        }
    }
}
