/* ===========================================================================
 * QuantaVirt Hypervisor - USB Device Passthrough
 * File: devices/bus/usb/usb_passthrough.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Passes physical USB devices directly to guest VMs.
 *
 * USB passthrough allows guests to directly access USB devices attached
 * to the host, providing:
 *   - Near-native USB performance
 *   - Full device feature support
 *   - Hot-plug/unplug handling
 *
 * Implementation Options:
 *   1. libusb-based: User-space USB access via libusb
 *   2. usbfs-based: Direct access to /dev/bus/usb/*
 *   3. VFIO-based: For USB controllers (whole controller passthrough)
 *
 * Device Identification:
 *   - By vendor:product ID (e.g., "1234:5678")
 *   - By bus:device address (e.g., "1-3")
 *   - By physical port path (e.g., "1-1.2.3")
 *
 * Limitations:
 *   - Device must be unbound from host drivers
 *   - Some devices may not work well with passthrough
 *   - USB 3.0 streams not fully supported
 * ===========================================================================
 */

#ifdef QUANTAVIRT_HOST_USB_BUILD

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/debug.h>
#include <quantavirt/usb.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

/* usbfs paths */
#define USBFS_PATH              "/dev/bus/usb"
#define SYSFS_USB_PATH          "/sys/bus/usb/devices"

/* usbfs ioctl commands */
#define USBDEVFS_CONTROL        _IOWR('U', 0, struct usbdevfs_ctrltransfer)
#define USBDEVFS_BULK           _IOWR('U', 2, struct usbdevfs_bulktransfer)
#define USBDEVFS_RESETEP        _IOR('U', 3, unsigned int)
#define USBDEVFS_SETINTERFACE   _IOR('U', 4, struct usbdevfs_setinterface)
#define USBDEVFS_SETCONFIGURATION _IOR('U', 5, unsigned int)
#define USBDEVFS_GETDRIVER      _IOW('U', 8, struct usbdevfs_getdriver)
#define USBDEVFS_SUBMITURB      _IOR('U', 10, struct usbdevfs_urb)
#define USBDEVFS_DISCARDURB     _IO('U', 11)
#define USBDEVFS_REAPURB        _IOW('U', 12, void *)
#define USBDEVFS_REAPURBNDELAY  _IOW('U', 13, void *)
#define USBDEVFS_CLAIMINTERFACE _IOR('U', 15, unsigned int)
#define USBDEVFS_RELEASEINTERFACE _IOR('U', 16, unsigned int)
#define USBDEVFS_CONNECTINFO    _IOW('U', 17, struct usbdevfs_connectinfo)
#define USBDEVFS_RESET          _IO('U', 20)
#define USBDEVFS_CLEAR_HALT     _IOR('U', 21, unsigned int)
#define USBDEVFS_DISCONNECT     _IO('U', 22)
#define USBDEVFS_CONNECT        _IO('U', 23)
#define USBDEVFS_GET_CAPABILITIES _IOR('U', 26, __u32)

/* URB types */
#define USBDEVFS_URB_TYPE_ISO           0
#define USBDEVFS_URB_TYPE_INTERRUPT     1
#define USBDEVFS_URB_TYPE_CONTROL       2
#define USBDEVFS_URB_TYPE_BULK          3

/* URB flags */
#define USBDEVFS_URB_SHORT_NOT_OK       0x01
#define USBDEVFS_URB_ISO_ASAP           0x02
#define USBDEVFS_URB_BULK_CONTINUATION  0x04
#define USBDEVFS_URB_ZERO_PACKET        0x40

/* Capabilities */
#define USBDEVFS_CAP_ZERO_PACKET        0x01
#define USBDEVFS_CAP_BULK_CONTINUATION  0x02
#define USBDEVFS_CAP_NO_PACKET_SIZE_LIM 0x04
#define USBDEVFS_CAP_BULK_SCATTER_GATHER 0x08
#define USBDEVFS_CAP_REAP_AFTER_DISCONNECT 0x10

/* ===========================================================================
 * usbfs Structures
 * ===========================================================================
 */

struct usbdevfs_ctrltransfer {
    uint8_t     bRequestType;
    uint8_t     bRequest;
    uint16_t    wValue;
    uint16_t    wIndex;
    uint16_t    wLength;
    uint32_t    timeout;        /* in milliseconds */
    void        *data;
};

struct usbdevfs_bulktransfer {
    unsigned int ep;
    unsigned int len;
    unsigned int timeout;       /* in milliseconds */
    void        *data;
};

struct usbdevfs_setinterface {
    unsigned int interface;
    unsigned int altsetting;
};

struct usbdevfs_getdriver {
    unsigned int interface;
    char        driver[256];
};

struct usbdevfs_connectinfo {
    unsigned int devnum;
    unsigned char slow;
};

struct usbdevfs_iso_packet_desc {
    unsigned int length;
    unsigned int actual_length;
    unsigned int status;
};

struct usbdevfs_urb {
    unsigned char type;
    unsigned char endpoint;
    int         status;
    unsigned int flags;
    void        *buffer;
    int         buffer_length;
    int         actual_length;
    int         start_frame;
    int         number_of_packets;      /* or stream_id for bulk streams */
    int         error_count;
    unsigned int signr;
    void        *usercontext;
    struct usbdevfs_iso_packet_desc iso_frame_desc[0];
};

/* ===========================================================================
 * Passthrough Device State
 * ===========================================================================
 */

/* Pending URB */
typedef struct pt_urb {
    struct usbdevfs_urb urb;
    usb_transfer_t      *xfer;          /* Associated transfer */
    struct pt_urb       *next;
    uint8_t             buffer[4096];   /* Transfer buffer */
} pt_urb_t;

/* Passthrough device */
typedef struct usb_passthrough {
    /* USB device (guest view) */
    usb_device_t        *dev;
    
    /* Host device identification */
    uint16_t            host_vendor;
    uint16_t            host_product;
    uint8_t             host_bus;
    uint8_t             host_addr;
    char                host_path[64];  /* e.g., "/dev/bus/usb/001/002" */
    char                port_path[32];  /* e.g., "1-1.2" */
    
    /* File descriptor */
    int                 fd;
    
    /* Capabilities */
    uint32_t            caps;
    
    /* Claimed interfaces */
    uint32_t            claimed_ifaces;
    
    /* Pending URBs */
    pt_urb_t            *pending_urbs;
    int                 num_pending;
    
    /* Configuration */
    uint8_t             configuration;
    
    /* Statistics */
    uint64_t            ctrl_transfers;
    uint64_t            bulk_transfers;
    uint64_t            int_transfers;
    uint64_t            isoc_transfers;
    uint64_t            errors;
    
    /* State */
    bool                connected;
    bool                reset_pending;
    
} usb_passthrough_t;

/* ===========================================================================
 * Host Device Discovery
 * ===========================================================================
 */

/**
 * Parse USB address string
 *
 * Formats:
 *   "VVVV:PPPP" - Vendor:Product ID
 *   "BUS.ADDR"  - Bus and device address
 *   "PORT_PATH" - Physical port path (e.g., "1-1.2.3")
 */
int pt_parse_usb_addr(const char *str, uint16_t *vendor, uint16_t *product,
                      uint8_t *bus, uint8_t *addr)
{
    unsigned int v, p, b, a;
    
    /* Try vendor:product format */
    if (sscanf(str, "%x:%x", &v, &p) == 2) {
        *vendor = v;
        *product = p;
        *bus = 0;
        *addr = 0;
        return 0;
    }
    
    /* Try bus.addr format */
    if (sscanf(str, "%u.%u", &b, &a) == 2) {
        *vendor = 0;
        *product = 0;
        *bus = b;
        *addr = a;
        return 0;
    }
    
    return -EINVAL;
}

/**
 * Find USB device by vendor:product
 */
static int pt_find_device_by_id(uint16_t vendor, uint16_t product,
                                uint8_t *bus, uint8_t *addr)
{
    DIR *dir;
    struct dirent *entry;
    char path[256];
    uint16_t v, p;
    
    dir = opendir(SYSFS_USB_PATH);
    if (!dir) {
        return -errno;
    }
    
    while ((entry = readdir(dir)) != NULL) {
        /* Skip directories starting with . */
        if (entry->d_name[0] == '.') {
            continue;
        }
        
        /* Read vendor ID */
        snprintf(path, sizeof(path), "%s/%s/idVendor",
                 SYSFS_USB_PATH, entry->d_name);
        FILE *f = fopen(path, "r");
        if (!f) continue;
        if (fscanf(f, "%hx", &v) != 1) {
            fclose(f);
            continue;
        }
        fclose(f);
        
        /* Read product ID */
        snprintf(path, sizeof(path), "%s/%s/idProduct",
                 SYSFS_USB_PATH, entry->d_name);
        f = fopen(path, "r");
        if (!f) continue;
        if (fscanf(f, "%hx", &p) != 1) {
            fclose(f);
            continue;
        }
        fclose(f);
        
        if (v == vendor && p == product) {
            /* Found it - get bus and address */
            snprintf(path, sizeof(path), "%s/%s/busnum",
                     SYSFS_USB_PATH, entry->d_name);
            f = fopen(path, "r");
            if (f) {
                unsigned int b;
                if (fscanf(f, "%u", &b) == 1) {
                    *bus = b;
                }
                fclose(f);
            }
            
            snprintf(path, sizeof(path), "%s/%s/devnum",
                     SYSFS_USB_PATH, entry->d_name);
            f = fopen(path, "r");
            if (f) {
                unsigned int a;
                if (fscanf(f, "%u", &a) == 1) {
                    *addr = a;
                }
                fclose(f);
            }
            
            closedir(dir);
            return 0;
        }
    }
    
    closedir(dir);
    return -ENODEV;
}

/**
 * Read device descriptors from host
 */
static int pt_read_descriptors(usb_passthrough_t *pt)
{
    uint8_t buf[256];
    struct usbdevfs_ctrltransfer ctrl;
    int ret;
    
    /* Read device descriptor */
    ctrl.bRequestType = USB_DIR_IN | USB_TYPE_STANDARD | USB_RECIP_DEVICE;
    ctrl.bRequest = USB_REQ_GET_DESCRIPTOR;
    ctrl.wValue = (USB_DT_DEVICE << 8);
    ctrl.wIndex = 0;
    ctrl.wLength = sizeof(usb_device_descriptor_t);
    ctrl.timeout = 1000;
    ctrl.data = buf;
    
    ret = ioctl(pt->fd, USBDEVFS_CONTROL, &ctrl);
    if (ret < 0) {
        return -errno;
    }
    
    /* Copy to device */
    pt->dev->device_desc = kmalloc(sizeof(usb_device_descriptor_t), GFP_KERNEL);
    if (!pt->dev->device_desc) {
        return -ENOMEM;
    }
    memcpy(pt->dev->device_desc, buf, sizeof(usb_device_descriptor_t));
    
    /* Read configuration descriptors */
    int num_configs = pt->dev->device_desc->bNumConfigurations;
    pt->dev->config_descs = kzalloc(num_configs * sizeof(void *), GFP_KERNEL);
    if (!pt->dev->config_descs) {
        return -ENOMEM;
    }
    pt->dev->num_configs = num_configs;
    
    for (int i = 0; i < num_configs; i++) {
        /* First read header to get total length */
        ctrl.wValue = (USB_DT_CONFIG << 8) | i;
        ctrl.wLength = 9;
        ctrl.data = buf;
        
        ret = ioctl(pt->fd, USBDEVFS_CONTROL, &ctrl);
        if (ret < 0) {
            continue;
        }
        
        uint16_t total_len = *(uint16_t *)&buf[2];
        if (total_len > sizeof(buf)) {
            total_len = sizeof(buf);
        }
        
        /* Read full configuration */
        ctrl.wLength = total_len;
        ret = ioctl(pt->fd, USBDEVFS_CONTROL, &ctrl);
        if (ret < 0) {
            continue;
        }
        
        pt->dev->config_descs[i] = kmalloc(total_len, GFP_KERNEL);
        if (pt->dev->config_descs[i]) {
            memcpy(pt->dev->config_descs[i], buf, total_len);
        }
    }
    
    return 0;
}

/* ===========================================================================
 * USB Device Operations
 * ===========================================================================
 */

/**
 * Handle control transfer
 */
static int pt_handle_control(usb_device_t *dev, usb_setup_packet_t *setup,
                             uint8_t *data, int *len)
{
    usb_passthrough_t *pt = (usb_passthrough_t *)dev->priv;
    struct usbdevfs_ctrltransfer ctrl;
    int ret;
    
    if (!pt || pt->fd < 0) {
        return USB_RET_NODEV;
    }
    
    /* Some requests need special handling */
    switch (setup->bRequest) {
    case USB_REQ_SET_CONFIGURATION:
        /* Claim interfaces after configuration */
        ret = ioctl(pt->fd, USBDEVFS_SETCONFIGURATION, &setup->wValue);
        if (ret < 0) {
            return USB_RET_STALL;
        }
        pt->configuration = setup->wValue;
        *len = 0;
        pt->ctrl_transfers++;
        return USB_RET_SUCCESS;
        
    case USB_REQ_SET_INTERFACE:
        {
            struct usbdevfs_setinterface si;
            si.interface = setup->wIndex;
            si.altsetting = setup->wValue;
            ret = ioctl(pt->fd, USBDEVFS_SETINTERFACE, &si);
            if (ret < 0) {
                return USB_RET_STALL;
            }
            *len = 0;
            pt->ctrl_transfers++;
            return USB_RET_SUCCESS;
        }
    }
    
    /* Forward to host device */
    ctrl.bRequestType = setup->bmRequestType;
    ctrl.bRequest = setup->bRequest;
    ctrl.wValue = setup->wValue;
    ctrl.wIndex = setup->wIndex;
    ctrl.wLength = setup->wLength;
    ctrl.timeout = 1000;  /* 1 second */
    ctrl.data = data;
    
    ret = ioctl(pt->fd, USBDEVFS_CONTROL, &ctrl);
    if (ret < 0) {
        pt->errors++;
        return USB_RET_STALL;
    }
    
    *len = ret;
    pt->ctrl_transfers++;
    
    return USB_RET_SUCCESS;
}

/**
 * Handle data transfer (bulk/interrupt)
 */
static int pt_handle_data(usb_device_t *dev, usb_endpoint_t *ep,
                          uint8_t *data, int len, bool in)
{
    usb_passthrough_t *pt = (usb_passthrough_t *)dev->priv;
    struct usbdevfs_bulktransfer bulk;
    int ret;
    
    if (!pt || pt->fd < 0) {
        return USB_RET_NODEV;
    }
    
    bulk.ep = ep->addr;
    bulk.len = len;
    bulk.timeout = 1000;
    bulk.data = data;
    
    ret = ioctl(pt->fd, USBDEVFS_BULK, &bulk);
    if (ret < 0) {
        pt->errors++;
        if (errno == EPIPE) {
            return USB_RET_STALL;
        }
        return USB_RET_IOERROR;
    }
    
    if (ep->type == USB_ENDPOINT_XFER_BULK) {
        pt->bulk_transfers++;
    } else {
        pt->int_transfers++;
    }
    
    return ret;  /* Return actual length */
}

/**
 * Initialize passthrough device
 */
static int pt_init(usb_device_t *dev)
{
    return 0;  /* Initialization done in pt_device_create */
}

/**
 * Reset passthrough device
 */
static void pt_reset(usb_device_t *dev)
{
    usb_passthrough_t *pt = (usb_passthrough_t *)dev->priv;
    
    if (!pt || pt->fd < 0) {
        return;
    }
    
    /* Reset host device */
    ioctl(pt->fd, USBDEVFS_RESET);
    
    pt->configuration = 0;
    pt->claimed_ifaces = 0;
    
    pr_debug("usb-pt: Reset device %04x:%04x\n",
             pt->host_vendor, pt->host_product);
}

/**
 * Destroy passthrough device
 */
static void pt_destroy(usb_device_t *dev)
{
    usb_passthrough_t *pt = (usb_passthrough_t *)dev->priv;
    pt_urb_t *urb, *next;
    
    if (!pt) {
        return;
    }
    
    /* Cancel pending URBs */
    urb = pt->pending_urbs;
    while (urb) {
        next = urb->next;
        if (pt->fd >= 0) {
            ioctl(pt->fd, USBDEVFS_DISCARDURB, &urb->urb);
        }
        kfree(urb);
        urb = next;
    }
    
    /* Release interfaces */
    for (int i = 0; i < 32; i++) {
        if (pt->claimed_ifaces & (1 << i)) {
            ioctl(pt->fd, USBDEVFS_RELEASEINTERFACE, &i);
        }
    }
    
    /* Close device */
    if (pt->fd >= 0) {
        close(pt->fd);
    }
    
    pr_info("usb-pt: Destroyed passthrough device %04x:%04x\n",
            pt->host_vendor, pt->host_product);
    
    kfree(pt);
    dev->priv = NULL;
}

/**
 * Attach handler
 */
static void pt_attach(usb_device_t *dev)
{
    usb_passthrough_t *pt = (usb_passthrough_t *)dev->priv;
    
    if (pt) {
        pt->connected = true;
    }
}

/**
 * Detach handler
 */
static void pt_detach(usb_device_t *dev)
{
    usb_passthrough_t *pt = (usb_passthrough_t *)dev->priv;
    
    if (pt) {
        pt->connected = false;
    }
}

static const usb_device_ops_t pt_device_ops = {
    .init = pt_init,
    .reset = pt_reset,
    .destroy = pt_destroy,
    .attach = pt_attach,
    .detach = pt_detach,
    .handle_control = pt_handle_control,
    .handle_data = pt_handle_data,
};

/* ===========================================================================
 * Interface Claiming
 * ===========================================================================
 */

/**
 * Claim all interfaces for a configuration
 */
static int pt_claim_interfaces(usb_passthrough_t *pt)
{
    usb_config_descriptor_t *cfg;
    uint8_t *ptr, *end;
    int ret;
    
    if (!pt->dev->config_descs || pt->configuration == 0) {
        return 0;
    }
    
    /* Find current configuration */
    cfg = NULL;
    for (int i = 0; i < pt->dev->num_configs; i++) {
        if (pt->dev->config_descs[i]->bConfigurationValue == pt->configuration) {
            cfg = pt->dev->config_descs[i];
            break;
        }
    }
    
    if (!cfg) {
        return -ENODEV;
    }
    
    /* Parse interfaces */
    ptr = (uint8_t *)cfg + cfg->bLength;
    end = (uint8_t *)cfg + cfg->wTotalLength;
    
    while (ptr < end) {
        usb_interface_descriptor_t *iface = (usb_interface_descriptor_t *)ptr;
        
        if (iface->bLength < 2) {
            break;
        }
        
        if (iface->bDescriptorType == USB_DT_INTERFACE) {
            int ifnum = iface->bInterfaceNumber;
            
            if (!(pt->claimed_ifaces & (1 << ifnum))) {
                /* Disconnect kernel driver if attached */
                struct usbdevfs_getdriver drv;
                drv.interface = ifnum;
                if (ioctl(pt->fd, USBDEVFS_GETDRIVER, &drv) == 0) {
                    /* Kernel driver attached - disconnect it */
                    struct {
                        unsigned int interface;
                    } dc;
                    dc.interface = ifnum;
                    ioctl(pt->fd, USBDEVFS_DISCONNECT, &dc);
                }
                
                /* Claim interface */
                ret = ioctl(pt->fd, USBDEVFS_CLAIMINTERFACE, &ifnum);
                if (ret < 0) {
                    pr_warn("usb-pt: Failed to claim interface %d: %d\n",
                            ifnum, errno);
                } else {
                    pt->claimed_ifaces |= (1 << ifnum);
                }
            }
        }
        
        ptr += iface->bLength;
    }
    
    return 0;
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

/**
 * Create USB passthrough device
 *
 * @param addr  Device address string (see pt_parse_usb_addr)
 * @return      USB device for registration, or NULL on error
 */
usb_device_t *usb_pt_device_create(const char *addr)
{
    usb_passthrough_t *pt;
    usb_device_t *dev;
    uint16_t vendor, product;
    uint8_t bus, device_addr;
    int ret;
    
    pt = kzalloc(sizeof(usb_passthrough_t), GFP_KERNEL);
    if (!pt) {
        return NULL;
    }
    
    pt->fd = -1;
    
    /* Parse address */
    ret = pt_parse_usb_addr(addr, &vendor, &product, &bus, &device_addr);
    if (ret < 0) {
        pr_err("usb-pt: Invalid address: %s\n", addr);
        kfree(pt);
        return NULL;
    }
    
    /* Find device if specified by vendor:product */
    if (vendor != 0 && product != 0) {
        ret = pt_find_device_by_id(vendor, product, &bus, &device_addr);
        if (ret < 0) {
            pr_err("usb-pt: Device %04x:%04x not found\n", vendor, product);
            kfree(pt);
            return NULL;
        }
        pt->host_vendor = vendor;
        pt->host_product = product;
    }
    
    pt->host_bus = bus;
    pt->host_addr = device_addr;
    
    /* Build device path */
    snprintf(pt->host_path, sizeof(pt->host_path),
             "%s/%03d/%03d", USBFS_PATH, bus, device_addr);
    
    /* Open device */
    pt->fd = open(pt->host_path, O_RDWR);
    if (pt->fd < 0) {
        pr_err("usb-pt: Cannot open %s: %d\n", pt->host_path, errno);
        kfree(pt);
        return NULL;
    }
    
    /* Get capabilities */
    ret = ioctl(pt->fd, USBDEVFS_GET_CAPABILITIES, &pt->caps);
    if (ret < 0) {
        pt->caps = 0;
    }
    
    /* Determine speed from connection info */
    struct usbdevfs_connectinfo ci;
    ret = ioctl(pt->fd, USBDEVFS_CONNECTINFO, &ci);
    uint8_t speed = USB_SPEED_FULL;
    if (ret == 0) {
        speed = ci.slow ? USB_SPEED_LOW : USB_SPEED_HIGH;
    }
    
    /* Create USB device */
    char name[64];
    snprintf(name, sizeof(name), "passthrough-%03d-%03d", bus, device_addr);
    
    dev = usb_device_alloc(name, pt->host_vendor, pt->host_product,
                           speed, &pt_device_ops);
    if (!dev) {
        close(pt->fd);
        kfree(pt);
        return NULL;
    }
    
    dev->priv = pt;
    pt->dev = dev;
    
    /* Read descriptors from host device */
    ret = pt_read_descriptors(pt);
    if (ret < 0) {
        pr_warn("usb-pt: Failed to read descriptors: %d\n", ret);
        /* Continue anyway - device may still work */
    }
    
    /* Update device info from descriptors */
    if (dev->device_desc) {
        dev->device_class = dev->device_desc->bDeviceClass;
        dev->device_subclass = dev->device_desc->bDeviceSubClass;
        dev->device_protocol = dev->device_desc->bDeviceProtocol;
        
        if (pt->host_vendor == 0) {
            pt->host_vendor = dev->device_desc->idVendor;
            pt->host_product = dev->device_desc->idProduct;
        }
    }
    
    pr_info("usb-pt: Created passthrough device %04x:%04x at %s\n",
            pt->host_vendor, pt->host_product, pt->host_path);
    
    return dev;
}

/**
 * Hot-plug handler for host USB device attachment
 */
int usb_pt_host_attach(usb_passthrough_t *pt)
{
    int ret;
    
    if (!pt || pt->fd >= 0) {
        return -EINVAL;
    }
    
    /* Re-open device */
    pt->fd = open(pt->host_path, O_RDWR);
    if (pt->fd < 0) {
        return -errno;
    }
    
    /* Re-read descriptors */
    ret = pt_read_descriptors(pt);
    if (ret < 0) {
        close(pt->fd);
        pt->fd = -1;
        return ret;
    }
    
    pt->connected = true;
    
    pr_info("usb-pt: Host device reconnected: %04x:%04x\n",
            pt->host_vendor, pt->host_product);
    
    return 0;
}

/**
 * Hot-unplug handler for host USB device removal
 */
void usb_pt_host_detach(usb_passthrough_t *pt)
{
    pt_urb_t *urb, *next;
    
    if (!pt) {
        return;
    }
    
    pt->connected = false;
    
    /* Cancel all pending URBs */
    urb = pt->pending_urbs;
    while (urb) {
        next = urb->next;
        if (urb->xfer && urb->xfer->callback) {
            urb->xfer->status = USB_RET_NODEV;
            urb->xfer->callback(urb->xfer);
        }
        kfree(urb);
        urb = next;
    }
    pt->pending_urbs = NULL;
    pt->num_pending = 0;
    
    /* Close device */
    if (pt->fd >= 0) {
        close(pt->fd);
        pt->fd = -1;
    }
    
    pr_info("usb-pt: Host device disconnected: %04x:%04x\n",
            pt->host_vendor, pt->host_product);
}

/**
 * Poll for completed URBs
 */
int usb_pt_poll(usb_passthrough_t *pt)
{
    struct usbdevfs_urb *urb;
    pt_urb_t *pt_urb, **prev;
    int ret;
    int completed = 0;
    
    if (!pt || pt->fd < 0) {
        return 0;
    }
    
    while (1) {
        ret = ioctl(pt->fd, USBDEVFS_REAPURBNDELAY, &urb);
        if (ret < 0) {
            if (errno == EAGAIN) {
                break;  /* No more completed URBs */
            }
            break;
        }
        
        /* Find our pt_urb */
        prev = &pt->pending_urbs;
        pt_urb = pt->pending_urbs;
        while (pt_urb) {
            if (&pt_urb->urb == urb) {
                /* Remove from list */
                *prev = pt_urb->next;
                pt->num_pending--;
                
                /* Complete transfer */
                if (pt_urb->xfer) {
                    pt_urb->xfer->actual_length = urb->actual_length;
                    pt_urb->xfer->status = (urb->status == 0) ? 
                                           USB_RET_SUCCESS : USB_RET_IOERROR;
                    pt_urb->xfer->complete = true;
                    
                    if (pt_urb->xfer->callback) {
                        pt_urb->xfer->callback(pt_urb->xfer);
                    }
                }
                
                kfree(pt_urb);
                completed++;
                break;
            }
            prev = &pt_urb->next;
            pt_urb = pt_urb->next;
        }
    }
    
    return completed;
}

/**
 * Dump passthrough device info
 */
void usb_pt_dump(usb_device_t *dev)
{
    usb_passthrough_t *pt;
    
    if (!dev || !dev->priv) {
        return;
    }
    
    pt = (usb_passthrough_t *)dev->priv;
    
    pr_info("USB Passthrough Device:\n");
    pr_info("  Host: %s (%04x:%04x)\n",
            pt->host_path, pt->host_vendor, pt->host_product);
    pr_info("  Bus: %d  Addr: %d\n", pt->host_bus, pt->host_addr);
    pr_info("  Connected: %s\n", pt->connected ? "yes" : "no");
    pr_info("  Configuration: %d\n", pt->configuration);
    pr_info("  Claimed interfaces: 0x%08x\n", pt->claimed_ifaces);
    pr_info("  Pending URBs: %d\n", pt->num_pending);
    pr_info("  Transfers: ctrl=%llu bulk=%llu int=%llu isoc=%llu\n",
            pt->ctrl_transfers, pt->bulk_transfers,
            pt->int_transfers, pt->isoc_transfers);
    pr_info("  Errors: %llu\n", pt->errors);
}

#endif /* QUANTAVIRT_HOST_USB_BUILD */
