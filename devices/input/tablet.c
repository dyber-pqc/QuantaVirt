/* ===========================================================================
 * QuantaVirt Hypervisor - USB Tablet Emulation
 * File: devices/input/tablet.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * USB HID Tablet device emulation for absolute pointer positioning.
 *
 * Features:
 *   - Absolute coordinate positioning
 *   - Multi-button support
 *   - Scroll wheel support
 *   - USB HID protocol compliance
 *   - Configurable resolution
 *
 * Unlike PS/2 mouse which uses relative coordinates, USB tablets provide
 * absolute coordinates making them ideal for VNC/SPICE remote display.
 * ===========================================================================
 */

#include <quantavirt/debug.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/types.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

/* USB HID Constants */
#define USB_CLASS_HID 0x03
#define USB_SUBCLASS_BOOT 0x01
#define USB_PROTOCOL_MOUSE 0x02

/* HID Descriptor Types */
#define HID_DT_HID 0x21
#define HID_DT_REPORT 0x22
#define HID_DT_PHYSICAL 0x23

/* HID Request Types */
#define HID_REQ_GET_REPORT 0x01
#define HID_REQ_GET_IDLE 0x02
#define HID_REQ_GET_PROTOCOL 0x03
#define HID_REQ_SET_REPORT 0x09
#define HID_REQ_SET_IDLE 0x0A
#define HID_REQ_SET_PROTOCOL 0x0B

/* Report Types */
#define HID_REPORT_INPUT 0x01
#define HID_REPORT_OUTPUT 0x02
#define HID_REPORT_FEATURE 0x03

/* Default tablet resolution */
#define TABLET_DEFAULT_WIDTH 32767
#define TABLET_DEFAULT_HEIGHT 32767

/* Button masks */
#define TABLET_BTN_LEFT (1 << 0)
#define TABLET_BTN_RIGHT (1 << 1)
#define TABLET_BTN_MIDDLE (1 << 2)
#define TABLET_BTN_SIDE (1 << 3)
#define TABLET_BTN_EXTRA (1 << 4)

/* Queue size */
#define TABLET_QUEUE_SIZE 64

/* ===========================================================================
 * USB Descriptors
 * ===========================================================================
 */

/* Device Descriptor */
static const uint8_t tablet_device_desc[] = {
    0x12,       /* bLength */
    0x01,       /* bDescriptorType (Device) */
    0x00, 0x02, /* bcdUSB 2.0 */
    0x00,       /* bDeviceClass */
    0x00,       /* bDeviceSubClass */
    0x00,       /* bDeviceProtocol */
    0x08,       /* bMaxPacketSize0 */
    0x27, 0x06, /* idVendor (QEMU) */
    0x01, 0x00, /* idProduct */
    0x00, 0x01, /* bcdDevice */
    0x01,       /* iManufacturer */
    0x02,       /* iProduct */
    0x03,       /* iSerialNumber */
    0x01,       /* bNumConfigurations */
};

/* Configuration Descriptor */
static const uint8_t tablet_config_desc[] = {
    /* Configuration */
    0x09, /* bLength */
    0x02, /* bDescriptorType (Configuration) */
    0x22,
    0x00, /* wTotalLength */
    0x01, /* bNumInterfaces */
    0x01, /* bConfigurationValue */
    0x00, /* iConfiguration */
    0xA0, /* bmAttributes (Remote Wakeup) */
    0x32, /* bMaxPower (100mA) */

    /* Interface */
    0x09,          /* bLength */
    0x04,          /* bDescriptorType (Interface) */
    0x00,          /* bInterfaceNumber */
    0x00,          /* bAlternateSetting */
    0x01,          /* bNumEndpoints */
    USB_CLASS_HID, /* bInterfaceClass */
    0x00,          /* bInterfaceSubClass (no boot) */
    0x00,          /* bInterfaceProtocol */
    0x00,          /* iInterface */

    /* HID */
    0x09,       /* bLength */
    HID_DT_HID, /* bDescriptorType (HID) */
    0x01,
    0x01,          /* bcdHID 1.01 */
    0x00,          /* bCountryCode */
    0x01,          /* bNumDescriptors */
    HID_DT_REPORT, /* bDescriptorType (Report) */
    0x35,
    0x00, /* wDescriptorLength */

    /* Endpoint IN */
    0x07, /* bLength */
    0x05, /* bDescriptorType (Endpoint) */
    0x81, /* bEndpointAddress (IN 1) */
    0x03, /* bmAttributes (Interrupt) */
    0x08,
    0x00, /* wMaxPacketSize */
    0x0A, /* bInterval (10ms) */
};

/* HID Report Descriptor for Tablet */
static const uint8_t tablet_hid_report_desc[] = {
    0x05,
    0x01, /* Usage Page (Generic Desktop) */
    0x09,
    0x02, /* Usage (Mouse) */
    0xA1,
    0x01, /* Collection (Application) */
    0x09,
    0x01, /*   Usage (Pointer) */
    0xA1,
    0x00, /*   Collection (Physical) */

    /* Buttons */
    0x05,
    0x09, /*     Usage Page (Button) */
    0x19,
    0x01, /*     Usage Minimum (1) */
    0x29,
    0x05, /*     Usage Maximum (5) */
    0x15,
    0x00, /*     Logical Minimum (0) */
    0x25,
    0x01, /*     Logical Maximum (1) */
    0x95,
    0x05, /*     Report Count (5) */
    0x75,
    0x01, /*     Report Size (1) */
    0x81,
    0x02, /*     Input (Data, Variable, Absolute) */

    /* Padding */
    0x95,
    0x01, /*     Report Count (1) */
    0x75,
    0x03, /*     Report Size (3) */
    0x81,
    0x01, /*     Input (Constant) */

    /* X/Y Absolute */
    0x05,
    0x01, /*     Usage Page (Generic Desktop) */
    0x09,
    0x30, /*     Usage (X) */
    0x09,
    0x31, /*     Usage (Y) */
    0x15,
    0x00, /*     Logical Minimum (0) */
    0x26,
    0xFF,
    0x7F, /*     Logical Maximum (32767) */
    0x35,
    0x00, /*     Physical Minimum (0) */
    0x46,
    0xFF,
    0x7F, /*     Physical Maximum (32767) */
    0x75,
    0x10, /*     Report Size (16) */
    0x95,
    0x02, /*     Report Count (2) */
    0x81,
    0x02, /*     Input (Data, Variable, Absolute) */

    /* Wheel */
    0x09,
    0x38, /*     Usage (Wheel) */
    0x15,
    0x81, /*     Logical Minimum (-127) */
    0x25,
    0x7F, /*     Logical Maximum (127) */
    0x75,
    0x08, /*     Report Size (8) */
    0x95,
    0x01, /*     Report Count (1) */
    0x81,
    0x06, /*     Input (Data, Variable, Relative) */

    0xC0, /*   End Collection */
    0xC0, /* End Collection */
};

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* HID Report (6 bytes) */
typedef struct tablet_report {
    uint8_t buttons;
    uint16_t x;
    uint16_t y;
    int8_t wheel;
} __attribute__((packed)) tablet_report_t;

/* Tablet state */
typedef struct usb_tablet {
    /* USB state */
    uint8_t address;
    uint8_t config;
    uint8_t interface;
    uint8_t protocol;
    uint8_t idle;

    /* HID state */
    uint8_t buttons;
    uint16_t x;
    uint16_t y;
    int8_t wheel;

    /* Resolution */
    uint16_t width;
    uint16_t height;

    /* Report queue */
    tablet_report_t queue[TABLET_QUEUE_SIZE];
    int queue_head;
    int queue_tail;
    int queue_count;

    /* Last sent report */
    tablet_report_t last_report;
    bool report_pending;

    /* Callbacks */
    void (*send_report)(void *opaque, const void *data, int len);
    void *send_opaque;

    /* Statistics */
    uint64_t reports_sent;
    uint64_t events_received;

} usb_tablet_t;

/* Forward declaration for usb_tablet_reset (defined later in this file) */
void usb_tablet_reset(usb_tablet_t *tablet);

/* ===========================================================================
 * Report Generation
 * ===========================================================================
 */

static void tablet_build_report(usb_tablet_t *tablet, tablet_report_t *report) {
    report->buttons = tablet->buttons;
    report->x = tablet->x;
    report->y = tablet->y;
    report->wheel = tablet->wheel;

    tablet->wheel = 0; /* Clear wheel after report */
}

static bool tablet_report_changed(usb_tablet_t *tablet,
                                  tablet_report_t *report) {
    if (report->buttons != tablet->last_report.buttons)
        return true;
    if (report->x != tablet->last_report.x)
        return true;
    if (report->y != tablet->last_report.y)
        return true;
    if (report->wheel != 0)
        return true;
    return false;
}

static void tablet_send_report(usb_tablet_t *tablet) {
    tablet_report_t report;

    tablet_build_report(tablet, &report);

    if (!tablet_report_changed(tablet, &report))
        return;

    tablet->last_report = report;
    tablet->reports_sent++;

    if (tablet->send_report) {
        tablet->send_report(tablet->send_opaque, &report, sizeof(report));
    }
}

/* ===========================================================================
 * USB Control Requests
 * ===========================================================================
 */

int tablet_handle_control(usb_tablet_t *tablet, uint8_t request_type,
                          uint8_t request, uint16_t value, uint16_t index,
                          uint8_t *data, int length) {
    uint8_t type = request_type & 0x60;
    uint8_t recipient = request_type & 0x1F;

    /* Standard requests */
    if (type == 0x00) {
        switch (request) {
        case 0x06: /* GET_DESCRIPTOR */
            switch (value >> 8) {
            case 0x01: /* Device */
                memcpy(data, tablet_device_desc, sizeof(tablet_device_desc));
                return sizeof(tablet_device_desc);

            case 0x02: /* Configuration */
                memcpy(data, tablet_config_desc, sizeof(tablet_config_desc));
                return sizeof(tablet_config_desc);

            case 0x22: /* HID Report */
                memcpy(data, tablet_hid_report_desc,
                       sizeof(tablet_hid_report_desc));
                return sizeof(tablet_hid_report_desc);
            }
            break;

        case 0x05: /* SET_ADDRESS */
            tablet->address = value & 0x7F;
            return 0;

        case 0x09: /* SET_CONFIGURATION */
            tablet->config = value & 0xFF;
            return 0;
        }
    }

    /* HID Class requests */
    if (type == 0x20 && recipient == 0x01) {
        switch (request) {
        case HID_REQ_GET_REPORT: {
            tablet_report_t report;
            tablet_build_report(tablet, &report);
            memcpy(data, &report, sizeof(report));
            return sizeof(report);
        }

        case HID_REQ_GET_IDLE:
            data[0] = tablet->idle;
            return 1;

        case HID_REQ_GET_PROTOCOL:
            data[0] = tablet->protocol;
            return 1;

        case HID_REQ_SET_IDLE:
            tablet->idle = (value >> 8) & 0xFF;
            return 0;

        case HID_REQ_SET_PROTOCOL:
            tablet->protocol = value & 0xFF;
            return 0;
        }
    }

    return -1; /* Stall */
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

usb_tablet_t *usb_tablet_create(void) {
    usb_tablet_t *tablet;

    tablet = kzalloc(sizeof(usb_tablet_t), GFP_KERNEL);
    if (!tablet)
        return NULL;

    usb_tablet_reset(tablet);

    pr_info("tablet: Created USB tablet\n");
    return tablet;
}

void usb_tablet_destroy(usb_tablet_t *tablet) {
    if (!tablet)
        return;

    pr_info("tablet: Destroyed (reports=%lu events=%lu)\n",
            tablet->reports_sent, tablet->events_received);

    kfree(tablet);
}

void usb_tablet_reset(usb_tablet_t *tablet) {
    if (!tablet)
        return;

    tablet->address = 0;
    tablet->config = 0;
    tablet->interface = 0;
    tablet->protocol = 1; /* Report protocol */
    tablet->idle = 0;

    tablet->buttons = 0;
    tablet->x = TABLET_DEFAULT_WIDTH / 2;
    tablet->y = TABLET_DEFAULT_HEIGHT / 2;
    tablet->wheel = 0;

    tablet->width = TABLET_DEFAULT_WIDTH;
    tablet->height = TABLET_DEFAULT_HEIGHT;

    tablet->queue_head = 0;
    tablet->queue_tail = 0;
    tablet->queue_count = 0;

    memset(&tablet->last_report, 0, sizeof(tablet->last_report));
    tablet->report_pending = false;
}

void usb_tablet_set_send_callback(usb_tablet_t *tablet,
                                  void (*cb)(void *, const void *, int),
                                  void *opaque) {
    tablet->send_report = cb;
    tablet->send_opaque = opaque;
}

void usb_tablet_set_resolution(usb_tablet_t *tablet, uint16_t width,
                               uint16_t height) {
    if (!tablet)
        return;
    tablet->width = width ? width : TABLET_DEFAULT_WIDTH;
    tablet->height = height ? height : TABLET_DEFAULT_HEIGHT;
}

void usb_tablet_motion(usb_tablet_t *tablet, int x, int y) {
    if (!tablet)
        return;

    tablet->events_received++;

    /* Clamp to resolution */
    if (x < 0)
        x = 0;
    if (y < 0)
        y = 0;
    if (x > tablet->width)
        x = tablet->width;
    if (y > tablet->height)
        y = tablet->height;

    tablet->x = x;
    tablet->y = y;

    tablet_send_report(tablet);
}

void usb_tablet_button(usb_tablet_t *tablet, int button, bool pressed) {
    if (!tablet)
        return;
    if (button < 0 || button > 4)
        return;

    tablet->events_received++;

    if (pressed) {
        tablet->buttons |= (1 << button);
    } else {
        tablet->buttons &= ~(1 << button);
    }

    tablet_send_report(tablet);
}

void usb_tablet_scroll(usb_tablet_t *tablet, int delta) {
    if (!tablet)
        return;

    tablet->events_received++;

    /* Clamp wheel value */
    if (delta > 127)
        delta = 127;
    if (delta < -127)
        delta = -127;

    tablet->wheel = delta;

    tablet_send_report(tablet);
}

void usb_tablet_sync(usb_tablet_t *tablet) {
    if (!tablet)
        return;
    tablet_send_report(tablet);
}

/* Get current position */
void usb_tablet_get_position(usb_tablet_t *tablet, int *x, int *y) {
    if (!tablet)
        return;
    if (x)
        *x = tablet->x;
    if (y)
        *y = tablet->y;
}

uint8_t usb_tablet_get_buttons(usb_tablet_t *tablet) {
    return tablet ? tablet->buttons : 0;
}