/* ===========================================================================
 * QuantaVirt Hypervisor - VirtIO Input Device
 * File: devices/input/virtio_input.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * VirtIO Input device emulation (virtio-input).
 *
 * Features:
 *   - Keyboard input (evdev key codes)
 *   - Mouse input (relative motion, buttons)
 *   - Tablet input (absolute positioning)
 *   - Multi-touch support
 *   - LED feedback
 *
 * VirtIO Configuration:
 *   - Device ID: 18 (VIRTIO_ID_INPUT)
 *   - Two virtqueues: event (device->driver), status (driver->device)
 *
 * Event Format:
 *   - Type: EV_KEY, EV_REL, EV_ABS, EV_SYN
 *   - Code: Linux input event codes
 *   - Value: Key/button state or axis value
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

/* VirtIO device type */
#define VIRTIO_ID_INPUT 18

/* VirtIO Input Config Select */
#define VIRTIO_INPUT_CFG_UNSET 0x00
#define VIRTIO_INPUT_CFG_ID_NAME 0x01
#define VIRTIO_INPUT_CFG_ID_SERIAL 0x02
#define VIRTIO_INPUT_CFG_ID_DEVIDS 0x03
#define VIRTIO_INPUT_CFG_PROP_BITS 0x10
#define VIRTIO_INPUT_CFG_EV_BITS 0x11
#define VIRTIO_INPUT_CFG_ABS_INFO 0x12

/* Linux event types */
#define EV_SYN 0x00
#define EV_KEY 0x01
#define EV_REL 0x02
#define EV_ABS 0x03
#define EV_MSC 0x04
#define EV_SW 0x05
#define EV_LED 0x11
#define EV_REP 0x14

/* Sync event codes */
#define SYN_REPORT 0
#define SYN_CONFIG 1
#define SYN_MT_REPORT 2
#define SYN_DROPPED 3

/* Relative axis codes */
#define REL_X 0x00
#define REL_Y 0x01
#define REL_Z 0x02
#define REL_WHEEL 0x08
#define REL_HWHEEL 0x06

/* Absolute axis codes */
#define ABS_X 0x00
#define ABS_Y 0x01
#define ABS_Z 0x02
#define ABS_MT_SLOT 0x2F
#define ABS_MT_TOUCH_MAJOR 0x30
#define ABS_MT_POSITION_X 0x35
#define ABS_MT_POSITION_Y 0x36
#define ABS_MT_TRACKING_ID 0x39

/* Key codes (subset) */
#define KEY_RESERVED 0
#define KEY_ESC 1
#define KEY_1 2
#define KEY_2 3
#define KEY_3 4
#define KEY_4 5
#define KEY_5 6
#define KEY_6 7
#define KEY_7 8
#define KEY_8 9
#define KEY_9 10
#define KEY_0 11
#define KEY_MINUS 12
#define KEY_EQUAL 13
#define KEY_BACKSPACE 14
#define KEY_TAB 15
#define KEY_Q 16
#define KEY_W 17
#define KEY_E 18
#define KEY_R 19
#define KEY_T 20
#define KEY_Y 21
#define KEY_U 22
#define KEY_I 23
#define KEY_O 24
#define KEY_P 25
#define KEY_LEFTBRACE 26
#define KEY_RIGHTBRACE 27
#define KEY_ENTER 28
#define KEY_LEFTCTRL 29
#define KEY_A 30
#define KEY_S 31
#define KEY_D 32
#define KEY_F 33
#define KEY_G 34
#define KEY_H 35
#define KEY_J 36
#define KEY_K 37
#define KEY_L 38
#define KEY_SEMICOLON 39
#define KEY_APOSTROPHE 40
#define KEY_GRAVE 41
#define KEY_LEFTSHIFT 42
#define KEY_BACKSLASH 43
#define KEY_Z 44
#define KEY_X 45
#define KEY_C 46
#define KEY_V 47
#define KEY_B 48
#define KEY_N 49
#define KEY_M 50
#define KEY_COMMA 51
#define KEY_DOT 52
#define KEY_SLASH 53
#define KEY_RIGHTSHIFT 54
#define KEY_KPASTERISK 55
#define KEY_LEFTALT 56
#define KEY_SPACE 57
#define KEY_CAPSLOCK 58
#define KEY_F1 59
#define KEY_F2 60
#define KEY_F3 61
#define KEY_F4 62
#define KEY_F5 63
#define KEY_F6 64
#define KEY_F7 65
#define KEY_F8 66
#define KEY_F9 67
#define KEY_F10 68

/* Button codes */
#define BTN_LEFT 0x110
#define BTN_RIGHT 0x111
#define BTN_MIDDLE 0x112
#define BTN_SIDE 0x113
#define BTN_EXTRA 0x114
#define BTN_TOUCH 0x14A

/* LED codes */
#define LED_NUML 0x00
#define LED_CAPSL 0x01
#define LED_SCROLLL 0x02

/* Device types */
#define VIRTIO_INPUT_TYPE_KEYBOARD 1
#define VIRTIO_INPUT_TYPE_MOUSE 2
#define VIRTIO_INPUT_TYPE_TABLET 3

/* Queue indices */
#define VIRTIO_INPUT_QUEUE_EVENT 0
#define VIRTIO_INPUT_QUEUE_STATUS 1
#define VIRTIO_INPUT_NUM_QUEUES 2

/* Event queue size */
#define VIRTIO_INPUT_EVENT_QUEUE_SIZE 64

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* VirtIO input event */
typedef struct virtio_input_event {
    uint16_t type;
    uint16_t code;
    int32_t value;
} __attribute__((packed)) virtio_input_event_t;

/* VirtIO input absinfo */
typedef struct virtio_input_absinfo {
    int32_t min;
    int32_t max;
    int32_t fuzz;
    int32_t flat;
    int32_t res;
} __attribute__((packed)) virtio_input_absinfo_t;

/* VirtIO input devids */
typedef struct virtio_input_devids {
    uint16_t bustype;
    uint16_t vendor;
    uint16_t product;
    uint16_t version;
} __attribute__((packed)) virtio_input_devids_t;

/* VirtIO input config */
typedef struct virtio_input_config {
    uint8_t select;
    uint8_t subsel;
    uint8_t size;
    uint8_t reserved[5];
    union {
        char string[128];
        uint8_t bitmap[128];
        virtio_input_absinfo_t abs;
        virtio_input_devids_t ids;
    } u;
} __attribute__((packed)) virtio_input_config_t;

/* Event queue entry */
typedef struct virtio_input_queue_entry {
    virtio_input_event_t event;
    bool valid;
} virtio_input_queue_entry_t;

/* VirtIO Input Device */
typedef struct virtio_input {
    /* Device type */
    int type;
    char name[128];
    char serial[64];

    /* Device IDs */
    virtio_input_devids_t devids;

    /* Absolute axis info (for tablet) */
    virtio_input_absinfo_t abs_x;
    virtio_input_absinfo_t abs_y;

    /* Event capabilities */
    uint8_t ev_bits[32];
    uint8_t key_bits[128];
    uint8_t rel_bits[8];
    uint8_t abs_bits[8];
    uint8_t led_bits[4];

    /* Event queue */
    virtio_input_queue_entry_t event_queue[VIRTIO_INPUT_EVENT_QUEUE_SIZE];
    int event_head;
    int event_tail;
    int event_count;

    /* LED state */
    uint8_t leds;

    /* VirtIO state */
    uint32_t features;
    uint8_t status;
    virtio_input_config_t config;

    /* Callbacks */
    void (*notify)(void *opaque, int queue);
    void *notify_opaque;

    void (*led_cb)(void *opaque, uint8_t leds);
    void *led_opaque;

    int (*guest_mem_read)(void *opaque, uint64_t addr, void *buf, size_t len);
    int (*guest_mem_write)(void *opaque, uint64_t addr, const void *buf,
                           size_t len);
    void *mem_opaque;

    /* Statistics */
    uint64_t events_sent;
    uint64_t status_received;

} virtio_input_t;

/* ===========================================================================
 * Capability Helpers
 * ===========================================================================
 */

static void set_bit(uint8_t *bitmap, int bit) {
    bitmap[bit / 8] |= (1 << (bit % 8));
}

static void virtio_input_init_keyboard(virtio_input_t *vi) {
    snprintf(vi->name, sizeof(vi->name), "QuantaVirt Keyboard");
    snprintf(vi->serial, sizeof(vi->serial), "QVKBD001");

    vi->devids.bustype = 0x06; /* BUS_VIRTUAL */
    vi->devids.vendor = 0x0627;
    vi->devids.product = 0x0001;
    vi->devids.version = 0x0001;

    /* Event types */
    set_bit(vi->ev_bits, EV_SYN);
    set_bit(vi->ev_bits, EV_KEY);
    set_bit(vi->ev_bits, EV_LED);
    set_bit(vi->ev_bits, EV_REP);

    /* Keys - set all standard keys */
    for (int i = 1; i < 128; i++) {
        set_bit(vi->key_bits, i);
    }

    /* LEDs */
    set_bit(vi->led_bits, LED_NUML);
    set_bit(vi->led_bits, LED_CAPSL);
    set_bit(vi->led_bits, LED_SCROLLL);
}

static void virtio_input_init_mouse(virtio_input_t *vi) {
    snprintf(vi->name, sizeof(vi->name), "QuantaVirt Mouse");
    snprintf(vi->serial, sizeof(vi->serial), "QVMOUSE001");

    vi->devids.bustype = 0x06;
    vi->devids.vendor = 0x0627;
    vi->devids.product = 0x0002;
    vi->devids.version = 0x0001;

    /* Event types */
    set_bit(vi->ev_bits, EV_SYN);
    set_bit(vi->ev_bits, EV_KEY);
    set_bit(vi->ev_bits, EV_REL);

    /* Relative axes */
    set_bit(vi->rel_bits, REL_X);
    set_bit(vi->rel_bits, REL_Y);
    set_bit(vi->rel_bits, REL_WHEEL);
    set_bit(vi->rel_bits, REL_HWHEEL);

    /* Mouse buttons */
    set_bit(vi->key_bits, BTN_LEFT - 0x100);
    set_bit(vi->key_bits, BTN_RIGHT - 0x100);
    set_bit(vi->key_bits, BTN_MIDDLE - 0x100);
    set_bit(vi->key_bits, BTN_SIDE - 0x100);
    set_bit(vi->key_bits, BTN_EXTRA - 0x100);
}

static void virtio_input_init_tablet(virtio_input_t *vi) {
    snprintf(vi->name, sizeof(vi->name), "QuantaVirt Tablet");
    snprintf(vi->serial, sizeof(vi->serial), "QVTABLET001");

    vi->devids.bustype = 0x06;
    vi->devids.vendor = 0x0627;
    vi->devids.product = 0x0003;
    vi->devids.version = 0x0001;

    /* Event types */
    set_bit(vi->ev_bits, EV_SYN);
    set_bit(vi->ev_bits, EV_KEY);
    set_bit(vi->ev_bits, EV_ABS);

    /* Absolute axes */
    set_bit(vi->abs_bits, ABS_X);
    set_bit(vi->abs_bits, ABS_Y);

    /* Tablet buttons */
    set_bit(vi->key_bits, BTN_LEFT - 0x100);
    set_bit(vi->key_bits, BTN_RIGHT - 0x100);
    set_bit(vi->key_bits, BTN_MIDDLE - 0x100);
    set_bit(vi->key_bits, BTN_TOUCH - 0x100);

    /* Axis info */
    vi->abs_x.min = 0;
    vi->abs_x.max = 32767;
    vi->abs_x.fuzz = 0;
    vi->abs_x.flat = 0;
    vi->abs_x.res = 0;

    vi->abs_y.min = 0;
    vi->abs_y.max = 32767;
    vi->abs_y.fuzz = 0;
    vi->abs_y.flat = 0;
    vi->abs_y.res = 0;
}

/* ===========================================================================
 * Event Queue
 * ===========================================================================
 */

static void virtio_input_queue_event(virtio_input_t *vi, uint16_t type,
                                     uint16_t code, int32_t value) {
    if (vi->event_count >= VIRTIO_INPUT_EVENT_QUEUE_SIZE) {
        /* Queue full, drop event */
        return;
    }

    virtio_input_queue_entry_t *entry = &vi->event_queue[vi->event_tail];
    entry->event.type = type;
    entry->event.code = code;
    entry->event.value = value;
    entry->valid = true;

    vi->event_tail = (vi->event_tail + 1) % VIRTIO_INPUT_EVENT_QUEUE_SIZE;
    vi->event_count++;
    vi->events_sent++;
}

static void virtio_input_flush(virtio_input_t *vi) {
    /* Send SYN_REPORT to complete the event batch */
    virtio_input_queue_event(vi, EV_SYN, SYN_REPORT, 0);

    /* Notify guest */
    if (vi->notify) {
        vi->notify(vi->notify_opaque, VIRTIO_INPUT_QUEUE_EVENT);
    }
}

/* ===========================================================================
 * Config Space
 * ===========================================================================
 */

void virtio_input_read_config(virtio_input_t *vi, uint8_t select,
                              uint8_t subsel, void *data, int size) {
    memset(&vi->config.u, 0, sizeof(vi->config.u));
    vi->config.select = select;
    vi->config.subsel = subsel;
    vi->config.size = 0;

    switch (select) {
    case VIRTIO_INPUT_CFG_ID_NAME:
        vi->config.size = strlen(vi->name);
        memcpy(vi->config.u.string, vi->name, vi->config.size);
        break;

    case VIRTIO_INPUT_CFG_ID_SERIAL:
        vi->config.size = strlen(vi->serial);
        memcpy(vi->config.u.string, vi->serial, vi->config.size);
        break;

    case VIRTIO_INPUT_CFG_ID_DEVIDS:
        vi->config.size = sizeof(vi->devids);
        memcpy(&vi->config.u.ids, &vi->devids, vi->config.size);
        break;

    case VIRTIO_INPUT_CFG_EV_BITS:
        switch (subsel) {
        case EV_KEY:
            vi->config.size = sizeof(vi->key_bits);
            memcpy(vi->config.u.bitmap, vi->key_bits, vi->config.size);
            break;
        case EV_REL:
            vi->config.size = sizeof(vi->rel_bits);
            memcpy(vi->config.u.bitmap, vi->rel_bits, vi->config.size);
            break;
        case EV_ABS:
            vi->config.size = sizeof(vi->abs_bits);
            memcpy(vi->config.u.bitmap, vi->abs_bits, vi->config.size);
            break;
        case EV_LED:
            vi->config.size = sizeof(vi->led_bits);
            memcpy(vi->config.u.bitmap, vi->led_bits, vi->config.size);
            break;
        default:
            vi->config.size = sizeof(vi->ev_bits);
            memcpy(vi->config.u.bitmap, vi->ev_bits, vi->config.size);
            break;
        }
        break;

    case VIRTIO_INPUT_CFG_ABS_INFO:
        if (subsel == ABS_X) {
            vi->config.size = sizeof(vi->abs_x);
            memcpy(&vi->config.u.abs, &vi->abs_x, vi->config.size);
        } else if (subsel == ABS_Y) {
            vi->config.size = sizeof(vi->abs_y);
            memcpy(&vi->config.u.abs, &vi->abs_y, vi->config.size);
        }
        break;
    }

    if (data && size > 0) {
        size_t copy_size = ((size_t)size < sizeof(vi->config)) ? (size_t)size : sizeof(vi->config);
        memcpy(data, &vi->config, copy_size);
    }
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

virtio_input_t *virtio_input_create(int type) {
    virtio_input_t *vi;

    vi = kzalloc(sizeof(virtio_input_t), GFP_KERNEL);
    if (!vi)
        return NULL;

    vi->type = type;

    switch (type) {
    case VIRTIO_INPUT_TYPE_KEYBOARD:
        virtio_input_init_keyboard(vi);
        break;
    case VIRTIO_INPUT_TYPE_MOUSE:
        virtio_input_init_mouse(vi);
        break;
    case VIRTIO_INPUT_TYPE_TABLET:
        virtio_input_init_tablet(vi);
        break;
    default:
        kfree(vi);
        return NULL;
    }

    pr_info("virtio-input: Created %s device\n", vi->name);
    return vi;
}

void virtio_input_destroy(virtio_input_t *vi) {
    if (!vi)
        return;

    pr_info("virtio-input: Destroyed %s (events=%lu status=%lu)\n", vi->name,
            vi->events_sent, vi->status_received);

    kfree(vi);
}

void virtio_input_reset(virtio_input_t *vi) {
    if (!vi)
        return;

    vi->event_head = 0;
    vi->event_tail = 0;
    vi->event_count = 0;
    vi->leds = 0;
    vi->features = 0;
    vi->status = 0;
}

void virtio_input_set_notify_callback(virtio_input_t *vi,
                                      void (*cb)(void *, int), void *opaque) {
    vi->notify = cb;
    vi->notify_opaque = opaque;
}

void virtio_input_set_led_callback(virtio_input_t *vi,
                                   void (*cb)(void *, uint8_t), void *opaque) {
    vi->led_cb = cb;
    vi->led_opaque = opaque;
}

void virtio_input_set_memory_callbacks(
    virtio_input_t *vi, int (*read)(void *, uint64_t, void *, size_t),
    int (*write)(void *, uint64_t, const void *, size_t), void *opaque) {
    vi->guest_mem_read = read;
    vi->guest_mem_write = write;
    vi->mem_opaque = opaque;
}

/* Keyboard events */
void virtio_input_key(virtio_input_t *vi, uint16_t code, bool pressed) {
    if (!vi || vi->type != VIRTIO_INPUT_TYPE_KEYBOARD)
        return;

    virtio_input_queue_event(vi, EV_KEY, code, pressed ? 1 : 0);
    virtio_input_flush(vi);
}

/* Mouse events */
void virtio_input_mouse_motion(virtio_input_t *vi, int dx, int dy) {
    if (!vi || vi->type != VIRTIO_INPUT_TYPE_MOUSE)
        return;

    if (dx != 0)
        virtio_input_queue_event(vi, EV_REL, REL_X, dx);
    if (dy != 0)
        virtio_input_queue_event(vi, EV_REL, REL_Y, dy);
    virtio_input_flush(vi);
}

void virtio_input_mouse_button(virtio_input_t *vi, int button, bool pressed) {
    if (!vi || vi->type != VIRTIO_INPUT_TYPE_MOUSE)
        return;

    uint16_t code = BTN_LEFT + button;
    virtio_input_queue_event(vi, EV_KEY, code, pressed ? 1 : 0);
    virtio_input_flush(vi);
}

void virtio_input_mouse_wheel(virtio_input_t *vi, int delta) {
    if (!vi || vi->type != VIRTIO_INPUT_TYPE_MOUSE)
        return;

    virtio_input_queue_event(vi, EV_REL, REL_WHEEL, delta);
    virtio_input_flush(vi);
}

/* Tablet events */
void virtio_input_tablet_motion(virtio_input_t *vi, int x, int y) {
    if (!vi || vi->type != VIRTIO_INPUT_TYPE_TABLET)
        return;

    virtio_input_queue_event(vi, EV_ABS, ABS_X, x);
    virtio_input_queue_event(vi, EV_ABS, ABS_Y, y);
    virtio_input_flush(vi);
}

void virtio_input_tablet_button(virtio_input_t *vi, int button, bool pressed) {
    if (!vi || vi->type != VIRTIO_INPUT_TYPE_TABLET)
        return;

    uint16_t code = BTN_LEFT + button;
    virtio_input_queue_event(vi, EV_KEY, code, pressed ? 1 : 0);
    virtio_input_flush(vi);
}

void virtio_input_set_tablet_resolution(virtio_input_t *vi, int width,
                                        int height) {
    if (!vi || vi->type != VIRTIO_INPUT_TYPE_TABLET)
        return;

    vi->abs_x.max = width - 1;
    vi->abs_y.max = height - 1;
}

/* LED feedback from guest */
void virtio_input_process_status(virtio_input_t *vi,
                                 virtio_input_event_t *event) {
    if (!vi)
        return;

    vi->status_received++;

    if (event->type == EV_LED) {
        if (event->value) {
            vi->leds |= (1 << event->code);
        } else {
            vi->leds &= ~(1 << event->code);
        }

        if (vi->led_cb) {
            vi->led_cb(vi->led_opaque, vi->leds);
        }
    }
}

uint8_t virtio_input_get_leds(virtio_input_t *vi) { return vi ? vi->leds : 0; }