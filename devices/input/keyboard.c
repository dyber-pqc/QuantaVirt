/* ===========================================================================
 * QuantaVirt Hypervisor - PS/2 Keyboard Emulation
 * File: devices/input/keyboard.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * PS/2 Keyboard device emulation with scan code set 1/2/3 support.
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/debug.h>

/* Keyboard commands */
#define KBD_CMD_SET_LEDS        0xED
#define KBD_CMD_ECHO            0xEE
#define KBD_CMD_SCANCODE        0xF0
#define KBD_CMD_READ_ID         0xF2
#define KBD_CMD_TYPEMATIC       0xF3
#define KBD_CMD_ENABLE          0xF4
#define KBD_CMD_DISABLE         0xF5
#define KBD_CMD_SET_DEFAULT     0xF6
#define KBD_CMD_RESEND          0xFE
#define KBD_CMD_RESET           0xFF

/* Response codes */
#define KBD_RESP_ACK            0xFA
#define KBD_RESP_RESEND         0xFE
#define KBD_RESP_ECHO           0xEE
#define KBD_RESP_BAT_OK         0xAA

/* Keyboard ID */
#define KBD_ID_BYTE1            0xAB
#define KBD_ID_BYTE2            0x83

/* LED bits */
#define KBD_LED_SCROLL          (1 << 0)
#define KBD_LED_NUM             (1 << 1)
#define KBD_LED_CAPS            (1 << 2)

#define SCANCODE_SET_1          1
#define SCANCODE_SET_2          2
#define SCANCODE_SET_3          3
#define KBD_QUEUE_SIZE          64

/* Scan code translation table (Set 2 to Set 1) */
static const uint8_t sc2_to_sc1[256] = {
    [0x00]=0x00,[0x01]=0x43,[0x03]=0x3F,[0x04]=0x3D,[0x05]=0x3B,[0x06]=0x3C,[0x07]=0x58,
    [0x09]=0x44,[0x0A]=0x42,[0x0B]=0x40,[0x0C]=0x3E,[0x0D]=0x0F,[0x0E]=0x29,[0x11]=0x38,
    [0x12]=0x2A,[0x14]=0x1D,[0x15]=0x10,[0x16]=0x02,[0x1A]=0x2C,[0x1B]=0x1F,[0x1C]=0x1E,
    [0x1D]=0x11,[0x1E]=0x03,[0x21]=0x2E,[0x22]=0x2D,[0x23]=0x20,[0x24]=0x12,[0x25]=0x05,
    [0x26]=0x04,[0x29]=0x39,[0x2A]=0x2F,[0x2B]=0x21,[0x2C]=0x14,[0x2D]=0x13,[0x2E]=0x06,
    [0x31]=0x31,[0x32]=0x30,[0x33]=0x23,[0x34]=0x22,[0x35]=0x15,[0x36]=0x07,[0x3A]=0x32,
    [0x3B]=0x24,[0x3C]=0x16,[0x3D]=0x08,[0x3E]=0x09,[0x41]=0x33,[0x42]=0x25,[0x43]=0x17,
    [0x44]=0x18,[0x45]=0x0B,[0x46]=0x0A,[0x49]=0x34,[0x4A]=0x35,[0x4B]=0x26,[0x4C]=0x27,
    [0x4D]=0x19,[0x4E]=0x0C,[0x52]=0x28,[0x54]=0x1A,[0x55]=0x0D,[0x58]=0x3A,[0x59]=0x36,
    [0x5A]=0x1C,[0x5B]=0x1B,[0x5D]=0x2B,[0x61]=0x56,[0x66]=0x0E,[0x69]=0x4F,[0x6B]=0x4B,
    [0x6C]=0x47,[0x70]=0x52,[0x71]=0x53,[0x72]=0x50,[0x73]=0x4C,[0x74]=0x4D,[0x75]=0x48,
    [0x76]=0x01,[0x77]=0x45,[0x78]=0x57,[0x79]=0x4E,[0x7A]=0x51,[0x7B]=0x4A,[0x7C]=0x37,
    [0x7D]=0x49,[0x7E]=0x46,[0x83]=0x41,
};

typedef struct ps2_keyboard {
    uint8_t         queue[KBD_QUEUE_SIZE];
    int             queue_head, queue_tail, queue_count;
    uint8_t         pending_cmd;
    bool            expecting_param;
    uint8_t         scancode_set;
    uint8_t         leds;
    bool            scanning_enabled;
    bool            translate;
    uint8_t         typematic_rate;
    uint8_t         typematic_delay;
    void (*send)(void *opaque, uint8_t data);
    void            *send_opaque;
    void (*led_cb)(void *opaque, uint8_t leds);
    void            *led_opaque;
    uint64_t        keystrokes;
    uint64_t        commands;
} ps2_keyboard_t;

/* Forward declaration for ps2_keyboard_reset (defined later in this file) */
void ps2_keyboard_reset(ps2_keyboard_t *kbd);

static void kbd_send(ps2_keyboard_t *kbd, uint8_t data) {
    if (kbd->send) kbd->send(kbd->send_opaque, data);
}

static void kbd_handle_command(ps2_keyboard_t *kbd, uint8_t cmd) {
    kbd->commands++;
    if (kbd->expecting_param) {
        uint8_t pending = kbd->pending_cmd;
        kbd->expecting_param = false;
        kbd->pending_cmd = 0;
        switch (pending) {
        case KBD_CMD_SET_LEDS:
            kbd->leds = cmd & 0x07;
            kbd_send(kbd, KBD_RESP_ACK);
            if (kbd->led_cb) kbd->led_cb(kbd->led_opaque, kbd->leds);
            break;
        case KBD_CMD_SCANCODE:
            if (cmd == 0) { kbd_send(kbd, KBD_RESP_ACK); kbd_send(kbd, kbd->scancode_set); }
            else if (cmd >= 1 && cmd <= 3) { kbd->scancode_set = cmd; kbd_send(kbd, KBD_RESP_ACK); }
            else kbd_send(kbd, KBD_RESP_RESEND);
            break;
        case KBD_CMD_TYPEMATIC:
            kbd->typematic_rate = cmd & 0x1F;
            kbd->typematic_delay = (cmd >> 5) & 0x03;
            kbd_send(kbd, KBD_RESP_ACK);
            break;
        default: kbd_send(kbd, KBD_RESP_ACK); break;
        }
        return;
    }
    switch (cmd) {
    case KBD_CMD_SET_LEDS:
    case KBD_CMD_SCANCODE:
    case KBD_CMD_TYPEMATIC:
        kbd->pending_cmd = cmd;
        kbd->expecting_param = true;
        kbd_send(kbd, KBD_RESP_ACK);
        break;
    case KBD_CMD_ECHO: kbd_send(kbd, KBD_RESP_ECHO); break;
    case KBD_CMD_READ_ID:
        kbd_send(kbd, KBD_RESP_ACK);
        kbd_send(kbd, KBD_ID_BYTE1);
        kbd_send(kbd, KBD_ID_BYTE2);
        break;
    case KBD_CMD_ENABLE: kbd->scanning_enabled = true; kbd_send(kbd, KBD_RESP_ACK); break;
    case KBD_CMD_DISABLE:
        kbd->scanning_enabled = false;
        kbd->scancode_set = SCANCODE_SET_2;
        kbd->typematic_rate = 0x0B;
        kbd->typematic_delay = 0x01;
        kbd_send(kbd, KBD_RESP_ACK);
        break;
    case KBD_CMD_SET_DEFAULT:
        kbd->scancode_set = SCANCODE_SET_2;
        kbd->typematic_rate = 0x0B;
        kbd->typematic_delay = 0x01;
        kbd_send(kbd, KBD_RESP_ACK);
        break;
    case KBD_CMD_RESEND: kbd_send(kbd, KBD_RESP_RESEND); break;
    case KBD_CMD_RESET:
        kbd->scanning_enabled = false;
        kbd->scancode_set = SCANCODE_SET_2;
        kbd->leds = 0;
        kbd->typematic_rate = 0x0B;
        kbd->typematic_delay = 0x01;
        kbd_send(kbd, KBD_RESP_ACK);
        kbd_send(kbd, KBD_RESP_BAT_OK);
        kbd->scanning_enabled = true;
        break;
    default: kbd_send(kbd, KBD_RESP_ACK); break;
    }
}

static void kbd_send_scancode(ps2_keyboard_t *kbd, uint16_t scancode, bool release) {
    bool extended = (scancode & 0xFF00) != 0;
    uint8_t code = scancode & 0xFF;
    uint8_t sc1;
    if (!kbd->scanning_enabled) return;
    if (kbd->translate || kbd->scancode_set == SCANCODE_SET_1) {
        sc1 = sc2_to_sc1[code];
        if (sc1) {
            if (extended) kbd_send(kbd, 0xE0);
            kbd_send(kbd, release ? (sc1 | 0x80) : sc1);
        }
    } else if (kbd->scancode_set == SCANCODE_SET_2) {
        if (extended) kbd_send(kbd, 0xE0);
        if (release) kbd_send(kbd, 0xF0);
        kbd_send(kbd, code);
    }
}

ps2_keyboard_t *ps2_keyboard_create(void) {
    ps2_keyboard_t *kbd = kzalloc(sizeof(ps2_keyboard_t), GFP_KERNEL);
    if (!kbd) return NULL;
    ps2_keyboard_reset(kbd);
    pr_info("keyboard: Created PS/2 keyboard\n");
    return kbd;
}

void ps2_keyboard_destroy(ps2_keyboard_t *kbd) {
    if (!kbd) return;
    pr_info("keyboard: Destroyed (keys=%lu cmds=%lu)\n", kbd->keystrokes, kbd->commands);
    kfree(kbd);
}

void ps2_keyboard_reset(ps2_keyboard_t *kbd) {
    if (!kbd) return;
    kbd->queue_head = kbd->queue_tail = kbd->queue_count = 0;
    kbd->pending_cmd = 0;
    kbd->expecting_param = false;
    kbd->scancode_set = SCANCODE_SET_2;
    kbd->leds = 0;
    kbd->scanning_enabled = true;
    kbd->translate = true;
    kbd->typematic_rate = 0x0B;
    kbd->typematic_delay = 0x01;
}

void ps2_keyboard_set_send_callback(ps2_keyboard_t *kbd, void (*cb)(void*, uint8_t), void *opaque) {
    kbd->send = cb; kbd->send_opaque = opaque;
}
void ps2_keyboard_set_led_callback(ps2_keyboard_t *kbd, void (*cb)(void*, uint8_t), void *opaque) {
    kbd->led_cb = cb; kbd->led_opaque = opaque;
}
void ps2_keyboard_set_translate(ps2_keyboard_t *kbd, bool translate) { kbd->translate = translate; }
void ps2_keyboard_receive(ps2_keyboard_t *kbd, uint8_t data) { kbd_handle_command(kbd, data); }
void ps2_keyboard_key_event(ps2_keyboard_t *kbd, uint16_t scancode, bool pressed) {
    if (!kbd) return;
    kbd->keystrokes++;
    kbd_send_scancode(kbd, scancode, !pressed);
}
void ps2_keyboard_inject_scancode(ps2_keyboard_t *kbd, uint8_t *codes, int count) {
    if (!kbd || !codes) return;
    for (int i = 0; i < count; i++) kbd_send(kbd, codes[i]);
}
uint8_t ps2_keyboard_get_leds(ps2_keyboard_t *kbd) { return kbd ? kbd->leds : 0; }

/* Common key scancodes (Set 2) */
#define KEY_ESC 0x76
#define KEY_F1 0x05
#define KEY_F2 0x06
#define KEY_F3 0x04
#define KEY_F4 0x0C
#define KEY_F5 0x03
#define KEY_F6 0x0B
#define KEY_F7 0x83
#define KEY_F8 0x0A
#define KEY_F9 0x01
#define KEY_F10 0x09
#define KEY_F11 0x78
#define KEY_F12 0x07
#define KEY_ENTER 0x5A
#define KEY_SPACE 0x29
#define KEY_BACKSPACE 0x66
#define KEY_TAB 0x0D
#define KEY_LSHIFT 0x12
#define KEY_RSHIFT 0x59
#define KEY_LCTRL 0x14
#define KEY_LALT 0x11
#define KEY_CAPSLOCK 0x58
#define KEY_UP 0xE075
#define KEY_DOWN 0xE072
#define KEY_LEFT 0xE06B
#define KEY_RIGHT 0xE074
#define KEY_INSERT 0xE070
#define KEY_DELETE 0xE071
#define KEY_HOME 0xE06C
#define KEY_END 0xE069
#define KEY_PAGEUP 0xE07D
#define KEY_PAGEDOWN 0xE07A
