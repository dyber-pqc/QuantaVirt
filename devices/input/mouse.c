/* ===========================================================================
 * QuantaVirt Hypervisor - PS/2 Mouse Emulation
 * File: devices/input/mouse.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * PS/2 Mouse device emulation.
 *
 * Features:
 *   - Standard PS/2 mouse protocol
 *   - Microsoft IntelliMouse (scroll wheel)
 *   - IntelliMouse Explorer (5 buttons)
 *   - Configurable sample rate and resolution
 *
 * Protocol:
 *   Standard: 3-byte packets (buttons, dx, dy)
 *   IntelliMouse: 4-byte packets (buttons, dx, dy, dz)
 *   Explorer: 4-byte packets (buttons, dx, dy, dz with extra buttons)
 *
 * Commands:
 *   0xE6: Set scaling 1:1
 *   0xE7: Set scaling 2:1
 *   0xE8: Set resolution
 *   0xE9: Status request
 *   0xEA: Set stream mode
 *   0xEB: Read data
 *   0xEC: Reset wrap mode
 *   0xEE: Set wrap mode
 *   0xF0: Set remote mode
 *   0xF2: Read ID
 *   0xF3: Set sample rate
 *   0xF4: Enable data reporting
 *   0xF5: Disable data reporting
 *   0xF6: Set defaults
 *   0xFF: Reset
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

/* Mouse commands */
#define MOUSE_CMD_SCALE_1_1     0xE6
#define MOUSE_CMD_SCALE_2_1     0xE7
#define MOUSE_CMD_SET_RES       0xE8
#define MOUSE_CMD_STATUS        0xE9
#define MOUSE_CMD_STREAM_MODE   0xEA
#define MOUSE_CMD_READ_DATA     0xEB
#define MOUSE_CMD_RESET_WRAP    0xEC
#define MOUSE_CMD_WRAP_MODE     0xEE
#define MOUSE_CMD_REMOTE_MODE   0xF0
#define MOUSE_CMD_READ_ID       0xF2
#define MOUSE_CMD_SAMPLE_RATE   0xF3
#define MOUSE_CMD_ENABLE        0xF4
#define MOUSE_CMD_DISABLE       0xF5
#define MOUSE_CMD_SET_DEFAULT   0xF6
#define MOUSE_CMD_RESEND        0xFE
#define MOUSE_CMD_RESET         0xFF

/* Response codes */
#define MOUSE_RESP_ACK          0xFA
#define MOUSE_RESP_RESEND       0xFE
#define MOUSE_RESP_BAT_OK       0xAA

/* Mouse IDs */
#define MOUSE_ID_STANDARD       0x00
#define MOUSE_ID_INTELLIMOUSE   0x03
#define MOUSE_ID_EXPLORER       0x04

/* Button bits in packet byte 0 */
#define MOUSE_BTN_LEFT          (1 << 0)
#define MOUSE_BTN_RIGHT         (1 << 1)
#define MOUSE_BTN_MIDDLE        (1 << 2)
#define MOUSE_BTN_ALWAYS_1      (1 << 3)
#define MOUSE_BTN_X_SIGN        (1 << 4)
#define MOUSE_BTN_Y_SIGN        (1 << 5)
#define MOUSE_BTN_X_OVERFLOW    (1 << 6)
#define MOUSE_BTN_Y_OVERFLOW    (1 << 7)

/* Resolution values */
#define MOUSE_RES_1_MM          0   /* 1 count/mm */
#define MOUSE_RES_2_MM          1   /* 2 count/mm */
#define MOUSE_RES_4_MM          2   /* 4 count/mm */
#define MOUSE_RES_8_MM          3   /* 8 count/mm */

/* Default sample rate */
#define MOUSE_DEFAULT_RATE      100

/* Queue size */
#define MOUSE_QUEUE_SIZE        256

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* Mouse modes */
typedef enum {
    MOUSE_MODE_STREAM,
    MOUSE_MODE_REMOTE,
    MOUSE_MODE_WRAP
} mouse_mode_t;

/* Mouse state */
typedef struct ps2_mouse {
    /* Output queue */
    uint8_t         queue[MOUSE_QUEUE_SIZE];
    int             queue_head;
    int             queue_tail;
    int             queue_count;
    
    /* Command state */
    uint8_t         pending_cmd;
    bool            expecting_param;
    
    /* Mouse type */
    uint8_t         mouse_id;
    uint8_t         detect_state;   /* For IntelliMouse detection */
    
    /* Configuration */
    mouse_mode_t    mode;
    uint8_t         resolution;
    uint8_t         sample_rate;
    bool            scaling_2_1;
    bool            reporting_enabled;
    
    /* Button state */
    uint8_t         buttons;
    
    /* Accumulated movement */
    int             dx;
    int             dy;
    int             dz;
    
    /* Send callback to PS/2 controller */
    void (*send)(void *opaque, uint8_t data);
    void            *send_opaque;
    
    /* Statistics */
    uint64_t        packets;
    uint64_t        commands;
    
} ps2_mouse_t;

/* Forward declaration for ps2_mouse_reset (defined later in this file) */
void ps2_mouse_reset(ps2_mouse_t *mouse);

/* ===========================================================================
 * Helper Functions
 * ===========================================================================
 */

static void mouse_send(ps2_mouse_t *mouse, uint8_t data)
{
    if (mouse->send) {
        mouse->send(mouse->send_opaque, data);
    }
}

static int mouse_scale_movement(ps2_mouse_t *mouse, int value)
{
    if (!mouse->scaling_2_1) {
        return value;
    }
    
    /* 2:1 scaling table */
    int sign = (value < 0) ? -1 : 1;
    int abs_val = (value < 0) ? -value : value;
    
    switch (abs_val) {
    case 0: return 0;
    case 1: return sign * 1;
    case 2: return sign * 1;
    case 3: return sign * 3;
    case 4: return sign * 6;
    case 5: return sign * 9;
    default: return sign * (abs_val * 2);
    }
}

static int mouse_clamp(int value, int min, int max)
{
    if (value < min) return min;
    if (value > max) return max;
    return value;
}

/* ===========================================================================
 * Packet Generation
 * ===========================================================================
 */

static void mouse_send_packet(ps2_mouse_t *mouse)
{
    uint8_t packet[4];
    int dx, dy, dz;
    int packet_size;
    
    if (!mouse->reporting_enabled) return;
    if (mouse->mode != MOUSE_MODE_STREAM) return;
    
    /* Scale movement */
    dx = mouse_scale_movement(mouse, mouse->dx);
    dy = mouse_scale_movement(mouse, mouse->dy);
    dz = mouse->dz;
    
    /* Clear accumulated movement */
    mouse->dx = 0;
    mouse->dy = 0;
    mouse->dz = 0;
    
    /* Build byte 0: buttons and sign/overflow */
    packet[0] = MOUSE_BTN_ALWAYS_1;
    packet[0] |= mouse->buttons & 0x07;
    
    if (dx < 0) packet[0] |= MOUSE_BTN_X_SIGN;
    if (dy < 0) packet[0] |= MOUSE_BTN_Y_SIGN;
    if (dx < -256 || dx > 255) packet[0] |= MOUSE_BTN_X_OVERFLOW;
    if (dy < -256 || dy > 255) packet[0] |= MOUSE_BTN_Y_OVERFLOW;
    
    /* Clamp movement values */
    dx = mouse_clamp(dx, -256, 255);
    dy = mouse_clamp(dy, -256, 255);
    dz = mouse_clamp(dz, -8, 7);
    
    packet[1] = dx & 0xFF;
    packet[2] = dy & 0xFF;
    
    /* Determine packet size based on mouse type */
    if (mouse->mouse_id == MOUSE_ID_STANDARD) {
        packet_size = 3;
    } else {
        /* IntelliMouse or Explorer */
        if (mouse->mouse_id == MOUSE_ID_EXPLORER) {
            /* Explorer: extra buttons in bits 4-5 of byte 3 */
            packet[3] = dz & 0x0F;
            if (mouse->buttons & 0x08) packet[3] |= 0x10;  /* Button 4 */
            if (mouse->buttons & 0x10) packet[3] |= 0x20;  /* Button 5 */
        } else {
            /* IntelliMouse: just scroll wheel */
            packet[3] = dz & 0xFF;
        }
        packet_size = 4;
    }
    
    /* Send packet */
    for (int i = 0; i < packet_size; i++) {
        mouse_send(mouse, packet[i]);
    }
    
    mouse->packets++;
}

/* ===========================================================================
 * IntelliMouse Detection
 * ===========================================================================
 */

static void mouse_check_intellimouse(ps2_mouse_t *mouse, uint8_t rate)
{
    /* IntelliMouse detection sequence: rates 200, 100, 80 */
    /* Explorer detection sequence: rates 200, 200, 80 */
    
    switch (mouse->detect_state) {
    case 0:
        if (rate == 200) {
            mouse->detect_state = 1;
        } else {
            mouse->detect_state = 0;
        }
        break;
        
    case 1:
        if (rate == 100) {
            mouse->detect_state = 2;  /* IntelliMouse path */
        } else if (rate == 200) {
            mouse->detect_state = 3;  /* Explorer path */
        } else {
            mouse->detect_state = 0;
        }
        break;
        
    case 2:
        if (rate == 80) {
            mouse->mouse_id = MOUSE_ID_INTELLIMOUSE;
            pr_debug("mouse: Detected IntelliMouse\n");
        }
        mouse->detect_state = 0;
        break;
        
    case 3:
        if (rate == 80 && mouse->mouse_id == MOUSE_ID_INTELLIMOUSE) {
            mouse->mouse_id = MOUSE_ID_EXPLORER;
            pr_debug("mouse: Detected IntelliMouse Explorer\n");
        }
        mouse->detect_state = 0;
        break;
        
    default:
        mouse->detect_state = 0;
        break;
    }
}

/* ===========================================================================
 * Command Handling
 * ===========================================================================
 */

static void mouse_handle_command(ps2_mouse_t *mouse, uint8_t cmd)
{
    mouse->commands++;
    
    /* Wrap mode: echo everything except reset and reset-wrap */
    if (mouse->mode == MOUSE_MODE_WRAP) {
        if (cmd != MOUSE_CMD_RESET && cmd != MOUSE_CMD_RESET_WRAP) {
            mouse_send(mouse, cmd);
            return;
        }
    }
    
    if (mouse->expecting_param) {
        uint8_t pending = mouse->pending_cmd;
        mouse->expecting_param = false;
        mouse->pending_cmd = 0;
        
        switch (pending) {
        case MOUSE_CMD_SET_RES:
            mouse->resolution = cmd & 0x03;
            mouse_send(mouse, MOUSE_RESP_ACK);
            break;
            
        case MOUSE_CMD_SAMPLE_RATE:
            mouse->sample_rate = cmd;
            mouse_check_intellimouse(mouse, cmd);
            mouse_send(mouse, MOUSE_RESP_ACK);
            break;
            
        default:
            mouse_send(mouse, MOUSE_RESP_ACK);
            break;
        }
        return;
    }
    
    switch (cmd) {
    case MOUSE_CMD_SCALE_1_1:
        mouse->scaling_2_1 = false;
        mouse_send(mouse, MOUSE_RESP_ACK);
        break;
        
    case MOUSE_CMD_SCALE_2_1:
        mouse->scaling_2_1 = true;
        mouse_send(mouse, MOUSE_RESP_ACK);
        break;
        
    case MOUSE_CMD_SET_RES:
        mouse->pending_cmd = cmd;
        mouse->expecting_param = true;
        mouse_send(mouse, MOUSE_RESP_ACK);
        break;
        
    case MOUSE_CMD_STATUS:
        mouse_send(mouse, MOUSE_RESP_ACK);
        /* Status byte 1 */
        {
            uint8_t status = 0;
            if (mouse->mode == MOUSE_MODE_REMOTE) status |= 0x40;
            if (mouse->reporting_enabled) status |= 0x20;
            if (mouse->scaling_2_1) status |= 0x10;
            status |= (mouse->buttons & 0x07);
            mouse_send(mouse, status);
        }
        mouse_send(mouse, mouse->resolution);
        mouse_send(mouse, mouse->sample_rate);
        break;
        
    case MOUSE_CMD_STREAM_MODE:
        mouse->mode = MOUSE_MODE_STREAM;
        mouse_send(mouse, MOUSE_RESP_ACK);
        break;
        
    case MOUSE_CMD_READ_DATA:
        mouse_send(mouse, MOUSE_RESP_ACK);
        /* Force send packet even in remote mode */
        {
            bool save_enabled = mouse->reporting_enabled;
            mouse_mode_t save_mode = mouse->mode;
            mouse->reporting_enabled = true;
            mouse->mode = MOUSE_MODE_STREAM;
            mouse_send_packet(mouse);
            mouse->reporting_enabled = save_enabled;
            mouse->mode = save_mode;
        }
        break;
        
    case MOUSE_CMD_RESET_WRAP:
        mouse->mode = MOUSE_MODE_STREAM;
        mouse_send(mouse, MOUSE_RESP_ACK);
        break;
        
    case MOUSE_CMD_WRAP_MODE:
        mouse->mode = MOUSE_MODE_WRAP;
        mouse_send(mouse, MOUSE_RESP_ACK);
        break;
        
    case MOUSE_CMD_REMOTE_MODE:
        mouse->mode = MOUSE_MODE_REMOTE;
        mouse_send(mouse, MOUSE_RESP_ACK);
        break;
        
    case MOUSE_CMD_READ_ID:
        mouse_send(mouse, MOUSE_RESP_ACK);
        mouse_send(mouse, mouse->mouse_id);
        break;
        
    case MOUSE_CMD_SAMPLE_RATE:
        mouse->pending_cmd = cmd;
        mouse->expecting_param = true;
        mouse_send(mouse, MOUSE_RESP_ACK);
        break;
        
    case MOUSE_CMD_ENABLE:
        mouse->reporting_enabled = true;
        mouse->dx = 0;
        mouse->dy = 0;
        mouse->dz = 0;
        mouse_send(mouse, MOUSE_RESP_ACK);
        break;
        
    case MOUSE_CMD_DISABLE:
        mouse->reporting_enabled = false;
        mouse_send(mouse, MOUSE_RESP_ACK);
        break;
        
    case MOUSE_CMD_SET_DEFAULT:
        mouse->sample_rate = MOUSE_DEFAULT_RATE;
        mouse->resolution = MOUSE_RES_4_MM;
        mouse->scaling_2_1 = false;
        mouse->reporting_enabled = false;
        mouse->mode = MOUSE_MODE_STREAM;
        mouse_send(mouse, MOUSE_RESP_ACK);
        break;
        
    case MOUSE_CMD_RESEND:
        mouse_send(mouse, MOUSE_RESP_RESEND);
        break;
        
    case MOUSE_CMD_RESET:
        mouse->mouse_id = MOUSE_ID_STANDARD;
        mouse->detect_state = 0;
        mouse->mode = MOUSE_MODE_STREAM;
        mouse->sample_rate = MOUSE_DEFAULT_RATE;
        mouse->resolution = MOUSE_RES_4_MM;
        mouse->scaling_2_1 = false;
        mouse->reporting_enabled = false;
        mouse->buttons = 0;
        mouse->dx = 0;
        mouse->dy = 0;
        mouse->dz = 0;
        mouse_send(mouse, MOUSE_RESP_ACK);
        mouse_send(mouse, MOUSE_RESP_BAT_OK);
        mouse_send(mouse, mouse->mouse_id);
        break;
        
    default:
        mouse_send(mouse, MOUSE_RESP_ACK);
        break;
    }
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

ps2_mouse_t *ps2_mouse_create(void)
{
    ps2_mouse_t *mouse;
    
    mouse = kzalloc(sizeof(ps2_mouse_t), GFP_KERNEL);
    if (!mouse) return NULL;
    
    ps2_mouse_reset(mouse);
    
    pr_info("mouse: Created PS/2 mouse\n");
    return mouse;
}

void ps2_mouse_destroy(ps2_mouse_t *mouse)
{
    if (!mouse) return;
    
    pr_info("mouse: Destroyed (packets=%lu cmds=%lu)\n",
            mouse->packets, mouse->commands);
    
    kfree(mouse);
}

void ps2_mouse_reset(ps2_mouse_t *mouse)
{
    if (!mouse) return;
    
    mouse->queue_head = 0;
    mouse->queue_tail = 0;
    mouse->queue_count = 0;
    
    mouse->pending_cmd = 0;
    mouse->expecting_param = false;
    
    mouse->mouse_id = MOUSE_ID_STANDARD;
    mouse->detect_state = 0;
    
    mouse->mode = MOUSE_MODE_STREAM;
    mouse->resolution = MOUSE_RES_4_MM;
    mouse->sample_rate = MOUSE_DEFAULT_RATE;
    mouse->scaling_2_1 = false;
    mouse->reporting_enabled = false;
    
    mouse->buttons = 0;
    mouse->dx = 0;
    mouse->dy = 0;
    mouse->dz = 0;
}

void ps2_mouse_set_send_callback(ps2_mouse_t *mouse,
                                 void (*cb)(void*, uint8_t),
                                 void *opaque)
{
    mouse->send = cb;
    mouse->send_opaque = opaque;
}

void ps2_mouse_receive(ps2_mouse_t *mouse, uint8_t data)
{
    mouse_handle_command(mouse, data);
}

void ps2_mouse_motion(ps2_mouse_t *mouse, int dx, int dy)
{
    if (!mouse) return;
    
    mouse->dx += dx;
    mouse->dy += dy;
    
    if (mouse->reporting_enabled && mouse->mode == MOUSE_MODE_STREAM) {
        mouse_send_packet(mouse);
    }
}

void ps2_mouse_scroll(ps2_mouse_t *mouse, int dz)
{
    if (!mouse) return;
    if (mouse->mouse_id == MOUSE_ID_STANDARD) return;  /* No scroll wheel */
    
    mouse->dz += dz;
    
    if (mouse->reporting_enabled && mouse->mode == MOUSE_MODE_STREAM) {
        mouse_send_packet(mouse);
    }
}

void ps2_mouse_button(ps2_mouse_t *mouse, int button, bool pressed)
{
    if (!mouse) return;
    
    if (pressed) {
        mouse->buttons |= (1 << button);
    } else {
        mouse->buttons &= ~(1 << button);
    }
    
    if (mouse->reporting_enabled && mouse->mode == MOUSE_MODE_STREAM) {
        mouse_send_packet(mouse);
    }
}

void ps2_mouse_set_buttons(ps2_mouse_t *mouse, uint8_t buttons)
{
    if (!mouse) return;
    
    mouse->buttons = buttons;
    
    if (mouse->reporting_enabled && mouse->mode == MOUSE_MODE_STREAM) {
        mouse_send_packet(mouse);
    }
}

uint8_t ps2_mouse_get_id(ps2_mouse_t *mouse)
{
    return mouse ? mouse->mouse_id : MOUSE_ID_STANDARD;
}
