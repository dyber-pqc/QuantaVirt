/* ===========================================================================
 * QuantaVirt Hypervisor - VGA BIOS Option ROM
 * File: firmware/optionrom/vgabios.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * VGA BIOS implementation for virtual display adapters.
 *
 * Features:
 *   - Standard VGA mode support (text and graphics)
 *   - VESA VBE 3.0 extensions
 *   - Bochs VBE interface support
 *   - QXL/VirtIO-GPU compatibility
 *   - High-resolution mode support
 * ===========================================================================
 */

#include <stdint.h>

/* ===========================================================================
 * VGA Constants
 * ===========================================================================
 */

/* ROM identification */
#define ROM_SIGNATURE 0xAA55
#define ROM_SIZE_BLOCKS 64 /* 32KB */
#define VGA_ROM_ID "QuantaVirt VGA BIOS"

/* VGA I/O ports */
#define VGA_MISC_WRITE 0x3C2
#define VGA_MISC_READ 0x3CC
#define VGA_SEQ_INDEX 0x3C4
#define VGA_SEQ_DATA 0x3C5
#define VGA_CRTC_INDEX 0x3D4
#define VGA_CRTC_DATA 0x3D5
#define VGA_GC_INDEX 0x3CE
#define VGA_GC_DATA 0x3CF
#define VGA_AC_INDEX 0x3C0
#define VGA_AC_READ 0x3C1
#define VGA_AC_WRITE 0x3C0
#define VGA_DAC_MASK 0x3C6
#define VGA_DAC_READ_INDEX 0x3C7
#define VGA_DAC_WRITE_INDEX 0x3C8
#define VGA_DAC_DATA 0x3C9
#define VGA_FEATURE_READ 0x3CA
#define VGA_FEATURE_WRITE 0x3DA
#define VGA_INPUT_STATUS_1 0x3DA

/* Bochs VBE I/O ports */
#define VBE_DISPI_IOPORT_INDEX 0x01CE
#define VBE_DISPI_IOPORT_DATA 0x01CF

/* Bochs VBE registers */
#define VBE_DISPI_INDEX_ID 0x0
#define VBE_DISPI_INDEX_XRES 0x1
#define VBE_DISPI_INDEX_YRES 0x2
#define VBE_DISPI_INDEX_BPP 0x3
#define VBE_DISPI_INDEX_ENABLE 0x4
#define VBE_DISPI_INDEX_BANK 0x5
#define VBE_DISPI_INDEX_VIRT_WIDTH 0x6
#define VBE_DISPI_INDEX_VIRT_HEIGHT 0x7
#define VBE_DISPI_INDEX_X_OFFSET 0x8
#define VBE_DISPI_INDEX_Y_OFFSET 0x9
#define VBE_DISPI_INDEX_VIDEO_MEMORY_64K 0xA

/* VBE enable flags */
#define VBE_DISPI_DISABLED 0x00
#define VBE_DISPI_ENABLED 0x01
#define VBE_DISPI_GETCAPS 0x02
#define VBE_DISPI_8BIT_DAC 0x20
#define VBE_DISPI_LFB_ENABLED 0x40
#define VBE_DISPI_NOCLEARMEM 0x80

/* VBE identification */
#define VBE_DISPI_ID0 0xB0C0
#define VBE_DISPI_ID1 0xB0C1
#define VBE_DISPI_ID2 0xB0C2
#define VBE_DISPI_ID3 0xB0C3
#define VBE_DISPI_ID4 0xB0C4
#define VBE_DISPI_ID5 0xB0C5

/* VESA VBE function codes */
#define VBE_FUNC_CONTROLLER_INFO 0x4F00
#define VBE_FUNC_MODE_INFO 0x4F01
#define VBE_FUNC_SET_MODE 0x4F02
#define VBE_FUNC_GET_MODE 0x4F03
#define VBE_FUNC_SAVE_RESTORE 0x4F04
#define VBE_FUNC_WINDOW_CONTROL 0x4F05
#define VBE_FUNC_SCANLINE 0x4F06
#define VBE_FUNC_DISPLAY_START 0x4F07
#define VBE_FUNC_DAC_WIDTH 0x4F08
#define VBE_FUNC_PALETTE_CONTROL 0x4F09
#define VBE_FUNC_PMI 0x4F0A
#define VBE_FUNC_PIXEL_CLOCK 0x4F0B

/* VBE return codes */
#define VBE_SUCCESS 0x004F
#define VBE_FAILED 0x014F
#define VBE_NOT_SUPPORTED 0x024F
#define VBE_INVALID 0x034F

/* Video memory address */
#define VGA_MEMORY_BASE 0xA0000
#define VGA_TEXT_BASE 0xB8000
#define VBE_LFB_BASE 0xE0000000 /* Linear framebuffer */

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* VBE Controller Info */
typedef struct __attribute__((packed)) {
    uint8_t signature[4];  /* "VESA" or "VBE2" */
    uint16_t version;      /* VBE version (0x0300 for 3.0) */
    uint32_t oem_string;   /* Far pointer to OEM string */
    uint32_t capabilities; /* Capabilities flags */
    uint32_t mode_list;    /* Far pointer to mode list */
    uint16_t total_memory; /* Video memory in 64KB blocks */
    uint16_t oem_software_rev;
    uint32_t oem_vendor_name;
    uint32_t oem_product_name;
    uint32_t oem_product_rev;
    uint8_t reserved[222];
    uint8_t oem_data[256];
} vbe_info_t;

/* VBE Mode Info */
typedef struct __attribute__((packed)) {
    /* Mandatory for all VBE revisions */
    uint16_t mode_attributes;
    uint8_t win_a_attributes;
    uint8_t win_b_attributes;
    uint16_t win_granularity;
    uint16_t win_size;
    uint16_t win_a_segment;
    uint16_t win_b_segment;
    uint32_t win_func_ptr;
    uint16_t bytes_per_scanline;

    /* Mandatory for VBE 1.2+ */
    uint16_t x_resolution;
    uint16_t y_resolution;
    uint8_t x_char_size;
    uint8_t y_char_size;
    uint8_t number_of_planes;
    uint8_t bits_per_pixel;
    uint8_t number_of_banks;
    uint8_t memory_model;
    uint8_t bank_size;
    uint8_t number_of_image_pages;
    uint8_t reserved1;

    /* Direct color fields */
    uint8_t red_mask_size;
    uint8_t red_field_position;
    uint8_t green_mask_size;
    uint8_t green_field_position;
    uint8_t blue_mask_size;
    uint8_t blue_field_position;
    uint8_t rsvd_mask_size;
    uint8_t rsvd_field_position;
    uint8_t direct_color_mode_info;

    /* Mandatory for VBE 2.0+ */
    uint32_t phys_base_ptr; /* Physical LFB address */
    uint32_t reserved2;
    uint16_t reserved3;

    /* Mandatory for VBE 3.0+ */
    uint16_t lin_bytes_per_scanline;
    uint8_t bnk_number_of_image_pages;
    uint8_t lin_number_of_image_pages;
    uint8_t lin_red_mask_size;
    uint8_t lin_red_field_position;
    uint8_t lin_green_mask_size;
    uint8_t lin_green_field_position;
    uint8_t lin_blue_mask_size;
    uint8_t lin_blue_field_position;
    uint8_t lin_rsvd_mask_size;
    uint8_t lin_rsvd_field_position;
    uint32_t max_pixel_clock;

    uint8_t reserved4[189];
} vbe_mode_info_t;

/* Video mode definition */
typedef struct {
    uint16_t mode_number;
    uint16_t width;
    uint16_t height;
    uint8_t bpp;
    uint8_t memory_model;
} video_mode_t;

/* ===========================================================================
 * Video Mode Table
 * ===========================================================================
 */

/* Standard VGA modes */
#define MODE_TEXT_80x25 0x03
#define MODE_GRAPHICS_320x200 0x13

/* VESA VBE modes */
#define MODE_640x480x8 0x101
#define MODE_800x600x8 0x103
#define MODE_1024x768x8 0x105
#define MODE_640x480x16 0x111
#define MODE_800x600x16 0x114
#define MODE_1024x768x16 0x117
#define MODE_640x480x32 0x112
#define MODE_800x600x32 0x115
#define MODE_1024x768x32 0x118
#define MODE_1280x1024x32 0x11B
#define MODE_1920x1080x32 0x14C

/* Memory models */
#define MM_TEXT 0x00
#define MM_CGA 0x01
#define MM_HERCULES 0x02
#define MM_PLANAR 0x03
#define MM_PACKED 0x04
#define MM_NON_CHAIN_4 0x05
#define MM_DIRECT_COLOR 0x06
#define MM_YUV 0x07

static const video_mode_t video_modes[] = {
    {0x03, 80, 25, 4, MM_TEXT},
    {0x12, 640, 480, 4, MM_PLANAR},
    {0x13, 320, 200, 8, MM_PACKED},
    {0x101, 640, 480, 8, MM_PACKED},
    {0x103, 800, 600, 8, MM_PACKED},
    {0x105, 1024, 768, 8, MM_PACKED},
    {0x111, 640, 480, 16, MM_DIRECT_COLOR},
    {0x114, 800, 600, 16, MM_DIRECT_COLOR},
    {0x117, 1024, 768, 16, MM_DIRECT_COLOR},
    {0x112, 640, 480, 32, MM_DIRECT_COLOR},
    {0x115, 800, 600, 32, MM_DIRECT_COLOR},
    {0x118, 1024, 768, 32, MM_DIRECT_COLOR},
    {0x11B, 1280, 1024, 32, MM_DIRECT_COLOR},
    {0x14C, 1920, 1080, 32, MM_DIRECT_COLOR},
    {0xFFFF, 0, 0, 0, 0} /* End marker */
};

/* ===========================================================================
 * Global State
 * ===========================================================================
 */

static struct {
    uint16_t current_mode;
    uint16_t width;
    uint16_t height;
    uint8_t bpp;
    uint8_t cursor_x;
    uint8_t cursor_y;
    uint8_t cursor_start;
    uint8_t cursor_end;
    uint8_t active_page;
    uint8_t text_attr;
    uint16_t video_memory_kb;
} vga_state;

/* ===========================================================================
 * Low-Level I/O
 * ===========================================================================
 */

static inline void outb(uint16_t port, uint8_t val) {
    __asm__ volatile("outb %0, %1" : : "a"(val), "Nd"(port));
}

static inline uint8_t inb(uint16_t port) {
    uint8_t ret;
    __asm__ volatile("inb %1, %0" : "=a"(ret) : "Nd"(port));
    return ret;
}

static inline void outw(uint16_t port, uint16_t val) {
    __asm__ volatile("outw %0, %1" : : "a"(val), "Nd"(port));
}

static inline uint16_t inw(uint16_t port) {
    uint16_t ret;
    __asm__ volatile("inw %1, %0" : "=a"(ret) : "Nd"(port));
    return ret;
}

/* ===========================================================================
 * VGA Register Access
 * ===========================================================================
 */

static void vga_seq_write(uint8_t index, uint8_t data) {
    outb(VGA_SEQ_INDEX, index);
    outb(VGA_SEQ_DATA, data);
}

static uint8_t vga_seq_read(uint8_t index) {
    outb(VGA_SEQ_INDEX, index);
    return inb(VGA_SEQ_DATA);
}

static void vga_crtc_write(uint8_t index, uint8_t data) {
    outb(VGA_CRTC_INDEX, index);
    outb(VGA_CRTC_DATA, data);
}

static uint8_t vga_crtc_read(uint8_t index) {
    outb(VGA_CRTC_INDEX, index);
    return inb(VGA_CRTC_DATA);
}

static void vga_gc_write(uint8_t index, uint8_t data) {
    outb(VGA_GC_INDEX, index);
    outb(VGA_GC_DATA, data);
}

/* ===========================================================================
 * Bochs VBE Interface
 * ===========================================================================
 */

static void vbe_write(uint16_t index, uint16_t data) {
    outw(VBE_DISPI_IOPORT_INDEX, index);
    outw(VBE_DISPI_IOPORT_DATA, data);
}

static uint16_t vbe_read(uint16_t index) {
    outw(VBE_DISPI_IOPORT_INDEX, index);
    return inw(VBE_DISPI_IOPORT_DATA);
}

static int vbe_detect(void) {
    uint16_t id = vbe_read(VBE_DISPI_INDEX_ID);
    return (id >= VBE_DISPI_ID0 && id <= VBE_DISPI_ID5);
}

static int vbe_set_mode(uint16_t width, uint16_t height, uint8_t bpp) {
    /* Disable VBE first */
    vbe_write(VBE_DISPI_INDEX_ENABLE, VBE_DISPI_DISABLED);

    /* Set resolution and BPP */
    vbe_write(VBE_DISPI_INDEX_XRES, width);
    vbe_write(VBE_DISPI_INDEX_YRES, height);
    vbe_write(VBE_DISPI_INDEX_BPP, bpp);

    /* Enable with linear framebuffer */
    vbe_write(VBE_DISPI_INDEX_ENABLE,
              VBE_DISPI_ENABLED | VBE_DISPI_LFB_ENABLED);

    return 0;
}

/* ===========================================================================
 * Text Mode Functions
 * ===========================================================================
 */

static void text_clear_screen(void) {
    uint16_t *video = (uint16_t *)VGA_TEXT_BASE;
    uint16_t blank = (vga_state.text_attr << 8) | ' ';

    for (int i = 0; i < 80 * 25; i++) {
        video[i] = blank;
    }

    vga_state.cursor_x = 0;
    vga_state.cursor_y = 0;
}

static void text_scroll_up(void) {
    uint16_t *video = (uint16_t *)VGA_TEXT_BASE;
    uint16_t blank = (vga_state.text_attr << 8) | ' ';

    /* Move lines up */
    for (int i = 0; i < 80 * 24; i++) {
        video[i] = video[i + 80];
    }

    /* Clear last line */
    for (int i = 80 * 24; i < 80 * 25; i++) {
        video[i] = blank;
    }
}

static void text_putchar(char c) {
    uint16_t *video = (uint16_t *)VGA_TEXT_BASE;

    switch (c) {
    case '\n':
        vga_state.cursor_x = 0;
        vga_state.cursor_y++;
        break;
    case '\r':
        vga_state.cursor_x = 0;
        break;
    case '\b':
        if (vga_state.cursor_x > 0) {
            vga_state.cursor_x--;
        }
        break;
    case '\t':
        vga_state.cursor_x = (vga_state.cursor_x + 8) & ~7;
        break;
    default:
        if (c >= ' ') {
            int offset = vga_state.cursor_y * 80 + vga_state.cursor_x;
            video[offset] = (vga_state.text_attr << 8) | (uint8_t)c;
            vga_state.cursor_x++;
        }
        break;
    }

    /* Handle line wrap */
    if (vga_state.cursor_x >= 80) {
        vga_state.cursor_x = 0;
        vga_state.cursor_y++;
    }

    /* Handle scroll */
    if (vga_state.cursor_y >= 25) {
        text_scroll_up();
        vga_state.cursor_y = 24;
    }
}

static void text_update_cursor(void) {
    uint16_t pos = vga_state.cursor_y * 80 + vga_state.cursor_x;

    vga_crtc_write(0x0F, (uint8_t)(pos & 0xFF));
    vga_crtc_write(0x0E, (uint8_t)((pos >> 8) & 0xFF));
}

/* ===========================================================================
 * VBE Functions
 * ===========================================================================
 */

static uint16_t vbe_get_controller_info(vbe_info_t *info) {
    static const char oem_string[] = VGA_ROM_ID;
    static const uint16_t mode_list[] = {0x101, 0x103, 0x105, 0x111,
                                         0x114, 0x117, 0x112, 0x115,
                                         0x118, 0x11B, 0x14C, 0xFFFF};

    /* Check for VBE2 signature request */
    if (info->signature[0] == 'V' && info->signature[1] == 'B' &&
        info->signature[2] == 'E' && info->signature[3] == '2') {
        /* VBE 2.0+ request */
    }

    info->signature[0] = 'V';
    info->signature[1] = 'E';
    info->signature[2] = 'S';
    info->signature[3] = 'A';

    info->version = 0x0300; /* VBE 3.0 */
    info->oem_string = (uint32_t)(uintptr_t)oem_string;
    info->capabilities = 0x01; /* DAC can be switched */
    info->mode_list = (uint32_t)(uintptr_t)mode_list;
    info->total_memory = vga_state.video_memory_kb / 64;
    info->oem_software_rev = 0x0100;

    return VBE_SUCCESS;
}

static uint16_t vbe_get_mode_info(uint16_t mode, vbe_mode_info_t *info) {
    const video_mode_t *vm = NULL;

    /* Find mode in table */
    for (int i = 0; video_modes[i].mode_number != 0xFFFF; i++) {
        if (video_modes[i].mode_number == mode) {
            vm = &video_modes[i];
            break;
        }
    }

    if (!vm) {
        return VBE_FAILED;
    }

    /* Clear structure */
    for (int i = 0; i < sizeof(vbe_mode_info_t); i++) {
        ((uint8_t *)info)[i] = 0;
    }

    /* Fill mode info */
    info->mode_attributes =
        0x9B; /* Supported, color, graphics, LFB available */
    info->win_a_attributes = 0x07;
    info->win_granularity = 64;
    info->win_size = 64;
    info->win_a_segment = 0xA000;
    info->bytes_per_scanline = vm->width * (vm->bpp / 8);

    info->x_resolution = vm->width;
    info->y_resolution = vm->height;
    info->x_char_size = 8;
    info->y_char_size = 16;
    info->number_of_planes = 1;
    info->bits_per_pixel = vm->bpp;
    info->number_of_banks = 1;
    info->memory_model = vm->memory_model;
    info->bank_size = 0;

    /* Direct color info for 16/32-bit modes */
    if (vm->bpp == 16) {
        info->red_mask_size = 5;
        info->red_field_position = 11;
        info->green_mask_size = 6;
        info->green_field_position = 5;
        info->blue_mask_size = 5;
        info->blue_field_position = 0;
    } else if (vm->bpp == 32) {
        info->red_mask_size = 8;
        info->red_field_position = 16;
        info->green_mask_size = 8;
        info->green_field_position = 8;
        info->blue_mask_size = 8;
        info->blue_field_position = 0;
        info->rsvd_mask_size = 8;
        info->rsvd_field_position = 24;
    }

    info->phys_base_ptr = VBE_LFB_BASE;
    info->lin_bytes_per_scanline = vm->width * (vm->bpp / 8);

    /* Copy linear mode info */
    info->lin_red_mask_size = info->red_mask_size;
    info->lin_red_field_position = info->red_field_position;
    info->lin_green_mask_size = info->green_mask_size;
    info->lin_green_field_position = info->green_field_position;
    info->lin_blue_mask_size = info->blue_mask_size;
    info->lin_blue_field_position = info->blue_field_position;
    info->lin_rsvd_mask_size = info->rsvd_mask_size;
    info->lin_rsvd_field_position = info->rsvd_field_position;

    info->max_pixel_clock = 400000000; /* 400 MHz */

    return VBE_SUCCESS;
}

static uint16_t vbe_set_video_mode(uint16_t mode) {
    const video_mode_t *vm = NULL;
    uint16_t mode_num = mode & 0x1FF;
    int use_lfb = (mode & 0x4000) != 0;
    int no_clear = (mode & 0x8000) != 0;

    /* Find mode in table */
    for (int i = 0; video_modes[i].mode_number != 0xFFFF; i++) {
        if (video_modes[i].mode_number == mode_num) {
            vm = &video_modes[i];
            break;
        }
    }

    if (!vm) {
        return VBE_FAILED;
    }

    /* Handle text mode */
    if (mode_num == 0x03) {
        vga_state.current_mode = mode_num;
        vga_state.width = 80;
        vga_state.height = 25;
        vga_state.bpp = 4;
        vga_state.text_attr = 0x07;
        if (!no_clear) {
            text_clear_screen();
        }
        return VBE_SUCCESS;
    }

    /* Set VBE mode */
    if (vbe_detect()) {
        vbe_set_mode(vm->width, vm->height, vm->bpp);
    }

    vga_state.current_mode = mode_num;
    vga_state.width = vm->width;
    vga_state.height = vm->height;
    vga_state.bpp = vm->bpp;

    return VBE_SUCCESS;
}

/* ===========================================================================
 * INT 10h Handler
 * ===========================================================================
 */

/* BIOS video interrupt handler */
void __attribute__((used)) int10_handler(void) {
    uint16_t ax, bx, cx, dx;
    uint32_t es_di;

    /* Get registers from stack frame */
    __asm__ volatile("movw %%ax, %0\n"
                     "movw %%bx, %1\n"
                     "movw %%cx, %2\n"
                     "movw %%dx, %3\n"
                     : "=m"(ax), "=m"(bx), "=m"(cx), "=m"(dx));

    uint8_t ah = (ax >> 8) & 0xFF;
    uint8_t al = ax & 0xFF;

    switch (ah) {
    case 0x00: /* Set video mode */
        if (al == 0x03) {
            vbe_set_video_mode(0x03);
        }
        break;

    case 0x01: /* Set cursor shape */
        vga_state.cursor_start = (cx >> 8) & 0x1F;
        vga_state.cursor_end = cx & 0x1F;
        break;

    case 0x02: /* Set cursor position */
        vga_state.cursor_x = dx & 0xFF;
        vga_state.cursor_y = (dx >> 8) & 0xFF;
        text_update_cursor();
        break;

    case 0x03: /* Get cursor position */
        ax = (vga_state.cursor_start << 8) | vga_state.cursor_end;
        dx = (vga_state.cursor_y << 8) | vga_state.cursor_x;
        break;

    case 0x05: /* Set active page */
        vga_state.active_page = al;
        break;

    case 0x06: /* Scroll up */
        if (al == 0) {
            text_clear_screen();
        } else {
            for (int i = 0; i < al; i++) {
                text_scroll_up();
            }
        }
        break;

    case 0x09: /* Write character with attribute */
    case 0x0A: /* Write character */
        for (int i = 0; i < cx; i++) {
            text_putchar(al);
        }
        break;

    case 0x0E: /* Teletype output */
        text_putchar(al);
        text_update_cursor();
        break;

    case 0x0F: /* Get video mode */
        ax = (80 << 8) | vga_state.current_mode;
        bx = vga_state.active_page << 8;
        break;

    case 0x4F: /* VBE functions */
        switch (al) {
        case 0x00: /* Get controller info */
            ax = vbe_get_controller_info((vbe_info_t *)(uintptr_t)es_di);
            break;
        case 0x01: /* Get mode info */
            ax = vbe_get_mode_info(cx, (vbe_mode_info_t *)(uintptr_t)es_di);
            break;
        case 0x02: /* Set mode */
            ax = vbe_set_video_mode(bx);
            break;
        case 0x03: /* Get mode */
            ax = VBE_SUCCESS;
            bx = vga_state.current_mode;
            break;
        default:
            ax = VBE_NOT_SUPPORTED;
            break;
        }
        break;
    }

    /* Return registers */
    __asm__ volatile("movw %0, %%ax\n"
                     "movw %1, %%bx\n"
                     "movw %2, %%cx\n"
                     "movw %3, %%dx\n"
                     :
                     : "m"(ax), "m"(bx), "m"(cx), "m"(dx));
}

/* ===========================================================================
 * ROM Initialization
 * ===========================================================================
 */

static void print_char(char c) {
    __asm__ volatile("int $0x10" : : "a"(0x0E00 | (uint8_t)c), "b"(0x0007));
}

static void print_string(const char *s) {
    while (*s) {
        print_char(*s++);
    }
}

/* ROM initialization entry point */
void __attribute__((used, section(".init"))) rom_init(void) {
    /* Detect video memory size */
    if (vbe_detect()) {
        uint16_t mem_64k = vbe_read(VBE_DISPI_INDEX_VIDEO_MEMORY_64K);
        vga_state.video_memory_kb = mem_64k * 64;
    } else {
        vga_state.video_memory_kb = 256; /* Assume 256KB */
    }

    /* Initialize state */
    vga_state.current_mode = 0x03;
    vga_state.width = 80;
    vga_state.height = 25;
    vga_state.bpp = 4;
    vga_state.cursor_x = 0;
    vga_state.cursor_y = 0;
    vga_state.cursor_start = 14;
    vga_state.cursor_end = 15;
    vga_state.active_page = 0;
    vga_state.text_attr = 0x07;

    /* Print banner */
    print_string("\r\n" VGA_ROM_ID " v1.0\r\n");
    print_string("Video memory: ");

    /* Print memory size */
    uint16_t mem_mb = vga_state.video_memory_kb / 1024;
    if (mem_mb > 0) {
        print_char('0' + (mem_mb / 10));
        print_char('0' + (mem_mb % 10));
        print_string("MB\r\n");
    } else {
        print_char('0' + (vga_state.video_memory_kb / 100));
        print_char('0' + ((vga_state.video_memory_kb / 10) % 10));
        print_char('0' + (vga_state.video_memory_kb % 10));
        print_string("KB\r\n");
    }
}

/* ===========================================================================
 * ROM Header
 * ===========================================================================
 */

typedef struct __attribute__((packed)) {
    uint16_t signature;
    uint8_t size;
    uint8_t init_entry[3];
    uint8_t reserved[18];
    uint16_t pci_offset;
    uint16_t pnp_offset;
} rom_header_t;

typedef struct __attribute__((packed)) {
    uint32_t signature;
    uint16_t vendor_id;
    uint16_t device_id;
    uint16_t vital_data;
    uint16_t length;
    uint8_t revision;
    uint8_t class_code[3];
    uint16_t image_length;
    uint16_t code_revision;
    uint8_t code_type;
    uint8_t indicator;
    uint16_t reserved;
} pci_data_t;

const rom_header_t __attribute__((used, section(".romhdr"))) rom_header = {
    .signature = ROM_SIGNATURE,
    .size = ROM_SIZE_BLOCKS,
    .init_entry = {0xE9, 0x00, 0x00},
    .pci_offset = 0x18,
    .pnp_offset = 0x00,
};

const pci_data_t __attribute__((used, section(".pcidata"))) pci_data = {
    .signature = 0x52494350, /* "PCIR" */
    .vendor_id = 0x1234,     /* Bochs/QEMU VGA */
    .device_id = 0x1111,
    .length = sizeof(pci_data_t),
    .revision = 0,
    .class_code = {0x00, 0x00, 0x03}, /* VGA controller */
    .image_length = ROM_SIZE_BLOCKS,
    .code_revision = 0x0001,
    .code_type = 0x00,
    .indicator = 0x80,
};