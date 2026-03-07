/* ===========================================================================
 * QuantaVirt Hypervisor - Early Console Output
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Early boot console output functions for debugging and status messages.
 * Supports both VGA text mode and serial port output.
 * ===========================================================================
 */

#include <boot/print.h>
#include <boot/string.h>

/* ============================================================================
 * Constants
 * ============================================================================
 */

/* VGA Text Mode */
#define VGA_BUFFER 0xB8000
#define VGA_WIDTH 80
#define VGA_HEIGHT 25
#define VGA_SIZE (VGA_WIDTH * VGA_HEIGHT)

/* VGA Colors */
#define VGA_BLACK 0x0
#define VGA_BLUE 0x1
#define VGA_GREEN 0x2
#define VGA_CYAN 0x3
#define VGA_RED 0x4
#define VGA_MAGENTA 0x5
#define VGA_BROWN 0x6
#define VGA_LIGHT_GRAY 0x7
#define VGA_DARK_GRAY 0x8
#define VGA_LIGHT_BLUE 0x9
#define VGA_LIGHT_GREEN 0xA
#define VGA_LIGHT_CYAN 0xB
#define VGA_LIGHT_RED 0xC
#define VGA_LIGHT_MAGENTA 0xD
#define VGA_YELLOW 0xE
#define VGA_WHITE 0xF

/* Serial Port (COM1) */
#define SERIAL_COM1 0x3F8
#define SERIAL_DATA 0        /* Data register */
#define SERIAL_INT_ENABLE 1  /* Interrupt enable */
#define SERIAL_FIFO_CTRL 2   /* FIFO control */
#define SERIAL_LINE_CTRL 3   /* Line control */
#define SERIAL_MODEM_CTRL 4  /* Modem control */
#define SERIAL_LINE_STATUS 5 /* Line status */

/* ============================================================================
 * Global State
 * ============================================================================
 */

static volatile uint16_t *vga_buffer = (volatile uint16_t *)VGA_BUFFER;
static uint8_t cursor_x = 0;
static uint8_t cursor_y = 0;
static uint8_t text_color = VGA_LIGHT_GRAY;
static uint8_t bg_color = VGA_BLACK;
static int serial_initialized = 0;

/* ============================================================================
 * Port I/O (inline assembly)
 * ============================================================================
 */

static inline void outb(uint16_t port, uint8_t value) {
    __asm__ volatile("outb %0, %1" : : "a"(value), "Nd"(port));
}

static inline uint8_t inb(uint16_t port) {
    uint8_t value;
    __asm__ volatile("inb %1, %0" : "=a"(value) : "Nd"(port));
    return value;
}

/* ============================================================================
 * Serial Port Functions
 * ============================================================================
 */

/**
 * serial_init - Initialize serial port
 * @port: Serial port base address
 * @baud_div: Baud rate divisor
 *
 * Returns: 0 on success
 */
int serial_init(uint16_t port, uint16_t baud_div) {
    (void)baud_div; /* Currently using fixed 115200 baud */

    /* Disable interrupts */
    outb(port + SERIAL_INT_ENABLE, 0x00);

    /* Enable DLAB (set baud rate divisor) */
    outb(port + SERIAL_LINE_CTRL, 0x80);

    /* Set divisor to 1 (115200 baud) */
    outb(port + SERIAL_DATA, 0x01);       /* Low byte */
    outb(port + SERIAL_INT_ENABLE, 0x00); /* High byte */

    /* 8 bits, no parity, one stop bit */
    outb(port + SERIAL_LINE_CTRL, 0x03);

    /* Enable FIFO, clear them, 14-byte threshold */
    outb(port + SERIAL_FIFO_CTRL, 0xC7);

    /* Enable IRQs, RTS/DSR set */
    outb(port + SERIAL_MODEM_CTRL, 0x0B);

    serial_initialized = 1;
    return 0;
}

/**
 * serial_is_transmit_empty - Check if transmit buffer is empty
 */
static int serial_is_transmit_empty(void) {
    return inb(SERIAL_COM1 + SERIAL_LINE_STATUS) & 0x20;
}

/**
 * serial_putc - Write a character to serial port
 */
void serial_putc(char c) {
    if (!serial_initialized) {
        serial_init(COM1_PORT, SERIAL_BAUD_115200);
    }

    /* Wait for transmit buffer to be empty */
    while (!serial_is_transmit_empty())
        ;

    outb(SERIAL_COM1 + SERIAL_DATA, c);
}

/**
 * serial_putchar - Write a character to a specific serial port
 */
void serial_putchar(uint16_t port, char c) {
    while (!(inb(port + SERIAL_LINE_STATUS) & 0x20))
        ;  /* Wait for TX empty */
    outb(port + SERIAL_DATA, c);
}

/**
 * serial_is_rx_ready - Check if serial receive buffer has data
 */
bool serial_is_rx_ready(uint16_t port) {
    return (inb(port + SERIAL_LINE_STATUS) & 0x01) != 0;
}

/**
 * serial_getchar - Receive a byte from serial port (blocking)
 */
char serial_getchar(uint16_t port) {
    while (!serial_is_rx_ready(port))
        ;
    return (char)inb(port + SERIAL_DATA);
}

/**
 * serial_puts - Write a string to serial port
 */
void serial_puts(const char *str) {
    while (*str) {
        if (*str == '\n') {
            serial_putc('\r');
        }
        serial_putc(*str++);
    }
}

/* ============================================================================
 * VGA Text Mode Functions
 * ============================================================================
 */

/**
 * vga_make_entry - Create a VGA character entry
 */
static inline uint16_t vga_make_entry(char c, uint8_t fg, uint8_t bg) {
    return (uint16_t)c | ((uint16_t)((bg << 4) | fg) << 8);
}

/**
 * vga_update_cursor - Update hardware cursor position
 */
static void vga_update_cursor(void) {
    uint16_t pos = cursor_y * VGA_WIDTH + cursor_x;

    outb(0x3D4, 0x0F);
    outb(0x3D5, (uint8_t)(pos & 0xFF));
    outb(0x3D4, 0x0E);
    outb(0x3D5, (uint8_t)((pos >> 8) & 0xFF));
}

/**
 * vga_scroll - Scroll screen up by one line
 */
void vga_scroll(void) {
    /* Move all lines up */
    for (int y = 0; y < VGA_HEIGHT - 1; y++) {
        for (int x = 0; x < VGA_WIDTH; x++) {
            vga_buffer[y * VGA_WIDTH + x] = vga_buffer[(y + 1) * VGA_WIDTH + x];
        }
    }

    /* Clear last line */
    uint16_t blank = vga_make_entry(' ', text_color, bg_color);
    for (int x = 0; x < VGA_WIDTH; x++) {
        vga_buffer[(VGA_HEIGHT - 1) * VGA_WIDTH + x] = blank;
    }
}

/**
 * vga_clear - Clear the screen
 */
void vga_clear(void) {
    uint16_t blank = vga_make_entry(' ', text_color, bg_color);

    for (int i = 0; i < VGA_SIZE; i++) {
        vga_buffer[i] = blank;
    }

    cursor_x = 0;
    cursor_y = 0;
    vga_update_cursor();
}

/**
 * vga_set_color - Set text and background colors
 */
void vga_set_color(uint8_t fg, uint8_t bg) {
    text_color = fg;
    bg_color = bg;
}

/**
 * vga_putc - Write a character to VGA text mode
 */
void vga_putc(char c) {
    if (c == '\n') {
        cursor_x = 0;
        cursor_y++;
    } else if (c == '\r') {
        cursor_x = 0;
    } else if (c == '\t') {
        cursor_x = (cursor_x + 8) & ~7;
    } else if (c == '\b') {
        if (cursor_x > 0) {
            cursor_x--;
            vga_buffer[cursor_y * VGA_WIDTH + cursor_x] =
                vga_make_entry(' ', text_color, bg_color);
        }
    } else {
        vga_buffer[cursor_y * VGA_WIDTH + cursor_x] =
            vga_make_entry(c, text_color, bg_color);
        cursor_x++;
    }

    /* Handle line wrap */
    if (cursor_x >= VGA_WIDTH) {
        cursor_x = 0;
        cursor_y++;
    }

    /* Handle scroll */
    if (cursor_y >= VGA_HEIGHT) {
        vga_scroll();
        cursor_y = VGA_HEIGHT - 1;
    }

    vga_update_cursor();
}

/**
 * vga_puts - Write a string to VGA text mode
 */
void vga_puts(const char *str) {
    while (*str) {
        vga_putc(*str++);
    }
}

/**
 * vga_put_at - Write a string at specific position
 */
void vga_put_at(const char *str, uint8_t x, uint8_t y, uint8_t fg, uint8_t bg) {
    while (*str && x < VGA_WIDTH) {
        vga_buffer[y * VGA_WIDTH + x] = vga_make_entry(*str, fg, bg);
        str++;
        x++;
    }
}

/* ============================================================================
 * Printf Implementation
 * ============================================================================
 */

/**
 * print_char - Output a character to console
 */
void print_char(char c) {
    vga_putc(c);
    serial_putc(c);
}

/**
 * print_string - Output a string to console
 */
void print_string(const char *str) {
    while (*str) {
        print_char(*str++);
    }
}

/**
 * print_decimal_padded - Print a signed decimal number with padding
 */
static void print_decimal_padded(int64_t value, int width, int zero_pad) {
    char buf[21];
    int i = 0;
    int negative = 0;

    if (value < 0) {
        negative = 1;
        value = -value;
    }

    if (value == 0) {
        buf[i++] = '0';
    } else {
        while (value > 0) {
            buf[i++] = '0' + (value % 10);
            value /= 10;
        }
    }

    int total_len = i + negative;
    int padding = (width > total_len) ? (width - total_len) : 0;

    if (negative && zero_pad) {
        print_char('-');
        negative = 0;
    }

    char pad_char = zero_pad ? '0' : ' ';
    while (padding-- > 0) {
        print_char(pad_char);
    }

    if (negative) {
        print_char('-');
    }

    while (i > 0) {
        print_char(buf[--i]);
    }
}

/**
 * print_decimal - Print a signed decimal number (unused attribute to suppress warning)
 */
static void __attribute__((unused)) print_decimal(int64_t value) {
    print_decimal_padded(value, 0, 0);
}

/**
 * print_unsigned_padded - Print an unsigned decimal number with padding
 */
static void print_unsigned_padded(uint64_t value, int width, int zero_pad) {
    char buf[21];
    int i = 0;

    if (value == 0) {
        buf[i++] = '0';
    } else {
        while (value > 0) {
            buf[i++] = '0' + (value % 10);
            value /= 10;
        }
    }

    int padding = (width > i) ? (width - i) : 0;
    char pad_char = zero_pad ? '0' : ' ';
    while (padding-- > 0) {
        print_char(pad_char);
    }

    while (i > 0) {
        print_char(buf[--i]);
    }
}

/**
 * print_unsigned - Print an unsigned decimal number (unused attribute to suppress warning)
 */
static void __attribute__((unused)) print_unsigned(uint64_t value) {
    print_unsigned_padded(value, 0, 0);
}

/**
 * print_hex_internal - Print a hexadecimal number (internal version)
 */
static void print_hex_internal(uint64_t value, int uppercase, int width, int zero_pad) {
    const char *digits = uppercase ? "0123456789ABCDEF" : "0123456789abcdef";
    char buf[17];
    int i = 0;

    if (value == 0) {
        buf[i++] = '0';
    } else {
        while (value > 0) {
            buf[i++] = digits[value & 0xF];
            value >>= 4;
        }
    }

    int padding = (width > i) ? (width - i) : 0;
    char pad_char = zero_pad ? '0' : ' ';
    while (padding-- > 0) {
        print_char(pad_char);
    }

    while (i > 0) {
        print_char(buf[--i]);
    }
}

/**
 * print_pointer - Print a pointer value
 */
static void print_pointer(void *ptr) {
    print_string("0x");
    print_hex_internal((uint64_t)ptr, 0, sizeof(void *) * 2, 1);
}

/**
 * print_hex - Print a hexadecimal number (public API)
 */
void print_hex(uint64_t value) {
    print_hex_internal(value, 0, 0, 0);
}

/**
 * print_dec - Print an unsigned decimal number (public API)
 */
void print_dec(uint64_t value) {
    print_unsigned_padded(value, 0, 0);
}

/**
 * print_hex64 - Print a 64-bit hexadecimal number with leading zeros
 */
void print_hex64(uint64_t value) {
    print_hex_internal(value, 0, 16, 1);
}

/**
 * print_hex32 - Print a 32-bit hexadecimal number with leading zeros
 */
void print_hex32(uint32_t value) {
    print_hex_internal(value, 0, 8, 1);
}

/**
 * print_hex16 - Print a 16-bit hexadecimal number with leading zeros
 */
void print_hex16(uint16_t value) {
    print_hex_internal(value, 0, 4, 1);
}

/**
 * print_hex8 - Print an 8-bit hexadecimal number with leading zeros
 */
void print_hex8(uint8_t value) {
    print_hex_internal(value, 0, 2, 1);
}

/**
 * print_hex_prefix - Print hex with 0x prefix
 */
void print_hex_prefix(uint64_t value) {
    print_string("0x");
    print_hex_internal(value, 0, 0, 0);
}

/**
 * print_line - Print string with newline
 */
void print_line(const char *s) {
    print_string(s);
    print_char('\n');
}

/**
 * print_newline - Print just a newline
 */
void print_newline(void) {
    print_char('\n');
}

/**
 * kprintf_impl - Internal printf implementation
 * @fmt: Format string
 * @args: Variable argument list
 *
 * Supported format specifiers:
 *   %c   - character
 *   %s   - string
 *   %d   - signed decimal
 *   %u   - unsigned decimal
 *   %x   - hexadecimal (lowercase)
 *   %X   - hexadecimal (uppercase)
 *   %p   - pointer
 *   %l   - long modifier (e.g., %ld, %lu, %lx)
 *   %0Nd - zero-padded width N
 *   %Nd  - space-padded width N
 *   %%   - literal percent
 */
static void kprintf_impl(const char *fmt, __builtin_va_list args) {
    while (*fmt) {
        if (*fmt != '%') {
            print_char(*fmt++);
            continue;
        }

        fmt++; /* Skip '%' */

        /* Parse flags */
        int zero_pad = 0;
        if (*fmt == '0') {
            zero_pad = 1;
            fmt++;
        }

        /* Parse width */
        int width = 0;
        while (*fmt >= '0' && *fmt <= '9') {
            width = width * 10 + (*fmt - '0');
            fmt++;
        }

        /* Check for long modifier */
        int is_long = 0;
        if (*fmt == 'l') {
            is_long = 1;
            fmt++;
            /* Handle %ll for long long */
            if (*fmt == 'l') {
                fmt++;
            }
        }

        switch (*fmt) {
        case 'c':
            print_char((char)__builtin_va_arg(args, int));
            break;

        case 's': {
            const char *s = __builtin_va_arg(args, const char *);
            print_string(s ? s : "(null)");
            break;
        }

        case 'd':
        case 'i':
            if (is_long) {
                print_decimal_padded(__builtin_va_arg(args, int64_t), width, zero_pad);
            } else {
                print_decimal_padded(__builtin_va_arg(args, int), width, zero_pad);
            }
            break;

        case 'u':
            if (is_long) {
                print_unsigned_padded(__builtin_va_arg(args, uint64_t), width, zero_pad);
            } else {
                print_unsigned_padded(__builtin_va_arg(args, unsigned int), width, zero_pad);
            }
            break;

        case 'x':
            if (is_long) {
                print_hex_internal(__builtin_va_arg(args, uint64_t), 0, width, zero_pad);
            } else {
                print_hex_internal(__builtin_va_arg(args, unsigned int), 0, width, zero_pad);
            }
            break;

        case 'X':
            if (is_long) {
                print_hex_internal(__builtin_va_arg(args, uint64_t), 1, width, zero_pad);
            } else {
                print_hex_internal(__builtin_va_arg(args, unsigned int), 1, width, zero_pad);
            }
            break;

        case 'p':
            print_pointer(__builtin_va_arg(args, void *));
            break;

        case '%':
            print_char('%');
            break;

        case '\0':
            return;  /* Incomplete format at end of string */

        default:
            print_char('%');
            print_char(*fmt);
            break;
        }

        fmt++;
    }
}

/**
 * early_printf - Simple printf for early boot
 * @fmt: Format string
 * @...: Variable arguments
 */
void early_printf(const char *fmt, ...) {
    __builtin_va_list args;
    __builtin_va_start(args, fmt);
    kprintf_impl(fmt, args);
    __builtin_va_end(args);
}

/**
 * kprintf - Kernel printf (alias for early_printf during boot)
 * @fmt: Format string
 * @...: Variable arguments
 *
 * Returns: 0 (character count not tracked in early boot)
 */
int kprintf(const char *fmt, ...) {
    __builtin_va_list args;
    __builtin_va_start(args, fmt);
    kprintf_impl(fmt, args);
    __builtin_va_end(args);
    return 0;  /* Character count not tracked */
}

/**
 * early_panic - Print panic message and halt
 */
void __attribute__((noreturn)) early_panic(const char *msg) {
    vga_set_color(VGA_WHITE, VGA_RED);
    early_printf("\n\n*** PANIC: %s ***\n", msg);

    /* Halt the CPU */
    __asm__ volatile("cli");
    while (1) {
        __asm__ volatile("hlt");
    }
}

/**
 * panic - Alias for early_panic (for header compatibility)
 */
void __attribute__((noreturn)) panic(const char *msg) {
    early_panic(msg);
}

/**
 * print_banner - Print QuantaVirt boot banner
 */
void print_banner(void) {
    vga_set_color(VGA_LIGHT_CYAN, VGA_BLACK);
    early_printf("\n");
    early_printf("  ____                    _     __     ___      _   \n");
    early_printf(" / __ \\                  | |    \\ \\   / (_)    | |  \n");
    early_printf("| |  | |_   _  __ _ _ __ | |_ __ \\ \\ / / _ _ __| |_ \n");
    early_printf("| |  | | | | |/ _` | '_ \\| __/ _` \\ V / | | '__| __|\n");
    early_printf("| |__| | |_| | (_| | | | | || (_| || |  | | |  | |_ \n");
    early_printf(
 " \\___\\_\\\\__,_|\\__,_|_| |_|\\__\\__,_||_|  |_|_|   \\__|\n");
    early_printf("\n");

    vga_set_color(VGA_LIGHT_GRAY, VGA_BLACK);
    early_printf("  Post-Quantum Cryptographic Hypervisor\n");
    early_printf("  Copyright (c) 2024 Dyber, Inc.\n");
    early_printf("\n");
}