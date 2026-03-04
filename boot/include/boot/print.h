/* ===========================================================================
 * QuantaVirt Hypervisor - Boot Print Functions
 * File: boot/include/boot/print.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Early boot console output for QuantaVirt bootloader.
 * Supports VGA text mode and serial port output.
 *
 * QuantaVirt is a standalone Type 1 hypervisor that can optionally leverage
 * the QUAC100 PQC accelerator for enhanced cryptographic performance.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_BOOT_PRINT_H
#define QUANTAVIRT_BOOT_PRINT_H

#include <boot/types.h>

/* ===========================================================================
 * VGA Text Mode Constants
 * ===========================================================================
 */

/* VGA text mode buffer address */
#define VGA_TEXT_BUFFER     0xB8000

/* VGA text mode dimensions */
#define VGA_WIDTH           80
#define VGA_HEIGHT          25

/* VGA color attributes */
#define VGA_COLOR_BLACK         0x0
#define VGA_COLOR_BLUE          0x1
#define VGA_COLOR_GREEN         0x2
#define VGA_COLOR_CYAN          0x3
#define VGA_COLOR_RED           0x4
#define VGA_COLOR_MAGENTA       0x5
#define VGA_COLOR_BROWN         0x6
#define VGA_COLOR_LIGHT_GRAY    0x7
#define VGA_COLOR_DARK_GRAY     0x8
#define VGA_COLOR_LIGHT_BLUE    0x9
#define VGA_COLOR_LIGHT_GREEN   0xA
#define VGA_COLOR_LIGHT_CYAN    0xB
#define VGA_COLOR_LIGHT_RED     0xC
#define VGA_COLOR_LIGHT_MAGENTA 0xD
#define VGA_COLOR_YELLOW        0xE
#define VGA_COLOR_WHITE         0xF

/* Create VGA attribute byte from foreground and background colors */
#define VGA_ATTR(fg, bg)    ((uint8_t)(((bg) << 4) | (fg)))

/* Default color scheme */
#define VGA_DEFAULT_ATTR    VGA_ATTR(VGA_COLOR_LIGHT_GRAY, VGA_COLOR_BLACK)
#define VGA_ERROR_ATTR      VGA_ATTR(VGA_COLOR_LIGHT_RED, VGA_COLOR_BLACK)
#define VGA_SUCCESS_ATTR    VGA_ATTR(VGA_COLOR_LIGHT_GREEN, VGA_COLOR_BLACK)
#define VGA_INFO_ATTR       VGA_ATTR(VGA_COLOR_LIGHT_CYAN, VGA_COLOR_BLACK)
#define VGA_WARN_ATTR       VGA_ATTR(VGA_COLOR_YELLOW, VGA_COLOR_BLACK)

/* ===========================================================================
 * Serial Port Constants
 * ===========================================================================
 */

/* Standard COM port base addresses */
#define COM1_PORT           0x3F8
#define COM2_PORT           0x2F8
#define COM3_PORT           0x3E8
#define COM4_PORT           0x2E8

/* Serial port register offsets */
#define SERIAL_DATA         0   /* Data register (read/write) */
#define SERIAL_IER          1   /* Interrupt Enable Register */
#define SERIAL_FCR          2   /* FIFO Control Register (write) */
#define SERIAL_IIR          2   /* Interrupt Identification (read) */
#define SERIAL_LCR          3   /* Line Control Register */
#define SERIAL_MCR          4   /* Modem Control Register */
#define SERIAL_LSR          5   /* Line Status Register */
#define SERIAL_MSR          6   /* Modem Status Register */
#define SERIAL_SCRATCH      7   /* Scratch Register */

/* Divisor latch registers (when DLAB=1) */
#define SERIAL_DLL          0   /* Divisor Latch Low */
#define SERIAL_DLH          1   /* Divisor Latch High */

/* Line Status Register bits */
#define LSR_DATA_READY      0x01
#define LSR_OVERRUN_ERR     0x02
#define LSR_PARITY_ERR      0x04
#define LSR_FRAMING_ERR     0x08
#define LSR_BREAK_INT       0x10
#define LSR_THR_EMPTY       0x20    /* Transmit Holding Register Empty */
#define LSR_TX_EMPTY        0x40    /* Transmitter Empty */
#define LSR_FIFO_ERR        0x80

/* Common baud rate divisors (115200 / baud) */
#define SERIAL_BAUD_115200  1
#define SERIAL_BAUD_57600   2
#define SERIAL_BAUD_38400   3
#define SERIAL_BAUD_19200   6
#define SERIAL_BAUD_9600    12

/* ===========================================================================
 * Console State
 * ===========================================================================
 */

/* Console output mode flags */
#define CONSOLE_VGA         (1 << 0)    /* Output to VGA text mode */
#define CONSOLE_SERIAL      (1 << 1)    /* Output to serial port */
#define CONSOLE_ALL         (CONSOLE_VGA | CONSOLE_SERIAL)

/* ===========================================================================
 * Function Prototypes
 * ===========================================================================
 */

/* ---------------------------------------------------------------------------
 * Console Initialization
 * ---------------------------------------------------------------------------
 */

/**
 * Initialize the boot console
 * 
 * @param mode      Console output mode (CONSOLE_VGA, CONSOLE_SERIAL, or both)
 * @param serial_port Serial port base address (e.g., COM1_PORT)
 * @param baud_div  Baud rate divisor (e.g., SERIAL_BAUD_115200)
 * @return          0 on success, negative error code on failure
 */
int console_init(uint32_t mode, uint16_t serial_port, uint16_t baud_div);

/**
 * Check if console is initialized
 * 
 * @return          true if console is initialized
 */
bool console_is_init(void);

/**
 * Get current console mode
 * 
 * @return          Current console mode flags
 */
uint32_t console_get_mode(void);

/* ---------------------------------------------------------------------------
 * VGA Text Mode Functions
 * ---------------------------------------------------------------------------
 */

/**
 * Clear the VGA text screen
 */
void vga_clear(void);

/**
 * Set VGA text cursor position
 * 
 * @param x         Column (0 to VGA_WIDTH-1)
 * @param y         Row (0 to VGA_HEIGHT-1)
 */
void vga_set_cursor(uint32_t x, uint32_t y);

/**
 * Get current VGA cursor position
 * 
 * @param x         Pointer to store column
 * @param y         Pointer to store row
 */
void vga_get_cursor(uint32_t *x, uint32_t *y);

/**
 * Set VGA text color attribute
 * 
 * @param attr      Color attribute (use VGA_ATTR macro)
 */
void vga_set_attr(uint8_t attr);

/**
 * Put a character at current cursor position
 * 
 * @param c         Character to display
 */
void vga_putchar(char c);

/**
 * Put a character with specific attribute at position
 * 
 * @param c         Character to display
 * @param attr      Color attribute
 * @param x         Column
 * @param y         Row
 */
void vga_putchar_at(char c, uint8_t attr, uint32_t x, uint32_t y);

/**
 * Scroll the VGA display up by one line
 */
void vga_scroll(void);

/* ---------------------------------------------------------------------------
 * Serial Port Functions
 * ---------------------------------------------------------------------------
 */

/**
 * Initialize serial port
 * 
 * @param port      Serial port base address
 * @param baud_div  Baud rate divisor
 * @return          0 on success, negative error code on failure
 */
int serial_init(uint16_t port, uint16_t baud_div);

/**
 * Check if serial transmit buffer is empty
 * 
 * @param port      Serial port base address
 * @return          true if ready to transmit
 */
bool serial_is_tx_ready(uint16_t port);

/**
 * Send a byte via serial port (blocking)
 * 
 * @param port      Serial port base address
 * @param c         Byte to send
 */
void serial_putchar(uint16_t port, char c);

/**
 * Check if serial receive buffer has data
 * 
 * @param port      Serial port base address
 * @return          true if data available
 */
bool serial_is_rx_ready(uint16_t port);

/**
 * Receive a byte from serial port (blocking)
 * 
 * @param port      Serial port base address
 * @return          Received byte
 */
char serial_getchar(uint16_t port);

/* ---------------------------------------------------------------------------
 * Console Output Functions
 * ---------------------------------------------------------------------------
 */

/**
 * Print a character to console
 * 
 * @param c         Character to print
 */
void print_char(char c);

/**
 * Print a string to console
 *
 * @param s         Null-terminated string
 */
void print_string(const char *s);

/* Convenience aliases used by hypervisor core modules */
#ifndef print_str
#define print_str print_string
#endif
#ifndef serial_print
#define serial_print print_string
#endif
#ifndef serial_print_hex
#define serial_print_hex print_hex
#endif

/**
 * Print a string with newline
 * 
 * @param s         Null-terminated string
 */
void print_line(const char *s);

/**
 * Print an unsigned integer in decimal
 * 
 * @param value     Value to print
 */
void print_dec(uint64_t value);

/**
 * Print an unsigned integer in hexadecimal
 * 
 * @param value     Value to print
 */
void print_hex(uint64_t value);

/**
 * Print a hexadecimal value with '0x' prefix
 * 
 * @param value     Value to print
 */
void print_hex_prefix(uint64_t value);

/**
 * Print a hexadecimal byte (2 digits)
 * 
 * @param value     Byte value to print
 */
void print_hex8(uint8_t value);

/**
 * Print a hexadecimal word (4 digits)
 * 
 * @param value     Word value to print
 */
void print_hex16(uint16_t value);

/**
 * Print a hexadecimal dword (8 digits)
 * 
 * @param value     Dword value to print
 */
void print_hex32(uint32_t value);

/**
 * Print a hexadecimal qword (16 digits)
 * 
 * @param value     Qword value to print
 */
void print_hex64(uint64_t value);

/**
 * Print a newline
 */
void print_newline(void);

/* ---------------------------------------------------------------------------
 * Early Boot Functions
 * ---------------------------------------------------------------------------
 */

/**
 * Print QuantaVirt boot banner
 */
void print_banner(void);

/**
 * Early printf for boot console
 * 
 * @param fmt       Format string
 * @param ...       Arguments
 */
void early_printf(const char *fmt, ...);

/**
 * Early panic - print message and halt
 * 
 * @param msg       Panic message
 */
NORETURN void early_panic(const char *msg);

/**
 * Set VGA text foreground and background colors
 * 
 * @param fg        Foreground color
 * @param bg        Background color
 */
void vga_set_color(uint8_t fg, uint8_t bg);

/**
 * Write character to VGA
 * 
 * @param c         Character to write
 */
void vga_putc(char c);

/**
 * Write string to VGA
 * 
 * @param str       String to write
 */
void vga_puts(const char *str);

/**
 * Write string at specific VGA position
 * 
 * @param str       String to write
 * @param x         Column
 * @param y         Row
 * @param fg        Foreground color
 * @param bg        Background color
 */
void vga_put_at(const char *str, uint8_t x, uint8_t y, uint8_t fg, uint8_t bg);

/**
 * Write character to serial port
 * 
 * @param c         Character to write
 */
void serial_putc(char c);

/**
 * Write string to serial port
 * 
 * @param str       String to write
 */
void serial_puts(const char *str);

/* ---------------------------------------------------------------------------
 * Formatted Output (simplified printf-like)
 * ---------------------------------------------------------------------------
 */

/**
 * Print formatted output (simplified printf)
 * 
 * Supported format specifiers:
 *   %s  - string
 *   %c  - character
 *   %d  - signed decimal integer
 *   %u  - unsigned decimal integer
 *   %x  - unsigned hexadecimal (lowercase)
 *   %X  - unsigned hexadecimal (uppercase)
 *   %p  - pointer (0x prefixed hex)
 *   %%  - literal percent sign
 * 
 * Width and padding modifiers:
 *   %08x - pad with zeros to 8 characters
 *   %8d  - pad with spaces to 8 characters
 * 
 * @param fmt       Format string
 * @param ...       Arguments
 * @return          Number of characters printed
 */
int kprintf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

/* ---------------------------------------------------------------------------
 * Logging Macros
 * ---------------------------------------------------------------------------
 */

/* Log levels */
#define LOG_LEVEL_DEBUG     0
#define LOG_LEVEL_INFO      1
#define LOG_LEVEL_WARN      2
#define LOG_LEVEL_ERROR     3

/* Current log level (can be overridden at compile time) */
#ifndef CURRENT_LOG_LEVEL
#ifdef DEBUG
#define CURRENT_LOG_LEVEL   LOG_LEVEL_DEBUG
#else
#define CURRENT_LOG_LEVEL   LOG_LEVEL_INFO
#endif
#endif

/* Log prefix strings */
#define LOG_PREFIX_DEBUG    "[DEBUG] "
#define LOG_PREFIX_INFO     "[INFO]  "
#define LOG_PREFIX_WARN     "[WARN]  "
#define LOG_PREFIX_ERROR    "[ERROR] "

/* Logging macros */
#if CURRENT_LOG_LEVEL <= LOG_LEVEL_DEBUG
#define log_debug(fmt, ...) \
    kprintf(LOG_PREFIX_DEBUG fmt "\n", ##__VA_ARGS__)
#else
#define log_debug(fmt, ...) do {} while(0)
#endif

#if CURRENT_LOG_LEVEL <= LOG_LEVEL_INFO
#define log_info(fmt, ...) \
    kprintf(LOG_PREFIX_INFO fmt "\n", ##__VA_ARGS__)
#else
#define log_info(fmt, ...) do {} while(0)
#endif

#if CURRENT_LOG_LEVEL <= LOG_LEVEL_WARN
#define log_warn(fmt, ...) \
    kprintf(LOG_PREFIX_WARN fmt "\n", ##__VA_ARGS__)
#else
#define log_warn(fmt, ...) do {} while(0)
#endif

#if CURRENT_LOG_LEVEL <= LOG_LEVEL_ERROR
#define log_error(fmt, ...) \
    kprintf(LOG_PREFIX_ERROR fmt "\n", ##__VA_ARGS__)
#else
#define log_error(fmt, ...) do {} while(0)
#endif

/* ---------------------------------------------------------------------------
 * Debug Helpers
 * ---------------------------------------------------------------------------
 */

/**
 * Panic and halt the system
 * 
 * @param msg       Panic message
 */
NORETURN void panic(const char *msg);

/**
 * Print a hex dump of memory
 * 
 * @param addr      Starting address
 * @param size      Number of bytes to dump
 */
void hex_dump(const void *addr, size_t size);

/**
 * Print a memory region with ASCII representation
 * 
 * @param addr      Starting address
 * @param size      Number of bytes to dump
 */
void mem_dump(const void *addr, size_t size);

#endif /* QUANTAVIRT_BOOT_PRINT_H */
