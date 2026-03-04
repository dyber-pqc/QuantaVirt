/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - I/O Bitmap Management
 * 
 * Copyright (c) 2024 Dyber, Inc.
 * 
 * I/O bitmaps control which I/O port accesses cause VM exits.
 * Two 4KB bitmaps cover all 65536 ports (0x0000-0xFFFF).
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>

#define IO_BITMAP_SIZE      4096
#define IO_BITMAP_PORTS     (IO_BITMAP_SIZE * 8)

/* I/O bitmap layout:
 * Bitmap A: Covers ports 0x0000-0x7FFF (bits 0-32767)
 * Bitmap B: Covers ports 0x8000-0xFFFF (bits 32768-65535)
 */

/* Allocate I/O bitmaps */
int io_bitmap_alloc(void **bitmap_a, void **bitmap_b)
{
    *bitmap_a = page_alloc();
    if (!*bitmap_a)
        return -ENOMEM;

    *bitmap_b = page_alloc();
    if (!*bitmap_b) {
        page_free(*bitmap_a);
        *bitmap_a = NULL;
        return -ENOMEM;
    }
    
    /* Default: intercept all I/O ports */
    memset(*bitmap_a, 0xFF, IO_BITMAP_SIZE);
    memset(*bitmap_b, 0xFF, IO_BITMAP_SIZE);
    
    return 0;
}

/* Free I/O bitmaps */
void io_bitmap_free(void *bitmap_a, void *bitmap_b)
{
    if (bitmap_a)
        page_free(bitmap_a);
    if (bitmap_b)
        page_free(bitmap_b);
}

/* Set I/O port intercept (1 = exit on access) */
int io_bitmap_set_intercept(void *bitmap_a, void *bitmap_b, uint16_t port)
{
    uint8_t *bitmap;
    uint32_t byte_offset;
    uint8_t bit_offset;
    
    if (port < 0x8000) {
        bitmap = (uint8_t *)bitmap_a;
        byte_offset = port / 8;
        bit_offset = port % 8;
    } else {
        bitmap = (uint8_t *)bitmap_b;
        byte_offset = (port - 0x8000) / 8;
        bit_offset = (port - 0x8000) % 8;
    }
    
    bitmap[byte_offset] |= (1 << bit_offset);
    return 0;
}

/* Clear I/O port intercept (0 = no exit, pass through) */
int io_bitmap_clear_intercept(void *bitmap_a, void *bitmap_b, uint16_t port)
{
    uint8_t *bitmap;
    uint32_t byte_offset;
    uint8_t bit_offset;
    
    if (port < 0x8000) {
        bitmap = (uint8_t *)bitmap_a;
        byte_offset = port / 8;
        bit_offset = port % 8;
    } else {
        bitmap = (uint8_t *)bitmap_b;
        byte_offset = (port - 0x8000) / 8;
        bit_offset = (port - 0x8000) % 8;
    }
    
    bitmap[byte_offset] &= ~(1 << bit_offset);
    return 0;
}

/* Setup default I/O port intercepts */
int io_bitmap_setup_default(void *bitmap_a, void *bitmap_b)
{
    uint16_t port;
    
    /* Pass through common devices to reduce exits */
    
    /* PIC (8259) - intercept for virtualization */
    io_bitmap_set_intercept(bitmap_a, bitmap_b, 0x20);  /* Master PIC command */
    io_bitmap_set_intercept(bitmap_a, bitmap_b, 0x21);  /* Master PIC data */
    io_bitmap_set_intercept(bitmap_a, bitmap_b, 0xA0);  /* Slave PIC command */
    io_bitmap_set_intercept(bitmap_a, bitmap_b, 0xA1);  /* Slave PIC data */
    
    /* PIT (8254) - intercept for time virtualization */
    io_bitmap_set_intercept(bitmap_a, bitmap_b, 0x40);  /* Channel 0 */
    io_bitmap_set_intercept(bitmap_a, bitmap_b, 0x41);  /* Channel 1 */
    io_bitmap_set_intercept(bitmap_a, bitmap_b, 0x42);  /* Channel 2 */
    io_bitmap_set_intercept(bitmap_a, bitmap_b, 0x43);  /* Mode/Command */
    
    /* RTC */
    io_bitmap_set_intercept(bitmap_a, bitmap_b, 0x70);  /* Index */
    io_bitmap_set_intercept(bitmap_a, bitmap_b, 0x71);  /* Data */
    
    /* Keyboard (PS/2) - intercept */
    io_bitmap_set_intercept(bitmap_a, bitmap_b, 0x60);  /* Data port */
    io_bitmap_set_intercept(bitmap_a, bitmap_b, 0x64);  /* Status/Command */
    
    /* COM1 serial - pass through for debugging */
    for (port = 0x3F8; port <= 0x3FF; port++)
        io_bitmap_clear_intercept(bitmap_a, bitmap_b, port);
    
    /* VGA - intercept for emulation */
    for (port = 0x3C0; port <= 0x3DF; port++)
        io_bitmap_set_intercept(bitmap_a, bitmap_b, port);
    
    /* PCI config - intercept */
    io_bitmap_set_intercept(bitmap_a, bitmap_b, 0xCF8);  /* Address */
    io_bitmap_set_intercept(bitmap_a, bitmap_b, 0xCFC);  /* Data */
    
    return 0;
}

/* Set range of I/O ports intercept */
int io_bitmap_set_range(void *bitmap_a, void *bitmap_b, 
                        uint16_t start_port, uint16_t end_port, bool intercept)
{
    uint16_t port;
    
    for (port = start_port; port <= end_port; port++) {
        if (intercept)
            io_bitmap_set_intercept(bitmap_a, bitmap_b, port);
        else
            io_bitmap_clear_intercept(bitmap_a, bitmap_b, port);
    }
    
    return 0;
}
