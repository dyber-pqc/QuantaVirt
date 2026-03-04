/* ===========================================================================
 * QuantaVirt Hypervisor - x86_64 Port I/O
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Inline functions for x86 port-mapped I/O (IN/OUT instructions).
 * ===========================================================================
 */

#ifndef QUANTAVIRT_ASM_X86_64_IO_H
#define QUANTAVIRT_ASM_X86_64_IO_H

#include <quantavirt/types.h>

/* ===========================================================================
 * Byte I/O (8-bit)
 * ===========================================================================
 */

static inline uint8_t inb(uint16_t port)
{
    uint8_t val;
    __asm__ volatile("inb %1, %0" : "=a"(val) : "Nd"(port));
    return val;
}

static inline void outb(uint16_t port, uint8_t val)
{
    __asm__ volatile("outb %0, %1" :: "a"(val), "Nd"(port));
}

/* ===========================================================================
 * Word I/O (16-bit)
 * ===========================================================================
 */

static inline uint16_t inw(uint16_t port)
{
    uint16_t val;
    __asm__ volatile("inw %1, %0" : "=a"(val) : "Nd"(port));
    return val;
}

static inline void outw(uint16_t port, uint16_t val)
{
    __asm__ volatile("outw %0, %1" :: "a"(val), "Nd"(port));
}

/* ===========================================================================
 * Long I/O (32-bit)
 * ===========================================================================
 */

static inline uint32_t inl(uint16_t port)
{
    uint32_t val;
    __asm__ volatile("inl %1, %0" : "=a"(val) : "Nd"(port));
    return val;
}

static inline void outl(uint16_t port, uint32_t val)
{
    __asm__ volatile("outl %0, %1" :: "a"(val), "Nd"(port));
}

/* ===========================================================================
 * String I/O (REP INS/OUTS)
 * ===========================================================================
 */

static inline void insb(uint16_t port, void *buf, size_t count)
{
    __asm__ volatile("rep insb"
        : "+D"(buf), "+c"(count) : "d"(port) : "memory");
}

static inline void insw(uint16_t port, void *buf, size_t count)
{
    __asm__ volatile("rep insw"
        : "+D"(buf), "+c"(count) : "d"(port) : "memory");
}

static inline void insd(uint16_t port, void *buf, size_t count)
{
    __asm__ volatile("rep insl"
        : "+D"(buf), "+c"(count) : "d"(port) : "memory");
}

static inline void outsb(uint16_t port, const void *buf, size_t count)
{
    __asm__ volatile("rep outsb"
        : "+S"(buf), "+c"(count) : "d"(port));
}

static inline void outsw(uint16_t port, const void *buf, size_t count)
{
    __asm__ volatile("rep outsw"
        : "+S"(buf), "+c"(count) : "d"(port));
}

static inline void outsd(uint16_t port, const void *buf, size_t count)
{
    __asm__ volatile("rep outsl"
        : "+S"(buf), "+c"(count) : "d"(port));
}

/* ===========================================================================
 * I/O Delay
 * ===========================================================================
 */

static inline void io_delay(void)
{
    /* Write to unused port 0x80 to create a small delay */
    outb(0x80, 0);
}

/* ===========================================================================
 * MMIO Access
 * ===========================================================================
 */

static inline uint8_t mmio_read8(volatile void *addr)
{
    return *(volatile uint8_t *)addr;
}

static inline uint16_t mmio_read16(volatile void *addr)
{
    return *(volatile uint16_t *)addr;
}

static inline uint32_t mmio_read32(volatile void *addr)
{
    return *(volatile uint32_t *)addr;
}

static inline uint64_t mmio_read64(volatile void *addr)
{
    return *(volatile uint64_t *)addr;
}

static inline void mmio_write8(volatile void *addr, uint8_t val)
{
    *(volatile uint8_t *)addr = val;
}

static inline void mmio_write16(volatile void *addr, uint16_t val)
{
    *(volatile uint16_t *)addr = val;
}

static inline void mmio_write32(volatile void *addr, uint32_t val)
{
    *(volatile uint32_t *)addr = val;
}

static inline void mmio_write64(volatile void *addr, uint64_t val)
{
    *(volatile uint64_t *)addr = val;
}

#endif /* QUANTAVIRT_ASM_X86_64_IO_H */
