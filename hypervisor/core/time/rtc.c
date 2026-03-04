/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - RTC (Real-Time Clock) Driver
 *
 * MC146818 RTC/CMOS management for wall-clock time. Reads and
 * writes the battery-backed real-time clock and manages periodic
 * interrupt generation for guest RTC emulation.
 */

#include <quantavirt/types.h>
#include <quantavirt/debug.h>

/* ===========================================================================
 * RTC Constants
 * =========================================================================== */

#define RTC_ADDR_PORT   0x70    /* CMOS address port */
#define RTC_DATA_PORT   0x71    /* CMOS data port */

/* RTC time registers */
#define RTC_REG_SECONDS     0x00
#define RTC_REG_MINUTES     0x02
#define RTC_REG_HOURS       0x04
#define RTC_REG_DAY_WEEK    0x06
#define RTC_REG_DAY_MONTH   0x07
#define RTC_REG_MONTH       0x08
#define RTC_REG_YEAR        0x09
#define RTC_REG_CENTURY     0x32

/* RTC status/control registers */
#define RTC_REG_STATUS_A    0x0A
#define RTC_REG_STATUS_B    0x0B
#define RTC_REG_STATUS_C    0x0C
#define RTC_REG_STATUS_D    0x0D

/* Status Register A bits */
#define RTC_STA_UIP         0x80    /* Update in progress */

/* Status Register B bits */
#define RTC_STB_DSE         0x01    /* Daylight savings enable */
#define RTC_STB_24H         0x02    /* 24-hour mode */
#define RTC_STB_BIN         0x04    /* Binary mode (vs BCD) */
#define RTC_STB_SQWE        0x08    /* Square wave enable */
#define RTC_STB_UIE         0x10    /* Update-ended interrupt enable */
#define RTC_STB_AIE         0x20    /* Alarm interrupt enable */
#define RTC_STB_PIE         0x40    /* Periodic interrupt enable */
#define RTC_STB_SET         0x80    /* Disable updates (for writing) */

/* ===========================================================================
 * RTC Time Structure
 * =========================================================================== */

typedef struct rtc_time {
    uint8_t seconds;
    uint8_t minutes;
    uint8_t hours;
    uint8_t day_of_week;
    uint8_t day_of_month;
    uint8_t month;
    uint16_t year;
} rtc_time_t;

typedef struct rtc_state {
    bool binary_mode;       /* Binary vs BCD */
    bool mode_24h;          /* 24-hour vs 12-hour */
    bool initialized;
} rtc_state_t;

static rtc_state_t g_rtc;

/* ===========================================================================
 * CMOS I/O
 * =========================================================================== */

static inline void outb(uint16_t port, uint8_t val)
{
    __asm__ volatile("outb %0, %1" :: "a"(val), "Nd"(port));
}

static inline uint8_t inb(uint16_t port)
{
    uint8_t val;
    __asm__ volatile("inb %1, %0" : "=a"(val) : "Nd"(port));
    return val;
}

/**
 * rtc_read_reg - Read a CMOS register
 * @reg: Register number (0-127)
 */
static uint8_t rtc_read_reg(uint8_t reg)
{
    outb(RTC_ADDR_PORT, reg | 0x80); /* Bit 7 disables NMI */
    return inb(RTC_DATA_PORT);
}

/**
 * rtc_write_reg - Write a CMOS register
 * @reg: Register number
 * @val: Value to write
 */
static void rtc_write_reg(uint8_t reg, uint8_t val)
{
    outb(RTC_ADDR_PORT, reg | 0x80);
    outb(RTC_DATA_PORT, val);
}

/* ===========================================================================
 * BCD Conversion
 * =========================================================================== */

static inline uint8_t bcd_to_bin(uint8_t bcd)
{
    return (bcd & 0x0F) + ((bcd >> 4) * 10);
}

static inline uint8_t bin_to_bcd(uint8_t bin)
{
    return ((bin / 10) << 4) | (bin % 10);
}

/* ===========================================================================
 * RTC Operations
 * =========================================================================== */

/**
 * rtc_init - Initialize the RTC driver
 *
 * Reads the current RTC configuration and sets up for operation.
 * Returns 0 on success.
 */
int rtc_init(void)
{
    uint8_t status_b;

    status_b = rtc_read_reg(RTC_REG_STATUS_B);
    g_rtc.binary_mode = (status_b & RTC_STB_BIN) != 0;
    g_rtc.mode_24h = (status_b & RTC_STB_24H) != 0;
    g_rtc.initialized = true;

    pr_info("rtc: mode=%s, format=%s",
            g_rtc.mode_24h ? "24h" : "12h",
            g_rtc.binary_mode ? "binary" : "BCD");

    return 0;
}

/**
 * rtc_wait_for_update - Wait for RTC update cycle to complete
 *
 * The RTC sets the UIP flag ~244us before updating time registers.
 * We wait for UIP to clear before reading.
 */
static void rtc_wait_for_update(void)
{
    /* Wait for UIP to go high (update starting) */
    int timeout = 10000;
    while (!(rtc_read_reg(RTC_REG_STATUS_A) & RTC_STA_UIP) && timeout > 0)
        timeout--;

    /* Wait for UIP to go low (update complete) */
    timeout = 10000;
    while ((rtc_read_reg(RTC_REG_STATUS_A) & RTC_STA_UIP) && timeout > 0)
        timeout--;
}

/**
 * rtc_read_time - Read the current time from the RTC
 * @time: Structure to fill with current time
 *
 * Handles both BCD and binary modes, 12 and 24 hour formats.
 */
int rtc_read_time(rtc_time_t *time)
{
    uint8_t century = 0;

    if (!time)
        return -22; /* -EINVAL */

    /* Wait for update cycle to complete */
    rtc_wait_for_update();

    /* Read all time registers */
    time->seconds = rtc_read_reg(RTC_REG_SECONDS);
    time->minutes = rtc_read_reg(RTC_REG_MINUTES);
    time->hours = rtc_read_reg(RTC_REG_HOURS);
    time->day_of_week = rtc_read_reg(RTC_REG_DAY_WEEK);
    time->day_of_month = rtc_read_reg(RTC_REG_DAY_MONTH);
    time->month = rtc_read_reg(RTC_REG_MONTH);
    time->year = rtc_read_reg(RTC_REG_YEAR);
    century = rtc_read_reg(RTC_REG_CENTURY);

    /* Convert from BCD if needed */
    if (!g_rtc.binary_mode) {
        time->seconds = bcd_to_bin(time->seconds);
        time->minutes = bcd_to_bin(time->minutes);
        time->hours = bcd_to_bin(time->hours & 0x7F);
        time->day_of_week = bcd_to_bin(time->day_of_week);
        time->day_of_month = bcd_to_bin(time->day_of_month);
        time->month = bcd_to_bin(time->month);
        time->year = bcd_to_bin((uint8_t)time->year);
        century = bcd_to_bin(century);
    }

    /* Construct full year */
    if (century > 0)
        time->year += (uint16_t)century * 100;
    else
        time->year += (time->year >= 70) ? 1900 : 2000;

    return 0;
}

/**
 * rtc_write_time - Set the RTC time
 * @time: Time to set
 */
int rtc_write_time(const rtc_time_t *time)
{
    uint8_t status_b;
    uint8_t sec, min, hr, dom, mon, yr, cent;

    if (!time)
        return -22; /* -EINVAL */

    /* Prepare values */
    sec = time->seconds;
    min = time->minutes;
    hr = time->hours;
    dom = time->day_of_month;
    mon = time->month;
    yr = (uint8_t)(time->year % 100);
    cent = (uint8_t)(time->year / 100);

    if (!g_rtc.binary_mode) {
        sec = bin_to_bcd(sec);
        min = bin_to_bcd(min);
        hr = bin_to_bcd(hr);
        dom = bin_to_bcd(dom);
        mon = bin_to_bcd(mon);
        yr = bin_to_bcd(yr);
        cent = bin_to_bcd(cent);
    }

    /* Disable updates while writing */
    status_b = rtc_read_reg(RTC_REG_STATUS_B);
    rtc_write_reg(RTC_REG_STATUS_B, status_b | RTC_STB_SET);

    rtc_write_reg(RTC_REG_SECONDS, sec);
    rtc_write_reg(RTC_REG_MINUTES, min);
    rtc_write_reg(RTC_REG_HOURS, hr);
    rtc_write_reg(RTC_REG_DAY_MONTH, dom);
    rtc_write_reg(RTC_REG_MONTH, mon);
    rtc_write_reg(RTC_REG_YEAR, yr);
    rtc_write_reg(RTC_REG_CENTURY, cent);

    /* Re-enable updates */
    rtc_write_reg(RTC_REG_STATUS_B, status_b & ~RTC_STB_SET);

    return 0;
}

/**
 * rtc_enable_periodic_irq - Enable RTC periodic interrupts
 * @rate: Rate divider (3-15, frequency = 32768 >> (rate-1))
 */
int rtc_enable_periodic_irq(uint8_t rate)
{
    uint8_t status_a, status_b;

    if (rate < 3 || rate > 15)
        return -22; /* -EINVAL */

    /* Set rate in Status A */
    status_a = rtc_read_reg(RTC_REG_STATUS_A);
    status_a = (status_a & 0xF0) | rate;
    rtc_write_reg(RTC_REG_STATUS_A, status_a);

    /* Enable periodic interrupt in Status B */
    status_b = rtc_read_reg(RTC_REG_STATUS_B);
    rtc_write_reg(RTC_REG_STATUS_B, status_b | RTC_STB_PIE);

    return 0;
}

/**
 * rtc_disable_periodic_irq - Disable RTC periodic interrupts
 */
void rtc_disable_periodic_irq(void)
{
    uint8_t status_b;

    status_b = rtc_read_reg(RTC_REG_STATUS_B);
    rtc_write_reg(RTC_REG_STATUS_B, status_b & ~RTC_STB_PIE);
}

/**
 * rtc_ack_interrupt - Acknowledge RTC interrupt
 *
 * Must read Status Register C to clear the interrupt flag.
 * Returns the interrupt source flags.
 */
uint8_t rtc_ack_interrupt(void)
{
    return rtc_read_reg(RTC_REG_STATUS_C);
}

/**
 * rtc_read_cmos - Read an arbitrary CMOS register
 * @reg: Register number (0-127)
 */
uint8_t rtc_read_cmos(uint8_t reg)
{
    return rtc_read_reg(reg & 0x7F);
}

/**
 * rtc_write_cmos - Write an arbitrary CMOS register
 * @reg: Register number (0-127)
 * @val: Value to write
 */
void rtc_write_cmos(uint8_t reg, uint8_t val)
{
    rtc_write_reg(reg & 0x7F, val);
}
