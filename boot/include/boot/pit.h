/* ===========================================================================
 * QuantaVirt Hypervisor - Programmable Interval Timer (PIT)
 * File: boot/include/boot/pit.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Intel 8253/8254 Programmable Interval Timer driver.
 * Provides periodic timer interrupts for the hypervisor.
 *
 * The PIT has 3 channels:
 *   Channel 0: Connected to IRQ0 (used for system timer)
 *   Channel 1: Originally for DRAM refresh (not used on modern systems)
 *   Channel 2: Connected to PC speaker
 *
 * The PIT has a base frequency of 1.193182 MHz (derived from a 14.31818 MHz
 * oscillator divided by 12).
 * ===========================================================================
 */

#ifndef QUANTAVIRT_BOOT_PIT_H
#define QUANTAVIRT_BOOT_PIT_H

#include <boot/types.h>

/* ===========================================================================
 * PIT Constants
 * ===========================================================================
 */

/* PIT I/O ports */
#define PIT_CHANNEL0_DATA   0x40    /* Channel 0 data port (read/write) */
#define PIT_CHANNEL1_DATA   0x41    /* Channel 1 data port (read/write) */
#define PIT_CHANNEL2_DATA   0x42    /* Channel 2 data port (read/write) */
#define PIT_COMMAND         0x43    /* Mode/Command register (write only) */

/* PIT base frequency in Hz */
#define PIT_BASE_FREQUENCY  1193182

/* Command register bits */

/* Channel select (bits 6-7) */
#define PIT_CMD_CHANNEL0    (0 << 6)    /* Select channel 0 */
#define PIT_CMD_CHANNEL1    (1 << 6)    /* Select channel 1 */
#define PIT_CMD_CHANNEL2    (2 << 6)    /* Select channel 2 */
#define PIT_CMD_READBACK    (3 << 6)    /* Read-back command (8254 only) */

/* Access mode (bits 4-5) */
#define PIT_CMD_LATCH       (0 << 4)    /* Latch count value command */
#define PIT_CMD_LOBYTE      (1 << 4)    /* Access low byte only */
#define PIT_CMD_HIBYTE      (2 << 4)    /* Access high byte only */
#define PIT_CMD_LOHI        (3 << 4)    /* Access low byte then high byte */

/* Operating mode (bits 1-3) */
#define PIT_CMD_MODE0       (0 << 1)    /* Mode 0: Interrupt on terminal count */
#define PIT_CMD_MODE1       (1 << 1)    /* Mode 1: Hardware retriggerable one-shot */
#define PIT_CMD_MODE2       (2 << 1)    /* Mode 2: Rate generator */
#define PIT_CMD_MODE3       (3 << 1)    /* Mode 3: Square wave generator */
#define PIT_CMD_MODE4       (4 << 1)    /* Mode 4: Software triggered strobe */
#define PIT_CMD_MODE5       (5 << 1)    /* Mode 5: Hardware triggered strobe */

/* BCD/Binary mode (bit 0) */
#define PIT_CMD_BINARY      (0 << 0)    /* 16-bit binary counter */
#define PIT_CMD_BCD         (1 << 0)    /* 4-digit BCD counter */

/* Common frequencies */
#define PIT_FREQ_100HZ      100         /* 10ms intervals */
#define PIT_FREQ_1000HZ     1000        /* 1ms intervals */
#define PIT_FREQ_18HZ       18          /* ~55ms intervals (default BIOS) */

/* Calculate divisor for a given frequency */
#define PIT_DIVISOR(freq)   ((PIT_BASE_FREQUENCY + (freq)/2) / (freq))

/* ===========================================================================
 * PIT Functions
 * ===========================================================================
 */

/**
 * Initialize the PIT
 * Sets up Channel 0 to generate periodic interrupts at the specified frequency.
 * 
 * @param frequency     Desired interrupt frequency in Hz (e.g., 100 for 100Hz)
 * @return              0 on success, negative error code on failure
 */
int pit_init(uint32_t frequency);

/**
 * Set PIT frequency
 * Changes the interrupt rate of Channel 0.
 * 
 * @param frequency     Desired interrupt frequency in Hz
 * @return              Actual frequency achieved (may differ due to divisor rounding)
 */
uint32_t pit_set_frequency(uint32_t frequency);

/**
 * Get current PIT frequency
 * 
 * @return              Current interrupt frequency in Hz
 */
uint32_t pit_get_frequency(void);

/**
 * Get total tick count since PIT initialization
 * Note: This wraps around after ~49 days at 1000Hz.
 * 
 * @return              Total number of timer ticks
 */
uint64_t pit_get_ticks(void);

/**
 * Get elapsed time in milliseconds since PIT initialization
 * 
 * @return              Elapsed time in milliseconds
 */
uint64_t pit_get_time_ms(void);

/**
 * Get elapsed time in microseconds since PIT initialization
 * Note: Limited precision based on PIT frequency.
 * 
 * @return              Elapsed time in microseconds
 */
uint64_t pit_get_time_us(void);

/**
 * Busy-wait for specified number of milliseconds
 * Uses PIT ticks for timing. Interrupts must be enabled.
 * 
 * @param ms            Number of milliseconds to wait
 */
void pit_wait_ms(uint32_t ms);

/**
 * Busy-wait for specified number of ticks
 * 
 * @param ticks         Number of PIT ticks to wait
 */
void pit_wait_ticks(uint32_t ticks);

/**
 * Disable the PIT
 * Stops Channel 0 from generating interrupts.
 */
void pit_disable(void);

/**
 * Read the current count value from Channel 0
 * This is the current position in the countdown.
 * 
 * @return              Current count value (0-65535)
 */
uint16_t pit_read_count(void);

/**
 * PIT interrupt handler
 * Called from the IRQ0 handler. Updates tick count and handles callbacks.
 * 
 * This is typically called from the interrupt handler registered with
 * idt_register_handler() for IRQ0 (vector 32).
 */
void pit_irq_handler(void);

/**
 * Register a callback to be called on each PIT tick
 * 
 * @param callback      Function to call on each tick (NULL to disable)
 */
typedef void (*pit_callback_t)(uint64_t ticks);
void pit_register_callback(pit_callback_t callback);

/**
 * Dump PIT status information
 */
void pit_dump_status(void);

/* ===========================================================================
 * PC Speaker Functions (using Channel 2)
 * ===========================================================================
 */

/**
 * Play a tone on the PC speaker
 * 
 * @param frequency     Tone frequency in Hz
 */
void pit_speaker_on(uint32_t frequency);

/**
 * Turn off the PC speaker
 */
void pit_speaker_off(void);

/**
 * Play a beep on the PC speaker
 * 
 * @param frequency     Tone frequency in Hz
 * @param duration_ms   Duration in milliseconds
 */
void pit_beep(uint32_t frequency, uint32_t duration_ms);

#endif /* QUANTAVIRT_BOOT_PIT_H */
