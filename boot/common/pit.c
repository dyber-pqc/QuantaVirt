/* ===========================================================================
 * QuantaVirt Hypervisor - Programmable Interval Timer (PIT) Driver
 * File: boot/common/pit.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Intel 8253/8254 Programmable Interval Timer driver implementation.
 * Provides periodic timer interrupts for the hypervisor.
 * ===========================================================================
 */

#include <boot/pit.h>
#include <boot/idt.h>
#include <boot/print.h>

/* ===========================================================================
 * Private Data
 * ===========================================================================
 */

/* Current PIT configuration */
static struct {
    uint32_t frequency;         /* Current interrupt frequency in Hz */
    uint16_t divisor;           /* Current divisor value */
    volatile uint64_t ticks;    /* Total tick count */
    bool initialized;           /* PIT is initialized */
    pit_callback_t callback;    /* User callback function */
} g_pit = {
    .frequency = 0,
    .divisor = 0,
    .ticks = 0,
    .initialized = false,
    .callback = NULL
};

/* ===========================================================================
 * PIT Interrupt Handler
 * ===========================================================================
 */

/**
 * Internal IRQ0 handler for PIT
 * Called from the interrupt stub via idt_register_handler()
 */
static void pit_interrupt_handler(interrupt_frame_t *frame)
{
    (void)frame;  /* Unused */
    
    /* Increment tick counter */
    g_pit.ticks++;
    
    /* Call user callback if registered */
    if (g_pit.callback) {
        g_pit.callback(g_pit.ticks);
    }
    
    /* Send End of Interrupt to PIC */
    pic_send_eoi(0);
}

/* ===========================================================================
 * PIT Public Functions
 * ===========================================================================
 */

/**
 * Initialize the PIT
 */
int pit_init(uint32_t frequency)
{
    kprintf("[PIT] Initializing Programmable Interval Timer...\n");
    
    /* Validate frequency */
    if (frequency == 0) {
        kprintf("[PIT] Error: Frequency cannot be 0\n");
        return -1;
    }
    
    /* Calculate divisor */
    uint32_t divisor = PIT_DIVISOR(frequency);
    
    /* Clamp divisor to valid range (1-65535) */
    if (divisor > 65535) {
        divisor = 65535;
        frequency = PIT_BASE_FREQUENCY / divisor;
        kprintf("[PIT] Warning: Frequency too low, clamped to %u Hz\n", frequency);
    }
    if (divisor < 1) {
        divisor = 1;
        frequency = PIT_BASE_FREQUENCY;
        kprintf("[PIT] Warning: Frequency too high, clamped to %u Hz\n", frequency);
    }
    
    /* Store configuration */
    g_pit.frequency = PIT_BASE_FREQUENCY / divisor;
    g_pit.divisor = (uint16_t)divisor;
    g_pit.ticks = 0;
    
    kprintf("[PIT] Requested frequency: %u Hz\n", frequency);
    kprintf("[PIT] Actual frequency:    %u Hz\n", g_pit.frequency);
    kprintf("[PIT] Divisor:             %u\n", g_pit.divisor);
    kprintf("[PIT] Tick interval:       %u us\n", 1000000 / g_pit.frequency);
    
    /* Register interrupt handler */
    idt_register_handler(IRQ0, pit_interrupt_handler);
    kprintf("[PIT] Registered IRQ0 handler (vector 32)\n");
    
    /* Configure PIT Channel 0 for rate generator mode (Mode 2)
     * Mode 2 generates periodic interrupts at the specified rate.
     * 
     * Command byte:
     *   Bits 7-6: Channel 0 (00)
     *   Bits 5-4: Access mode: lobyte/hibyte (11)
     *   Bits 3-1: Mode 2 - Rate generator (010)
     *   Bit 0: Binary mode (0)
     */
    uint8_t command = PIT_CMD_CHANNEL0 | PIT_CMD_LOHI | PIT_CMD_MODE2 | PIT_CMD_BINARY;
    
    /* Disable interrupts while configuring */
    uint64_t flags = interrupts_disable();
    
    /* Send command byte */
    outb(PIT_COMMAND, command);
    io_wait();
    
    /* Send divisor (low byte first, then high byte) */
    outb(PIT_CHANNEL0_DATA, (uint8_t)(g_pit.divisor & 0xFF));
    io_wait();
    outb(PIT_CHANNEL0_DATA, (uint8_t)((g_pit.divisor >> 8) & 0xFF));
    io_wait();
    
    /* Restore interrupt state */
    interrupts_restore(flags);
    
    /* Unmask IRQ0 in the PIC */
    pic_unmask_irq(0);
    kprintf("[PIT] IRQ0 unmasked in PIC\n");
    
    g_pit.initialized = true;
    kprintf("[PIT] Initialization complete\n");
    
    return 0;
}

/**
 * Set PIT frequency
 */
uint32_t pit_set_frequency(uint32_t frequency)
{
    if (frequency == 0) {
        return 0;
    }
    
    /* Calculate divisor */
    uint32_t divisor = PIT_DIVISOR(frequency);
    
    /* Clamp to valid range */
    if (divisor > 65535) divisor = 65535;
    if (divisor < 1) divisor = 1;
    
    /* Update configuration */
    g_pit.frequency = PIT_BASE_FREQUENCY / divisor;
    g_pit.divisor = (uint16_t)divisor;
    
    /* Disable interrupts while reconfiguring */
    uint64_t flags = interrupts_disable();
    
    /* Send new divisor */
    uint8_t command = PIT_CMD_CHANNEL0 | PIT_CMD_LOHI | PIT_CMD_MODE2 | PIT_CMD_BINARY;
    outb(PIT_COMMAND, command);
    io_wait();
    outb(PIT_CHANNEL0_DATA, (uint8_t)(g_pit.divisor & 0xFF));
    io_wait();
    outb(PIT_CHANNEL0_DATA, (uint8_t)((g_pit.divisor >> 8) & 0xFF));
    io_wait();
    
    interrupts_restore(flags);
    
    return g_pit.frequency;
}

/**
 * Get current PIT frequency
 */
uint32_t pit_get_frequency(void)
{
    return g_pit.frequency;
}

/**
 * Get total tick count
 */
uint64_t pit_get_ticks(void)
{
    return g_pit.ticks;
}

/**
 * Get elapsed time in milliseconds
 */
uint64_t pit_get_time_ms(void)
{
    if (g_pit.frequency == 0) {
        return 0;
    }
    return (g_pit.ticks * 1000) / g_pit.frequency;
}

/**
 * Get elapsed time in microseconds
 */
uint64_t pit_get_time_us(void)
{
    if (g_pit.frequency == 0) {
        return 0;
    }
    return (g_pit.ticks * 1000000) / g_pit.frequency;
}

/**
 * Busy-wait for specified milliseconds
 */
void pit_wait_ms(uint32_t ms)
{
    if (g_pit.frequency == 0 || ms == 0) {
        return;
    }
    
    uint64_t ticks_to_wait = ((uint64_t)ms * g_pit.frequency) / 1000;
    if (ticks_to_wait == 0) {
        ticks_to_wait = 1;
    }
    
    pit_wait_ticks((uint32_t)ticks_to_wait);
}

/**
 * Busy-wait for specified ticks
 */
void pit_wait_ticks(uint32_t ticks)
{
    uint64_t target = g_pit.ticks + ticks;
    
    while (g_pit.ticks < target) {
        __asm__ volatile("pause");
    }
}

/**
 * Disable the PIT
 */
void pit_disable(void)
{
    /* Mask IRQ0 */
    pic_mask_irq(0);
    
    /* Unregister handler */
    idt_unregister_handler(IRQ0);
    
    g_pit.initialized = false;
    kprintf("[PIT] Timer disabled\n");
}

/**
 * Read current count value
 */
uint16_t pit_read_count(void)
{
    uint16_t count;
    
    /* Disable interrupts to ensure atomic read */
    uint64_t flags = interrupts_disable();
    
    /* Send latch command for channel 0 */
    outb(PIT_COMMAND, PIT_CMD_CHANNEL0 | PIT_CMD_LATCH);
    io_wait();
    
    /* Read count (low byte, then high byte) */
    count = inb(PIT_CHANNEL0_DATA);
    count |= (uint16_t)inb(PIT_CHANNEL0_DATA) << 8;
    
    interrupts_restore(flags);
    
    return count;
}

/**
 * PIT IRQ handler (called from interrupt context)
 */
void pit_irq_handler(void)
{
    g_pit.ticks++;
    
    if (g_pit.callback) {
        g_pit.callback(g_pit.ticks);
    }
}

/**
 * Register tick callback
 */
void pit_register_callback(pit_callback_t callback)
{
    g_pit.callback = callback;
}

/**
 * Dump PIT status
 */
void pit_dump_status(void)
{
    kprintf("\n=== PIT Status ===\n");
    kprintf("Initialized:    %s\n", g_pit.initialized ? "Yes" : "No");
    kprintf("Frequency:      %u Hz\n", g_pit.frequency);
    kprintf("Divisor:        %u\n", g_pit.divisor);
    kprintf("Total ticks:    %llu\n", g_pit.ticks);
    kprintf("Uptime:         %llu ms\n", pit_get_time_ms());
    kprintf("Current count:  %u\n", pit_read_count());
    kprintf("Callback:       %s\n", g_pit.callback ? "Registered" : "None");
}

/* ===========================================================================
 * PC Speaker Functions
 * ===========================================================================
 */

/* PC Speaker control port */
#define PC_SPEAKER_PORT     0x61

/**
 * Turn on PC speaker with specified frequency
 */
void pit_speaker_on(uint32_t frequency)
{
    if (frequency == 0) {
        return;
    }
    
    /* Calculate divisor for channel 2 */
    uint32_t divisor = PIT_DIVISOR(frequency);
    if (divisor > 65535) divisor = 65535;
    if (divisor < 1) divisor = 1;
    
    /* Configure Channel 2 for square wave mode */
    uint8_t command = PIT_CMD_CHANNEL2 | PIT_CMD_LOHI | PIT_CMD_MODE3 | PIT_CMD_BINARY;
    outb(PIT_COMMAND, command);
    io_wait();
    
    /* Send divisor */
    outb(PIT_CHANNEL2_DATA, (uint8_t)(divisor & 0xFF));
    io_wait();
    outb(PIT_CHANNEL2_DATA, (uint8_t)((divisor >> 8) & 0xFF));
    io_wait();
    
    /* Enable speaker output
     * Port 0x61 bits:
     *   Bit 0: Gate signal for Channel 2
     *   Bit 1: Speaker data enable
     */
    uint8_t speaker = inb(PC_SPEAKER_PORT);
    speaker |= 0x03;  /* Enable gate and speaker */
    outb(PC_SPEAKER_PORT, speaker);
}

/**
 * Turn off PC speaker
 */
void pit_speaker_off(void)
{
    uint8_t speaker = inb(PC_SPEAKER_PORT);
    speaker &= ~0x03;  /* Disable gate and speaker */
    outb(PC_SPEAKER_PORT, speaker);
}

/**
 * Play a beep
 */
void pit_beep(uint32_t frequency, uint32_t duration_ms)
{
    pit_speaker_on(frequency);
    pit_wait_ms(duration_ms);
    pit_speaker_off();
}
