/* ===========================================================================
 * QuantaVirt Hypervisor - Guest 16550A UART Emulation
 * File: boot/common/guest_uart.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Emulates an 8250/16550A UART at I/O port 0x3F8 (COM1) for the guest.
 *
 * TX characters are forwarded to the host's kprintf output.
 * RX is not implemented (returns empty). This is sufficient for
 * Linux's serial console (console=ttyS0) and earlyprintk.
 *
 * Register layout (base + offset):
 *   0x00 (DLAB=0) RBR/THR  Receive/Transmit buffer
 *   0x01 (DLAB=0) IER      Interrupt Enable Register
 *   0x00 (DLAB=1) DLL      Divisor Latch Low
 *   0x01 (DLAB=1) DLM      Divisor Latch High
 *   0x02          IIR/FCR  Interrupt ID / FIFO Control
 *   0x03          LCR      Line Control Register
 *   0x04          MCR      Modem Control Register
 *   0x05          LSR      Line Status Register
 *   0x06          MSR      Modem Status Register
 *   0x07          SCR      Scratch Register
 * ===========================================================================
 */

#include <boot/types.h>
#include <boot/print.h>
#include <boot/string.h>

/* ===========================================================================
 * UART State
 * ===========================================================================
 */

/* LSR bits */
#define LSR_DR          0x01    /* Data Ready */
#define LSR_OE          0x02    /* Overrun Error */
#define LSR_PE          0x04    /* Parity Error */
#define LSR_FE          0x08    /* Framing Error */
#define LSR_BI          0x10    /* Break Indicator */
#define LSR_THRE        0x20    /* TX Holding Register Empty */
#define LSR_TEMT        0x40    /* TX Empty */

/* IIR bits */
#define IIR_NO_INT      0x01    /* No interrupt pending */
#define IIR_FIFO_EN     0xC0    /* FIFO enabled */

/* LCR bits */
#define LCR_DLAB        0x80    /* Divisor Latch Access Bit */

/* MCR bits */
#define MCR_LOOPBACK    0x10    /* Loopback mode */

/* IER bits */
#define IER_RDA         0x01    /* Received Data Available */
#define IER_THRE        0x02    /* TX Holding Register Empty */
#define IER_RLSI        0x04    /* Receiver Line Status */
#define IER_MSI         0x08    /* Modem Status */

/* IIR interrupt IDs (bits 3:1) */
#define IIR_THRE_ID     0x02    /* THR Empty (priority 3) */
#define IIR_RDA_ID      0x04    /* Received Data Available (priority 2) */

/* MSR bits */
#define MSR_CTS         0x10    /* Clear to Send */
#define MSR_DSR         0x20    /* Data Set Ready */
#define MSR_DCD         0x80    /* Carrier Detect */

/* COM1 uses IRQ 4 */
#define UART_IRQ        4

/* Guest PIC interface */
extern void guest_pic_raise_irq(int irq);
extern void guest_pic_lower_irq(int irq);

typedef struct {
    uint8_t ier;        /* Interrupt Enable Register */
    uint8_t iir;        /* Interrupt Identification Register */
    uint8_t fcr;        /* FIFO Control Register */
    uint8_t lcr;        /* Line Control Register */
    uint8_t mcr;        /* Modem Control Register */
    uint8_t lsr;        /* Line Status Register */
    uint8_t msr;        /* Modem Status Register */
    uint8_t scr;        /* Scratch Register */
    uint8_t dll;        /* Divisor Latch Low */
    uint8_t dlm;        /* Divisor Latch High */
    bool    initialized;
} guest_uart_state_t;

static guest_uart_state_t g_uart = {0};

/* Output buffer to collect characters and print as line */
#define UART_OUTBUF_SIZE 256
static char g_uart_outbuf[UART_OUTBUF_SIZE];
static int  g_uart_outbuf_pos = 0;

/* Full capture buffer for post-mortem analysis */
#define UART_CAPTURE_SIZE 32768
static char g_uart_capture[UART_CAPTURE_SIZE];
static int  g_uart_capture_pos = 0;

/* RX ring buffer — fed by host serial input, read by guest via RBR */
#define UART_RXBUF_SIZE 256
static uint8_t g_uart_rxbuf[UART_RXBUF_SIZE];
static volatile int g_uart_rxbuf_head = 0;
static volatile int g_uart_rxbuf_tail = 0;

static inline int uart_rxbuf_empty(void)
{
    return g_uart_rxbuf_head == g_uart_rxbuf_tail;
}

static inline int uart_rxbuf_get(void)
{
    if (uart_rxbuf_empty())
        return -1;
    uint8_t c = g_uart_rxbuf[g_uart_rxbuf_tail];
    g_uart_rxbuf_tail = (g_uart_rxbuf_tail + 1) % UART_RXBUF_SIZE;
    return c;
}

static inline void uart_rxbuf_put(uint8_t c)
{
    int next = (g_uart_rxbuf_head + 1) % UART_RXBUF_SIZE;
    if (next != g_uart_rxbuf_tail) {  /* Drop if full */
        g_uart_rxbuf[g_uart_rxbuf_head] = c;
        g_uart_rxbuf_head = next;
    }
}

/**
 * Update UART interrupt state.
 * Computes IIR from pending conditions and raises/lowers IRQ 4.
 * Called after THR write (THRE re-asserts) and IER write (conditions change).
 */
static void uart_update_irq(void)
{
    uint8_t fifo_bits = (g_uart.fcr & 0x01) ? IIR_FIFO_EN : 0;

    /* Check RDA: Received Data Available (higher priority than THRE) */
    if ((g_uart.ier & IER_RDA) && !uart_rxbuf_empty()) {
        g_uart.iir = fifo_bits | IIR_RDA_ID;
        guest_pic_raise_irq(UART_IRQ);
        return;
    }

    /* Check THRE: THR is always empty in our emulation */
    if ((g_uart.ier & IER_THRE) && (g_uart.lsr & LSR_THRE)) {
        g_uart.iir = fifo_bits | IIR_THRE_ID;  /* bit 0 = 0 = interrupt pending */
        guest_pic_raise_irq(UART_IRQ);
        return;
    }

    /* No interrupt pending */
    g_uart.iir = fifo_bits | IIR_NO_INT;
    guest_pic_lower_irq(UART_IRQ);
}

static void uart_flush_output(void)
{
    if (g_uart_outbuf_pos > 0) {
        g_uart_outbuf[g_uart_outbuf_pos] = '\0';
        kprintf("%s", g_uart_outbuf);
        g_uart_outbuf_pos = 0;
    }
}

static void uart_putchar(char c)
{
    /* Capture for post-mortem analysis */
    if (g_uart_capture_pos < UART_CAPTURE_SIZE - 1)
        g_uart_capture[g_uart_capture_pos++] = c;

    if (c == '\n' || g_uart_outbuf_pos >= UART_OUTBUF_SIZE - 1) {
        if (c == '\n')
            g_uart_outbuf[g_uart_outbuf_pos++] = '\n';
        uart_flush_output();
    } else {
        g_uart_outbuf[g_uart_outbuf_pos++] = c;
    }
}

/* ===========================================================================
 * PIO Read/Write Handlers (called via PIO dispatch)
 * ===========================================================================
 */

uint32_t guest_uart_read(void *opaque, uint16_t offset, int size)
{
    (void)opaque;
    (void)size;

    if (!g_uart.initialized) {
        /* Initialize to sane defaults */
        g_uart.lsr = LSR_THRE | LSR_TEMT;  /* TX always ready */
        g_uart.msr = MSR_CTS | MSR_DSR | MSR_DCD;
        g_uart.iir = IIR_NO_INT | IIR_FIFO_EN;
        g_uart.dll = 1;
        g_uart.initialized = true;
    }

    /* DLAB selects divisor latch registers on offset 0 and 1 */
    if (g_uart.lcr & LCR_DLAB) {
        switch (offset) {
        case 0: return g_uart.dll;
        case 1: return g_uart.dlm;
        }
    }

    switch (offset) {
    case 0: /* RBR - Receive Buffer Register */
        {
            int c = uart_rxbuf_get();
            if (c >= 0) {
                /* Update interrupt state after consuming data */
                uart_update_irq();
                return (uint32_t)(uint8_t)c;
            }
            return 0;
        }

    case 1: /* IER - Interrupt Enable Register */
        return g_uart.ier;

    case 2: /* IIR - Interrupt Identification Register */
        {
            uint8_t iir = g_uart.iir;
            /* Reading IIR with THRE pending clears THRE condition (16550 spec).
             * But since THR is always empty, we'll re-assert on next update. */
            if ((iir & 0x0E) == IIR_THRE_ID) {
                /* Temporarily clear — will re-assert when guest writes THR or
                 * on next uart_update_irq() call */
                uint8_t fifo_bits = (g_uart.fcr & 0x01) ? IIR_FIFO_EN : 0;
                g_uart.iir = fifo_bits | IIR_NO_INT;
                guest_pic_lower_irq(UART_IRQ);
            }
            return iir;
        }

    case 3: /* LCR - Line Control Register */
        return g_uart.lcr;

    case 4: /* MCR - Modem Control Register */
        return g_uart.mcr;

    case 5: /* LSR - Line Status Register */
        {
            uint8_t lsr = g_uart.lsr | LSR_THRE | LSR_TEMT;
            if (!uart_rxbuf_empty())
                lsr |= LSR_DR;  /* Data Ready */
            return lsr;
        }

    case 6: /* MSR - Modem Status Register */
        return g_uart.msr;

    case 7: /* SCR - Scratch Register */
        return g_uart.scr;

    default:
        return 0;
    }
}

void guest_uart_write(void *opaque, uint16_t offset, uint32_t val, int size)
{
    (void)opaque;
    (void)size;

    if (!g_uart.initialized) {
        g_uart.lsr = LSR_THRE | LSR_TEMT;
        g_uart.msr = MSR_CTS | MSR_DSR | MSR_DCD;
        g_uart.iir = IIR_NO_INT | IIR_FIFO_EN;
        g_uart.dll = 1;
        g_uart.initialized = true;
    }

    uint8_t v = (uint8_t)(val & 0xFF);

    /* DLAB selects divisor latch registers */
    if (g_uart.lcr & LCR_DLAB) {
        switch (offset) {
        case 0:
            g_uart.dll = v;
            return;
        case 1:
            g_uart.dlm = v;
            return;
        }
    }

    switch (offset) {
    case 0: /* THR - Transmit Holding Register */
        uart_putchar((char)v);
        /* THR processed instantly, re-assert THRE interrupt if enabled */
        uart_update_irq();
        break;

    case 1: /* IER - Interrupt Enable Register */
        g_uart.ier = v & 0x0F;
        /* Interrupt conditions may have changed */
        uart_update_irq();
        break;

    case 2: /* FCR - FIFO Control Register */
        g_uart.fcr = v;
        /* Update IIR to reflect FIFO state and interrupt conditions */
        uart_update_irq();
        break;

    case 3: /* LCR - Line Control Register */
        g_uart.lcr = v;
        break;

    case 4: /* MCR - Modem Control Register */
        g_uart.mcr = v;
        break;

    case 5: /* LSR - factory test, ignore writes */
        break;

    case 6: /* MSR - read only, ignore writes */
        break;

    case 7: /* SCR - Scratch Register */
        g_uart.scr = v;
        break;
    }
}

void guest_uart_reset(void)
{
    memset(&g_uart, 0, sizeof(g_uart));
    g_uart_outbuf_pos = 0;
    g_uart_capture_pos = 0;
    g_uart_rxbuf_head = 0;
    g_uart_rxbuf_tail = 0;
}

/**
 * Poll host serial port for input and enqueue into guest UART RX buffer.
 * Called from HLT exit handler when guest is idle.
 */
void guest_uart_rx_poll(void)
{
    /* Read all available bytes from host COM1 into guest RX buffer */
    while (serial_is_rx_ready(COM1_PORT)) {
        uint8_t c = (uint8_t)serial_getchar(COM1_PORT);
        uart_rxbuf_put(c);
    }

    /* If we got data and guest has RDA interrupts enabled, update IRQ */
    if (!uart_rxbuf_empty())
        uart_update_irq();
}

const char *guest_uart_get_capture(int *len)
{
    g_uart_capture[g_uart_capture_pos] = '\0';
    if (len) *len = g_uart_capture_pos;
    return g_uart_capture;
}
