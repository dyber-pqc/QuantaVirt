/* ===========================================================================
 * QuantaVirt Hypervisor - 8250/16550 UART Emulation
 * File: devices/serial/uart_8250.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * NS16550A UART emulation for PC serial ports.
 *
 * Features:
 *   - Full 16550A register set
 *   - 16-byte TX/RX FIFOs
 *   - Modem control signals
 *   - Baud rate divisor
 *   - Interrupt generation
 *   - Break detection
 *   - Multiple backend support (pty, file, socket)
 * ===========================================================================
 */

#include <quantavirt/debug.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/types.h>

/* ===========================================================================
 * Register Definitions
 * ===========================================================================
 */

/* Register offsets (DLAB = 0) */
#define UART_RBR 0x00 /* Receive Buffer Register (read) */
#define UART_THR 0x00 /* Transmit Holding Register (write) */
#define UART_IER 0x01 /* Interrupt Enable Register */
#define UART_IIR 0x02 /* Interrupt Identification Register (read) */
#define UART_FCR 0x02 /* FIFO Control Register (write) */
#define UART_LCR 0x03 /* Line Control Register */
#define UART_MCR 0x04 /* Modem Control Register */
#define UART_LSR 0x05 /* Line Status Register */
#define UART_MSR 0x06 /* Modem Status Register */
#define UART_SCR 0x07 /* Scratch Register */

/* Register offsets (DLAB = 1) */
#define UART_DLL 0x00 /* Divisor Latch Low */
#define UART_DLM 0x01 /* Divisor Latch High */

/* IER - Interrupt Enable Register */
#define UART_IER_RDI (1 << 0)  /* Received Data Available */
#define UART_IER_THRI (1 << 1) /* Transmitter Holding Register Empty */
#define UART_IER_RLSI (1 << 2) /* Receiver Line Status */
#define UART_IER_MSI (1 << 3)  /* Modem Status */

/* IIR - Interrupt Identification Register */
#define UART_IIR_NO_INT 0x01  /* No interrupt pending */
#define UART_IIR_ID_MASK 0x0E /* Interrupt ID mask */
#define UART_IIR_MSI 0x00     /* Modem status */
#define UART_IIR_THRI 0x02    /* Transmitter holding register empty */
#define UART_IIR_RDI 0x04     /* Received data available */
#define UART_IIR_RLSI 0x06    /* Receiver line status */
#define UART_IIR_CTI 0x0C     /* Character timeout */
#define UART_IIR_FIFO_EN 0xC0 /* FIFOs enabled */

/* FCR - FIFO Control Register */
#define UART_FCR_ENABLE (1 << 0) /* FIFO Enable */
#define UART_FCR_RXRST (1 << 1)  /* Receiver FIFO Reset */
#define UART_FCR_TXRST (1 << 2)  /* Transmitter FIFO Reset */
#define UART_FCR_DMA (1 << 3)    /* DMA Mode Select */
#define UART_FCR_TRIG_MASK 0xC0  /* Receiver trigger level mask */
#define UART_FCR_TRIG_1 0x00     /* Trigger at 1 byte */
#define UART_FCR_TRIG_4 0x40     /* Trigger at 4 bytes */
#define UART_FCR_TRIG_8 0x80     /* Trigger at 8 bytes */
#define UART_FCR_TRIG_14 0xC0    /* Trigger at 14 bytes */

/* LCR - Line Control Register */
#define UART_LCR_WLS_MASK 0x03 /* Word Length Select */
#define UART_LCR_WLS_5 0x00    /* 5 bits */
#define UART_LCR_WLS_6 0x01    /* 6 bits */
#define UART_LCR_WLS_7 0x02    /* 7 bits */
#define UART_LCR_WLS_8 0x03    /* 8 bits */
#define UART_LCR_STB (1 << 2)  /* Stop Bits (0=1, 1=1.5/2) */
#define UART_LCR_PEN (1 << 3)  /* Parity Enable */
#define UART_LCR_EPS (1 << 4)  /* Even Parity Select */
#define UART_LCR_STKP (1 << 5) /* Stick Parity */
#define UART_LCR_BRK (1 << 6)  /* Break Control */
#define UART_LCR_DLAB (1 << 7) /* Divisor Latch Access Bit */

/* MCR - Modem Control Register */
#define UART_MCR_DTR (1 << 0)  /* Data Terminal Ready */
#define UART_MCR_RTS (1 << 1)  /* Request To Send */
#define UART_MCR_OUT1 (1 << 2) /* Out 1 */
#define UART_MCR_OUT2 (1 << 3) /* Out 2 (interrupt enable) */
#define UART_MCR_LOOP (1 << 4) /* Loopback Mode */

/* LSR - Line Status Register */
#define UART_LSR_DR (1 << 0)       /* Data Ready */
#define UART_LSR_OE (1 << 1)       /* Overrun Error */
#define UART_LSR_PE (1 << 2)       /* Parity Error */
#define UART_LSR_FE (1 << 3)       /* Framing Error */
#define UART_LSR_BI (1 << 4)       /* Break Interrupt */
#define UART_LSR_THRE (1 << 5)     /* Transmitter Holding Register Empty */
#define UART_LSR_TEMT (1 << 6)     /* Transmitter Empty */
#define UART_LSR_FIFO_ERR (1 << 7) /* Error in Receiver FIFO */

/* MSR - Modem Status Register */
#define UART_MSR_DCTS (1 << 0) /* Delta Clear To Send */
#define UART_MSR_DDSR (1 << 1) /* Delta Data Set Ready */
#define UART_MSR_TERI (1 << 2) /* Trailing Edge Ring Indicator */
#define UART_MSR_DDCD (1 << 3) /* Delta Data Carrier Detect */
#define UART_MSR_CTS (1 << 4)  /* Clear To Send */
#define UART_MSR_DSR (1 << 5)  /* Data Set Ready */
#define UART_MSR_RI (1 << 6)   /* Ring Indicator */
#define UART_MSR_DCD (1 << 7)  /* Data Carrier Detect */

/* FIFO size */
#define UART_FIFO_SIZE 16

/* Standard I/O ports */
#define COM1_BASE 0x3F8
#define COM2_BASE 0x2F8
#define COM3_BASE 0x3E8
#define COM4_BASE 0x2E8

/* Standard IRQs */
#define COM1_IRQ 4
#define COM2_IRQ 3
#define COM3_IRQ 4
#define COM4_IRQ 3

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* FIFO structure */
typedef struct uart_fifo {
    uint8_t data[UART_FIFO_SIZE];
    int head;
    int tail;
    int count;
} uart_fifo_t;

/* Character backend operations */
typedef struct uart_backend_ops {
    int (*write)(void *opaque, const uint8_t *buf, size_t len);
    int (*read)(void *opaque, uint8_t *buf, size_t len);
    int (*poll)(void *opaque);
    void (*set_break)(void *opaque, bool enable);
    void (*set_params)(void *opaque, int baud, int bits, char parity, int stop);
} uart_backend_ops_t;

/* UART state */
typedef struct uart_8250_state {
    /* Registers */
    uint8_t ier; /* Interrupt Enable */
    uint8_t iir; /* Interrupt Identification */
    uint8_t fcr; /* FIFO Control */
    uint8_t lcr; /* Line Control */
    uint8_t mcr; /* Modem Control */
    uint8_t lsr; /* Line Status */
    uint8_t msr; /* Modem Status */
    uint8_t scr; /* Scratch */

    /* Divisor latch */
    uint16_t divisor;

    /* FIFOs */
    uart_fifo_t rx_fifo;
    uart_fifo_t tx_fifo;
    bool fifo_enabled;
    int rx_trigger;

    /* Interrupt state */
    bool thr_pending; /* THR empty interrupt pending */
    void (*irq_cb)(void *opaque, int level);
    void *irq_opaque;
    int irq_num;

    /* Character backend */
    uart_backend_ops_t *backend_ops;
    void *backend_opaque;

    /* I/O port base */
    uint16_t iobase;

    /* Statistics */
    uint64_t tx_bytes;
    uint64_t rx_bytes;

} uart_8250_state_t;

/* ===========================================================================
 * FIFO Operations
 * ===========================================================================
 */

static void fifo_init(uart_fifo_t *fifo) {
    fifo->head = 0;
    fifo->tail = 0;
    fifo->count = 0;
}

static bool fifo_is_empty(uart_fifo_t *fifo) { return fifo->count == 0; }

static bool fifo_is_full(uart_fifo_t *fifo) {
    return fifo->count >= UART_FIFO_SIZE;
}

static int fifo_put(uart_fifo_t *fifo, uint8_t data) {
    if (fifo_is_full(fifo))
        return -1;

    fifo->data[fifo->tail] = data;
    fifo->tail = (fifo->tail + 1) % UART_FIFO_SIZE;
    fifo->count++;

    return 0;
}

static int fifo_get(uart_fifo_t *fifo, uint8_t *data) {
    if (fifo_is_empty(fifo))
        return -1;

    *data = fifo->data[fifo->head];
    fifo->head = (fifo->head + 1) % UART_FIFO_SIZE;
    fifo->count--;

    return 0;
}

/* ===========================================================================
 * Interrupt Handling
 * ===========================================================================
 */

static void uart_update_irq(uart_8250_state_t *s) {
    uint8_t iir = UART_IIR_NO_INT;

    /* Priority: Line Status > RX Data > TX Empty > Modem Status */

    /* Line status interrupt */
    if ((s->ier & UART_IER_RLSI) &&
        (s->lsr & (UART_LSR_OE | UART_LSR_PE | UART_LSR_FE | UART_LSR_BI))) {
        iir = UART_IIR_RLSI;
    }
    /* Received data available / Character timeout */
    else if ((s->ier & UART_IER_RDI) && (s->lsr & UART_LSR_DR)) {
        if (s->fifo_enabled && s->rx_fifo.count >= s->rx_trigger) {
            iir = UART_IIR_RDI;
        } else if (!s->fifo_enabled && s->rx_fifo.count > 0) {
            iir = UART_IIR_RDI;
        } else if (s->fifo_enabled && s->rx_fifo.count > 0) {
            iir = UART_IIR_CTI; /* Character timeout */
        }
    }
    /* Transmitter holding register empty */
    else if ((s->ier & UART_IER_THRI) && s->thr_pending) {
        iir = UART_IIR_THRI;
    }
    /* Modem status */
    else if ((s->ier & UART_IER_MSI) &&
             (s->msr & (UART_MSR_DCTS | UART_MSR_DDSR | UART_MSR_TERI |
                        UART_MSR_DDCD))) {
        iir = UART_IIR_MSI;
    }

    /* Add FIFO enabled bits if FIFOs are on */
    if (s->fifo_enabled) {
        iir |= UART_IIR_FIFO_EN;
    }

    s->iir = iir;

    /* Assert/deassert IRQ */
    if (s->irq_cb) {
        int level = (iir & UART_IIR_NO_INT) ? 0 : 1;
        /* OUT2 must be set for interrupt to be delivered */
        if (!(s->mcr & UART_MCR_OUT2))
            level = 0;
        s->irq_cb(s->irq_opaque, level);
    }
}

/* ===========================================================================
 * Receive Path
 * ===========================================================================
 */

static void uart_receive_char(uart_8250_state_t *s, uint8_t ch) {
    if (s->fifo_enabled) {
        if (fifo_is_full(&s->rx_fifo)) {
            s->lsr |= UART_LSR_OE; /* Overrun error */
        } else {
            fifo_put(&s->rx_fifo, ch);
        }
    } else {
        if (s->lsr & UART_LSR_DR) {
            s->lsr |= UART_LSR_OE; /* Overrun error */
        }
        fifo_init(&s->rx_fifo);
        fifo_put(&s->rx_fifo, ch);
    }

    s->lsr |= UART_LSR_DR;
    s->rx_bytes++;

    uart_update_irq(s);
}

/* Called when backend has data available */
void uart_8250_can_receive(uart_8250_state_t *s) {
    if (!s->backend_ops || !s->backend_ops->read)
        return;

    /* Read available data from backend */
    uint8_t buf[UART_FIFO_SIZE];
    int space = s->fifo_enabled ? (UART_FIFO_SIZE - s->rx_fifo.count) : 1;

    if (space > 0) {
        int n = s->backend_ops->read(s->backend_opaque, buf, space);
        for (int i = 0; i < n; i++) {
            uart_receive_char(s, buf[i]);
        }
    }
}

/* ===========================================================================
 * Transmit Path
 * ===========================================================================
 */

static void uart_transmit(uart_8250_state_t *s) {
    if (!s->backend_ops || !s->backend_ops->write) {
        /* No backend - just discard */
        fifo_init(&s->tx_fifo);
        s->lsr |= UART_LSR_THRE | UART_LSR_TEMT;
        s->thr_pending = true;
        uart_update_irq(s);
        return;
    }

    /* Transmit FIFO contents */
    while (!fifo_is_empty(&s->tx_fifo)) {
        uint8_t ch;
        fifo_get(&s->tx_fifo, &ch);

        /* Handle loopback mode */
        if (s->mcr & UART_MCR_LOOP) {
            uart_receive_char(s, ch);
        } else {
            s->backend_ops->write(s->backend_opaque, &ch, 1);
        }

        s->tx_bytes++;
    }

    /* Update status */
    s->lsr |= UART_LSR_THRE | UART_LSR_TEMT;
    s->thr_pending = true;

    uart_update_irq(s);
}

/* ===========================================================================
 * Register Access
 * ===========================================================================
 */

static uint8_t uart_read(uart_8250_state_t *s, uint32_t offset) {
    uint8_t val = 0;

    offset &= 0x07;

    /* Check DLAB for divisor access */
    if ((s->lcr & UART_LCR_DLAB) && offset < 2) {
        if (offset == UART_DLL) {
            val = s->divisor & 0xFF;
        } else {
            val = (s->divisor >> 8) & 0xFF;
        }
        return val;
    }

    switch (offset) {
    case UART_RBR: /* Receive Buffer */
        if (s->rx_fifo.count > 0) {
            fifo_get(&s->rx_fifo, &val);
            if (s->rx_fifo.count == 0) {
                s->lsr &= ~UART_LSR_DR;
            }
        }
        uart_update_irq(s);
        break;

    case UART_IER: /* Interrupt Enable */
        val = s->ier;
        break;

    case UART_IIR: /* Interrupt Identification */
        val = s->iir;
        /* Reading IIR clears THR interrupt */
        if ((val & UART_IIR_ID_MASK) == UART_IIR_THRI) {
            s->thr_pending = false;
            uart_update_irq(s);
        }
        break;

    case UART_LCR: /* Line Control */
        val = s->lcr;
        break;

    case UART_MCR: /* Modem Control */
        val = s->mcr;
        break;

    case UART_LSR: /* Line Status */
        val = s->lsr;
        /* Clear error bits on read */
        s->lsr &= ~(UART_LSR_OE | UART_LSR_PE | UART_LSR_FE | UART_LSR_BI |
                    UART_LSR_FIFO_ERR);
        uart_update_irq(s);
        break;

    case UART_MSR: /* Modem Status */
        val = s->msr;
        /* Clear delta bits on read */
        s->msr &=
            ~(UART_MSR_DCTS | UART_MSR_DDSR | UART_MSR_TERI | UART_MSR_DDCD);
        uart_update_irq(s);
        break;

    case UART_SCR: /* Scratch */
        val = s->scr;
        break;
    }

    return val;
}

static void uart_write(uart_8250_state_t *s, uint32_t offset, uint8_t val) {
    offset &= 0x07;

    /* Check DLAB for divisor access */
    if ((s->lcr & UART_LCR_DLAB) && offset < 2) {
        if (offset == UART_DLL) {
            s->divisor = (s->divisor & 0xFF00) | val;
        } else {
            s->divisor = (s->divisor & 0x00FF) | (val << 8);
        }

        /* Update backend baud rate */
        if (s->divisor > 0 && s->backend_ops && s->backend_ops->set_params) {
            int baud = 115200 / s->divisor;
            int bits = 5 + (s->lcr & UART_LCR_WLS_MASK);
            char parity = 'N';
            if (s->lcr & UART_LCR_PEN) {
                parity = (s->lcr & UART_LCR_EPS) ? 'E' : 'O';
            }
            int stop = (s->lcr & UART_LCR_STB) ? 2 : 1;
            s->backend_ops->set_params(s->backend_opaque, baud, bits, parity,
                                       stop);
        }
        return;
    }

    switch (offset) {
    case UART_THR: /* Transmit Holding */
        if (s->fifo_enabled) {
            if (!fifo_is_full(&s->tx_fifo)) {
                fifo_put(&s->tx_fifo, val);
            }
        } else {
            fifo_init(&s->tx_fifo);
            fifo_put(&s->tx_fifo, val);
        }
        s->lsr &= ~(UART_LSR_THRE | UART_LSR_TEMT);
        s->thr_pending = false;
        uart_transmit(s);
        break;

    case UART_IER: /* Interrupt Enable */
        s->ier = val & 0x0F;
        /* Enabling THRI when THR is empty triggers interrupt */
        if ((val & UART_IER_THRI) && (s->lsr & UART_LSR_THRE)) {
            s->thr_pending = true;
        }
        uart_update_irq(s);
        break;

    case UART_FCR: /* FIFO Control */
        s->fcr = val;
        s->fifo_enabled = (val & UART_FCR_ENABLE) != 0;

        if (val & UART_FCR_RXRST) {
            fifo_init(&s->rx_fifo);
            s->lsr &= ~UART_LSR_DR;
        }
        if (val & UART_FCR_TXRST) {
            fifo_init(&s->tx_fifo);
            s->lsr |= UART_LSR_THRE | UART_LSR_TEMT;
        }

        /* Set RX trigger level */
        switch (val & UART_FCR_TRIG_MASK) {
        case UART_FCR_TRIG_1:
            s->rx_trigger = 1;
            break;
        case UART_FCR_TRIG_4:
            s->rx_trigger = 4;
            break;
        case UART_FCR_TRIG_8:
            s->rx_trigger = 8;
            break;
        case UART_FCR_TRIG_14:
            s->rx_trigger = 14;
            break;
        }

        uart_update_irq(s);
        break;

    case UART_LCR: /* Line Control */
        s->lcr = val;

        /* Handle break */
        if (s->backend_ops && s->backend_ops->set_break) {
            s->backend_ops->set_break(s->backend_opaque,
                                      (val & UART_LCR_BRK) != 0);
        }
        break;

    case UART_MCR: /* Modem Control */
        s->mcr = val & 0x1F;

        /* Loopback affects MSR */
        if (val & UART_MCR_LOOP) {
            uint8_t msr = 0;
            if (val & UART_MCR_DTR)
                msr |= UART_MSR_DSR | UART_MSR_DDSR;
            if (val & UART_MCR_RTS)
                msr |= UART_MSR_CTS | UART_MSR_DCTS;
            if (val & UART_MCR_OUT1)
                msr |= UART_MSR_RI | UART_MSR_TERI;
            if (val & UART_MCR_OUT2)
                msr |= UART_MSR_DCD | UART_MSR_DDCD;
            s->msr = msr;
        }

        uart_update_irq(s);
        break;

    case UART_LSR: /* Line Status - read only */
        break;

    case UART_MSR: /* Modem Status - read only */
        break;

    case UART_SCR: /* Scratch */
        s->scr = val;
        break;
    }
}

/* ===========================================================================
 * I/O Port Handlers
 * ===========================================================================
 */

uint8_t uart_8250_pio_read(void *opaque, uint16_t port) {
    uart_8250_state_t *s = opaque;
    return uart_read(s, port - s->iobase);
}

void uart_8250_pio_write(void *opaque, uint16_t port, uint8_t val) {
    uart_8250_state_t *s = opaque;
    uart_write(s, port - s->iobase, val);
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

uart_8250_state_t *uart_8250_create(uint16_t iobase, int irq) {
    uart_8250_state_t *s;

    s = kzalloc(sizeof(uart_8250_state_t), GFP_KERNEL);
    if (!s)
        return NULL;

    s->iobase = iobase;
    s->irq_num = irq;

    /* Initialize registers */
    s->lsr = UART_LSR_THRE | UART_LSR_TEMT;
    s->msr = UART_MSR_CTS | UART_MSR_DSR | UART_MSR_DCD;
    s->iir = UART_IIR_NO_INT;
    s->divisor = 12; /* 9600 baud default */
    s->rx_trigger = 1;

    fifo_init(&s->rx_fifo);
    fifo_init(&s->tx_fifo);

    pr_info("uart: Created 16550A at 0x%04x IRQ %d\n", iobase, irq);

    return s;
}

void uart_8250_destroy(uart_8250_state_t *s) {
    if (!s)
        return;

    pr_info("uart: Destroyed (tx=%llu rx=%llu)\n", s->tx_bytes, s->rx_bytes);
    kfree(s);
}

void uart_8250_reset(uart_8250_state_t *s) {
    if (!s)
        return;

    s->ier = 0;
    s->iir = UART_IIR_NO_INT;
    s->fcr = 0;
    s->lcr = 0;
    s->mcr = 0;
    s->lsr = UART_LSR_THRE | UART_LSR_TEMT;
    s->msr = UART_MSR_CTS | UART_MSR_DSR | UART_MSR_DCD;
    s->scr = 0;
    s->divisor = 12;
    s->fifo_enabled = false;
    s->thr_pending = false;

    fifo_init(&s->rx_fifo);
    fifo_init(&s->tx_fifo);
}

void uart_8250_set_irq_callback(uart_8250_state_t *s, void (*cb)(void *, int),
                                void *opaque) {
    s->irq_cb = cb;
    s->irq_opaque = opaque;
}

void uart_8250_set_backend(uart_8250_state_t *s, uart_backend_ops_t *ops,
                           void *opaque) {
    s->backend_ops = ops;
    s->backend_opaque = opaque;
}

/* Modem status update from backend */
void uart_8250_set_modem_status(uart_8250_state_t *s, bool cts, bool dsr,
                                bool ri, bool dcd) {
    uint8_t old_msr = s->msr & 0xF0;
    uint8_t new_msr = 0;

    if (cts)
        new_msr |= UART_MSR_CTS;
    if (dsr)
        new_msr |= UART_MSR_DSR;
    if (ri)
        new_msr |= UART_MSR_RI;
    if (dcd)
        new_msr |= UART_MSR_DCD;

    /* Set delta bits */
    if ((new_msr ^ old_msr) & UART_MSR_CTS)
        new_msr |= UART_MSR_DCTS;
    if ((new_msr ^ old_msr) & UART_MSR_DSR)
        new_msr |= UART_MSR_DDSR;
    if (!(old_msr & UART_MSR_RI) && (new_msr & UART_MSR_RI))
        new_msr |= UART_MSR_TERI;
    if ((new_msr ^ old_msr) & UART_MSR_DCD)
        new_msr |= UART_MSR_DDCD;

    s->msr = new_msr;
    uart_update_irq(s);
}

/* Break received from backend */
void uart_8250_receive_break(uart_8250_state_t *s) {
    s->lsr |= UART_LSR_BI;
    uart_receive_char(s, 0);
}

/* Poll for available data */
void uart_8250_poll(uart_8250_state_t *s) {
    if (s->backend_ops && s->backend_ops->poll) {
        if (s->backend_ops->poll(s->backend_opaque)) {
            uart_8250_can_receive(s);
        }
    }
}

/* Get I/O base address */
uint16_t uart_8250_get_iobase(uart_8250_state_t *s) { return s->iobase; }

/* Get IRQ number */
int uart_8250_get_irq(uart_8250_state_t *s) { return s->irq_num; }