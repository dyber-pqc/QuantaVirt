/* ===========================================================================
 * QuantaVirt Hypervisor - Device Subsystem Initialization
 * File: boot/common/device_init.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Initializes the device emulation framework (PIO dispatch, MMIO dispatch,
 * PCI bus, VirtIO console) and wires it to VM exit handlers.
 * ===========================================================================
 */

#include <boot/device_init.h>
#include <boot/guest_mem_window.h>
#include <boot/print.h>
#include <boot/types.h>
#include <boot/memory.h>
#include <quantavirt/pci.h>
#include <quantavirt/virtio.h>

/* ===========================================================================
 * External declarations for device framework functions
 * ===========================================================================
 */

/* PIO dispatch (devices/common/pio.c) */
extern int  pio_init(void);
extern void pio_shutdown(void);
extern int  pio_register_region(void *pio, uint16_t base, uint16_t size,
                uint32_t (*read)(void *opaque, uint16_t offset, int size),
                void (*write)(void *opaque, uint16_t offset, uint32_t val, int size),
                void *opaque, const char *name, int priority);

/* MMIO dispatch (devices/common/mmio.c) */
extern int  mmio_init(void);
extern void mmio_shutdown(void);

/* VirtIO PCI transport (devices/virtio/virtio_pci.c) — opaque type */
typedef struct virtio_pci virtio_pci_t;
extern virtio_pci_t *virtio_pci_create(virtio_device_t *vdev);
extern void virtio_pci_destroy(virtio_pci_t *pci);
extern void virtio_pci_set_bar_addr(virtio_pci_t *pci, int bar, uint64_t addr);
extern uint32_t virtio_pci_get_bar_size(virtio_pci_t *pci, int bar);
extern uint32_t virtio_pci_common_read(virtio_pci_t *pci, uint32_t offset, int size);
extern void virtio_pci_common_write(virtio_pci_t *pci, uint32_t offset, uint32_t val, int size);
extern uint8_t virtio_pci_isr_read(virtio_pci_t *pci);
extern void virtio_pci_notify_write(virtio_pci_t *pci, uint32_t offset, uint32_t val);
extern uint32_t virtio_pci_device_read(virtio_pci_t *pci, uint32_t offset, int size);
extern void virtio_pci_device_write(virtio_pci_t *pci, uint32_t offset, uint32_t val, int size);
extern void virtio_pci_set_irq_callback(virtio_pci_t *pci,
                void (*cb)(void *, int), void *opaque);

/* VirtIO console (devices/serial/virtio_console.c) — opaque type */
typedef struct virtio_console_state virtio_console_state_t;
typedef struct console_backend_ops {
    int  (*write)(void *opaque, const uint8_t *buf, size_t len);
    int  (*read)(void *opaque, uint8_t *buf, size_t len);
    int  (*poll)(void *opaque);
    void (*resize)(void *opaque, uint16_t cols, uint16_t rows);
} console_backend_ops_t;
extern virtio_console_state_t *virtio_console_create(int max_ports);
extern void virtio_console_destroy(virtio_console_state_t *s);

/* ===========================================================================
 * Debug Port (0xE9) Handler
 * ===========================================================================
 */

static uint32_t debug_port_read(void *opaque, uint16_t offset, int size)
{
    (void)opaque; (void)offset; (void)size;
    return 0xE9;
}

static void debug_port_write(void *opaque, uint16_t offset, uint32_t val, int size)
{
    (void)opaque; (void)offset; (void)size;
    kprintf("  [GUEST] '%c'\n", (char)(val & 0xFF));
}

/* ===========================================================================
 * IRQ Injection Request Port (0xE8) Handler
 * ===========================================================================
 * Guest writes a vector number to port 0xE8 to request the hypervisor
 * to inject that interrupt on the next VM entry.
 */

static volatile int g_pending_irq_vector = -1;

static uint32_t irq_inject_read(void *opaque, uint16_t offset, int size)
{
    (void)opaque; (void)offset; (void)size;
    return 0;
}

static void irq_inject_write(void *opaque, uint16_t offset, uint32_t val, int size)
{
    (void)opaque; (void)offset; (void)size;
    g_pending_irq_vector = (int)(val & 0xFF);
}

int device_get_pending_irq(void)
{
    int v = g_pending_irq_vector;
    g_pending_irq_vector = -1;
    return v;
}

/* ===========================================================================
 * Guest Device Emulation (boot/common/guest_*.c)
 * ===========================================================================
 */

/* Guest 16550A UART (COM1) */
extern uint32_t guest_uart_read(void *opaque, uint16_t offset, int size);
extern void guest_uart_write(void *opaque, uint16_t offset, uint32_t val, int size);

/* Guest 8259 PIC (master 0x20-0x21, slave 0xA0-0xA1) */
extern uint32_t guest_pic_master_read(void *opaque, uint16_t offset, int size);
extern void guest_pic_master_write(void *opaque, uint16_t offset, uint32_t val, int size);
extern uint32_t guest_pic_slave_read(void *opaque, uint16_t offset, int size);
extern void guest_pic_slave_write(void *opaque, uint16_t offset, uint32_t val, int size);

/* Guest 8254 PIT (0x40-0x43) */
extern uint32_t guest_pit_read(void *opaque, uint16_t offset, int size);
extern void guest_pit_write(void *opaque, uint16_t offset, uint32_t val, int size);

/* ===========================================================================
 * Standard ISA Port Stubs
 * ===========================================================================
 */

static uint32_t kbd_ctrl_read(void *opaque, uint16_t offset, int size)
{
    (void)opaque; (void)offset; (void)size;
    return 0x00;
}

static void kbd_ctrl_write(void *opaque, uint16_t offset, uint32_t val, int size)
{
    (void)opaque; (void)offset; (void)val; (void)size;
}

static uint32_t vga_status_read(void *opaque, uint16_t offset, int size)
{
    (void)opaque; (void)offset; (void)size;
    return 0x00;
}

static void vga_status_write(void *opaque, uint16_t offset, uint32_t val, int size)
{
    (void)opaque; (void)offset; (void)val; (void)size;
}

/* CMOS/RTC (0x70-0x71) */
static uint8_t g_cmos_index = 0;
static uint32_t cmos_read(void *opaque, uint16_t offset, int size)
{
    (void)opaque; (void)size;
    if (offset == 1) {
        /* CMOS data port — return reasonable defaults */
        switch (g_cmos_index) {
        case 0x0F: return 0x00;  /* Shutdown status: normal */
        case 0x10: return 0x00;  /* Floppy type: none */
        case 0x12: return 0x00;  /* HD type: none */
        case 0x15: return 0x80;  /* Base memory low (640KB) */
        case 0x16: return 0x02;  /* Base memory high */
        case 0x17: return 0x00;  /* Extended memory low */
        case 0x18: return 0xFC;  /* Extended memory high (64512 KB) */
        default:   return 0x00;
        }
    }
    return g_cmos_index;
}

static void cmos_write(void *opaque, uint16_t offset, uint32_t val, int size)
{
    (void)opaque; (void)size;
    if (offset == 0) {
        g_cmos_index = (uint8_t)(val & 0x7F);  /* Mask NMI disable bit */
    }
}

/* POST code port (0x80) */
static uint32_t post_read(void *opaque, uint16_t offset, int size)
{
    (void)opaque; (void)offset; (void)size;
    return 0;
}
static void post_write(void *opaque, uint16_t offset, uint32_t val, int size)
{
    (void)opaque; (void)offset; (void)val; (void)size;
}

/* A20 gate (0x92) */
static uint32_t a20_read(void *opaque, uint16_t offset, int size)
{
    (void)opaque; (void)offset; (void)size;
    return 0x02;  /* A20 enabled */
}
static void a20_write(void *opaque, uint16_t offset, uint32_t val, int size)
{
    (void)opaque; (void)offset; (void)val; (void)size;
}

/* PC speaker control (0x61) */
static uint32_t speaker_read(void *opaque, uint16_t offset, int size)
{
    (void)opaque; (void)offset; (void)size;
    return 0x00;
}
static void speaker_write(void *opaque, uint16_t offset, uint32_t val, int size)
{
    (void)opaque; (void)offset; (void)val; (void)size;
}

/* Reset port (0xCF9) */
static uint32_t reset_read(void *opaque, uint16_t offset, int size)
{
    (void)opaque; (void)offset; (void)size;
    return 0;
}
static void reset_write(void *opaque, uint16_t offset, uint32_t val, int size)
{
    (void)opaque; (void)offset; (void)val; (void)size;
}

/* ACPI PM ports (0x600-0x60B) */
/* ACPI PM Timer: 24-bit free-running counter at 3.579545 MHz.
 * We derive the value from TSC using an assumed 2GHz TSC frequency.
 * The exact frequency doesn't matter much — the kernel uses the PM timer
 * to calibrate the TSC, so the ratio is what matters. */
#define PMTMR_FREQ 3579545ULL
#define PMTMR_MASK 0x00FFFFFFU  /* 24-bit counter */

static uint64_t g_pmtmr_tsc_start = 0;
static uint64_t g_pmtmr_tsc_freq = 2000000000ULL;  /* 2 GHz assumed */

static uint32_t acpi_pm_read(void *opaque, uint16_t offset, int size)
{
    (void)opaque; (void)size;
    if (offset == 8 || (offset == 8 && size == 4)) {
        /* PM_TMR: free-running 3.579545 MHz counter */
        uint32_t lo, hi;
        __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
        uint64_t now = ((uint64_t)hi << 32) | lo;
        if (g_pmtmr_tsc_start == 0) g_pmtmr_tsc_start = now;
        uint64_t elapsed = now - g_pmtmr_tsc_start;
        /* Convert TSC ticks to PM timer ticks: pm = elapsed * PMTMR_FREQ / TSC_FREQ */
        uint64_t pm_ticks = elapsed / (g_pmtmr_tsc_freq / PMTMR_FREQ);
        return (uint32_t)(pm_ticks & PMTMR_MASK);
    }
    if (offset == 0) return 0;      /* PM1a_STS */
    return 0;
}
static void acpi_pm_write(void *opaque, uint16_t offset, uint32_t val, int size)
{
    (void)opaque; (void)offset; (void)val; (void)size;
}

/* ===========================================================================
 * LAPIC/IOAPIC MMIO Handlers
 * ===========================================================================
 */

/* Minimal LAPIC at 0xFEE00000 */
static uint32_t g_lapic_regs[1024/4] = {0};

/* ===========================================================================
 * LAPIC Timer Emulation
 * ===========================================================================
 * The LAPIC timer counts down from Initial Count at a rate determined by
 * the bus frequency and divide configuration. We use TSC ticks to emulate.
 *   TSC freq = 2 GHz (from CPUID leaf 0x15)
 *   Bus freq = 100 MHz (from CPUID leaf 0x16)
 *   Ratio = 20 TSC ticks per bus tick
 */
#define LAPIC_TSC_PER_BUS_TICK  20ULL

static struct {
    uint32_t lvt_timer;      /* 0x320: [vector | mode | mask] */
    uint32_t initial_count;  /* 0x380 */
    uint32_t divide_config;  /* 0x3E0 */
    uint64_t start_tsc;      /* TSC when initial count was written */
    uint64_t period_tsc;     /* TSC ticks per full countdown */
    bool     armed;          /* Timer is active */
} g_lapic_timer = {0};

static inline uint64_t lapic_rdtsc(void)
{
    uint32_t lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}

static uint32_t lapic_timer_get_divide(void)
{
    uint32_t val = g_lapic_timer.divide_config;
    uint32_t d = ((val & 0x08) >> 1) | (val & 0x03);
    /* d: 0=/2, 1=/4, 2=/8, 3=/16, 4=/32, 5=/64, 6=/128, 7=/1 */
    static const uint32_t div_table[] = {2, 4, 8, 16, 32, 64, 128, 1};
    return div_table[d & 7];
}

static void lapic_timer_arm(void)
{
    if (g_lapic_timer.initial_count == 0) {
        g_lapic_timer.armed = false;
        return;
    }
    uint32_t divide = lapic_timer_get_divide();
    g_lapic_timer.period_tsc = (uint64_t)g_lapic_timer.initial_count *
                               divide * LAPIC_TSC_PER_BUS_TICK;
    g_lapic_timer.start_tsc = lapic_rdtsc();
    g_lapic_timer.armed = true;
}

/**
 * Check if the LAPIC timer has fired.
 * Returns the interrupt vector to inject, or -1 if not yet.
 * Called from the VM exit handler on every exit (especially HLT).
 */
int guest_lapic_timer_check(void)
{
    if (!g_lapic_timer.armed)
        return -1;

    /* Check if masked */
    if (g_lapic_timer.lvt_timer & (1U << 16))
        return -1;

    uint64_t now = lapic_rdtsc();
    uint64_t elapsed = now - g_lapic_timer.start_tsc;

    if (elapsed < g_lapic_timer.period_tsc)
        return -1;

    uint32_t vector = g_lapic_timer.lvt_timer & 0xFF;
    uint32_t mode = (g_lapic_timer.lvt_timer >> 17) & 0x03;

    if (mode == 1) {
        /* Periodic: restart from now */
        g_lapic_timer.start_tsc = now;
    } else {
        /* One-shot: disarm */
        g_lapic_timer.armed = false;
    }

    return (int)vector;
}

static uint64_t lapic_mmio_read(void *opaque, uint64_t offset, int size)
{
    (void)opaque; (void)size;
    uint32_t idx = (uint32_t)(offset / 4);
    if (idx >= 1024/4) return 0;

    switch (offset) {
    case 0x20:  return 0;           /* LAPIC ID = 0 */
    case 0x30:  return 0x00050014;  /* Version: max LVT=5, version=0x14 */
    case 0x80:  return g_lapic_regs[0x80/4]; /* TPR */
    case 0xD0:  return 0x01000000;  /* Logical Destination */
    case 0xE0:  return 0xFFFFFFFF;  /* Destination Format */
    case 0xF0:  return g_lapic_regs[0xF0/4]; /* SVR */
    case 0x320: return g_lapic_timer.lvt_timer;
    case 0x380: return g_lapic_timer.initial_count;
    case 0x390: {
        /* Current Count — compute from TSC */
        if (!g_lapic_timer.armed || g_lapic_timer.period_tsc == 0)
            return 0;
        uint64_t now = lapic_rdtsc();
        uint64_t elapsed = now - g_lapic_timer.start_tsc;
        if (elapsed >= g_lapic_timer.period_tsc)
            return 0;
        uint32_t divide = lapic_timer_get_divide();
        uint64_t remaining_tsc = g_lapic_timer.period_tsc - elapsed;
        uint64_t tsc_per_tick = (uint64_t)divide * LAPIC_TSC_PER_BUS_TICK;
        return (uint32_t)(remaining_tsc / tsc_per_tick);
    }
    case 0x3E0: return g_lapic_timer.divide_config;
    default:
        if (idx < 1024/4)
            return g_lapic_regs[idx];
        return 0;
    }
}

extern void guest_pic_lapic_eoi(void);

static void lapic_mmio_write(void *opaque, uint64_t offset, uint64_t val, int size)
{
    (void)opaque; (void)size;
    uint32_t idx = (uint32_t)(offset / 4);
    if (idx >= 1024/4) return;

    switch (offset) {
    case 0xB0:  /* EOI */
        guest_pic_lapic_eoi();
        break;
    case 0x320: /* LVT Timer */
        g_lapic_timer.lvt_timer = (uint32_t)val;
        {
            static int lvt_log = 0;
            if (lvt_log++ < 5)
                kprintf("[LAPIC] LVT Timer = 0x%x (vec=%u mode=%u mask=%u)\n",
                        (uint32_t)val, (uint32_t)val & 0xFF,
                        ((uint32_t)val >> 17) & 3, ((uint32_t)val >> 16) & 1);
        }
        break;
    case 0x380: /* Initial Count — arms the timer */
        g_lapic_timer.initial_count = (uint32_t)val;
        lapic_timer_arm();
        {
            static int ic_log = 0;
            if (ic_log++ < 5)
                kprintf("[LAPIC] InitCount = %u div=%u period_tsc=%llu armed=%d\n",
                        (uint32_t)val, lapic_timer_get_divide(),
                        (unsigned long long)g_lapic_timer.period_tsc,
                        g_lapic_timer.armed);
        }
        break;
    case 0x3E0: /* Divide Configuration */
        g_lapic_timer.divide_config = (uint32_t)val;
        /* Re-arm if timer is active */
        if (g_lapic_timer.armed)
            lapic_timer_arm();
        break;
    default:
        g_lapic_regs[idx] = (uint32_t)val;
        break;
    }
}

/* Minimal IOAPIC at 0xFEC00000 */
static uint32_t g_ioapic_regsel = 0;
static uint32_t g_ioapic_redtbl[48] = {0};  /* 24 entries x 2 dwords */

static uint64_t ioapic_mmio_read(void *opaque, uint64_t offset, int size)
{
    (void)opaque; (void)size;

    if (offset == 0x00) {
        /* IOREGSEL */
        return g_ioapic_regsel;
    }
    if (offset == 0x10) {
        /* IOWIN — read register selected by IOREGSEL */
        uint32_t reg = g_ioapic_regsel;
        switch (reg) {
        case 0x00: return 0x00;       /* IOAPIC ID */
        case 0x01: return 0x00170011; /* Version=0x11, max_redir=23 */
        case 0x02: return 0x00;       /* Arbitration ID */
        default:
            if (reg >= 0x10 && reg < 0x40)
                return g_ioapic_redtbl[reg - 0x10];
            return 0;
        }
    }
    return 0;
}

static void ioapic_mmio_write(void *opaque, uint64_t offset, uint64_t val, int size)
{
    (void)opaque; (void)size;

    if (offset == 0x00) {
        g_ioapic_regsel = (uint32_t)val;
    } else if (offset == 0x10) {
        uint32_t reg = g_ioapic_regsel;
        if (reg >= 0x10 && reg < 0x40)
            g_ioapic_redtbl[reg - 0x10] = (uint32_t)val;
    }
}

/* ===========================================================================
 * PCI Config Space (0xCF8/0xCFC) PIO Wrappers
 * ===========================================================================
 */

static pci_host_t *g_pci_host = NULL;

static uint32_t pci_cfg_read(void *opaque, uint16_t offset, int size)
{
    return pci_pio_read((pci_host_t *)opaque, 0xCF8 + offset, size);
}

static void pci_cfg_write(void *opaque, uint16_t offset, uint32_t val, int size)
{
    pci_pio_write((pci_host_t *)opaque, 0xCF8 + offset, val, size);
}

/* ===========================================================================
 * VirtIO PCI BAR PIO Wrappers
 * ===========================================================================
 * PIO regions for VirtIO PCI BAR I/O ports.
 * BAR 0 = Common config  (0xC000, 64 bytes)
 * BAR 1 = ISR status     (0xC040, 4 bytes)
 * BAR 2 = Notify         (0xC100, 256 bytes)
 * BAR 3 = Device config  (0xC200, 256 bytes)
 */

#define VIRTIO_BAR0_BASE  0xC000
#define VIRTIO_BAR0_SIZE  64
#define VIRTIO_BAR1_BASE  0xC040
#define VIRTIO_BAR1_SIZE  4
#define VIRTIO_BAR2_BASE  0xC100
#define VIRTIO_BAR2_SIZE  256
#define VIRTIO_BAR3_BASE  0xC200
#define VIRTIO_BAR3_SIZE  256

static virtio_pci_t *g_virtio_pci = NULL;

/* BAR 0: Common config */
static uint32_t virtio_bar0_read(void *opaque, uint16_t offset, int size)
{
    return virtio_pci_common_read((virtio_pci_t *)opaque, offset, size);
}

static void virtio_bar0_write(void *opaque, uint16_t offset, uint32_t val, int size)
{
    virtio_pci_common_write((virtio_pci_t *)opaque, offset, val, size);
}

/* BAR 1: ISR status (read-clear) */
static uint32_t virtio_bar1_read(void *opaque, uint16_t offset, int size)
{
    (void)offset; (void)size;
    return (uint32_t)virtio_pci_isr_read((virtio_pci_t *)opaque);
}

static void virtio_bar1_write(void *opaque, uint16_t offset, uint32_t val, int size)
{
    (void)opaque; (void)offset; (void)val; (void)size;
    /* ISR is read-only */
}

/* BAR 2: Notify (write triggers queue kick) */
static uint32_t virtio_bar2_read(void *opaque, uint16_t offset, int size)
{
    (void)opaque; (void)offset; (void)size;
    return 0;  /* Notify is write-only */
}

static void virtio_bar2_write(void *opaque, uint16_t offset, uint32_t val, int size)
{
    (void)size;
    virtio_pci_notify_write((virtio_pci_t *)opaque, offset, val);
}

/* BAR 3: Device config */
static uint32_t virtio_bar3_read(void *opaque, uint16_t offset, int size)
{
    return virtio_pci_device_read((virtio_pci_t *)opaque, offset, size);
}

static void virtio_bar3_write(void *opaque, uint16_t offset, uint32_t val, int size)
{
    virtio_pci_device_write((virtio_pci_t *)opaque, offset, val, size);
}

/* ===========================================================================
 * Guest Memory Callbacks (GPA -> host via the guest-RAM window, bounds-checked)
 * ===========================================================================
 */

static int guest_mem_read(void *opaque, uint64_t addr, void *buf, size_t len)
{
    (void)opaque;
    /* SECURITY: never read outside guest RAM (chokepoint). */
    if (!guest_mem_window_valid(addr, len)) {
        memset(buf, 0, len);
        return -1;
    }
    memcpy(buf, guest_mem_window_host(addr), len);
    return 0;
}

static int guest_mem_write(void *opaque, uint64_t addr, const void *buf, size_t len)
{
    (void)opaque;
    /* SECURITY: never write outside guest RAM (chokepoint). */
    if (!guest_mem_window_valid(addr, len))
        return -1;
    memcpy(guest_mem_window_host(addr), buf, len);
    return 0;
}

/* ===========================================================================
 * IRQ Callback (no-op for now — polling-based)
 * ===========================================================================
 */

static void virtio_irq_noop(void *opaque, int level)
{
    (void)opaque; (void)level;
}

/* ===========================================================================
 * VirtIO Console Initialization
 * ===========================================================================
 */

static virtio_device_t *g_virtio_dev = NULL;
static pci_device_t *g_virtio_pci_dev = NULL;

/* PCI device ops for the VirtIO console PCI device */
static const pci_device_ops_t virtio_console_pci_ops = {
    .config_read = NULL,   /* use default PCI config space */
    .config_write = NULL,
    .bar_read = NULL,      /* BARs handled via PIO dispatch directly */
    .bar_write = NULL,
    .init = NULL,
    .reset = NULL,
    .destroy = NULL,
};

/* ===========================================================================
 * VirtIO PCI Capability Setup
 * ===========================================================================
 * Adds the 4 VirtIO PCI capability structures to config space so Linux's
 * modern virtio_pci driver can discover the BAR layout.
 *
 * VirtIO PCI capabilities (vendor-specific, cap_id=0x09):
 *   0x40: COMMON_CFG  (type=1) → BAR 0 (common config registers)
 *   0x50: ISR_CFG     (type=3) → BAR 1 (interrupt status)
 *   0x60: NOTIFY_CFG  (type=2) → BAR 2 (queue notification, +4 byte multiplier)
 *   0x74: DEVICE_CFG  (type=4) → BAR 3 (device-specific config)
 */
void virtio_pci_setup_caps(pci_device_t *dev,
                           uint32_t bar0_size, uint32_t bar1_size,
                           uint32_t bar2_size, uint32_t bar3_size)
{
    uint8_t *cfg = dev->config;

    /* Enable capabilities list in PCI Status register */
    *(uint16_t *)&cfg[PCI_STATUS] |= PCI_STATUS_CAP_LIST;

    /* Set capabilities pointer to first cap at 0x40 */
    cfg[PCI_CAP_PTR] = 0x40;

    /* Set interrupt pin to INTA# (required for INTx delivery) */
    cfg[PCI_INTERRUPT_PIN] = 1;

    /* --- Cap 1: VIRTIO_PCI_CAP_COMMON_CFG at offset 0x40 (16 bytes) --- */
    cfg[0x40] = 0x09;    /* cap_vndr = PCI_CAP_ID_VNDR */
    cfg[0x41] = 0x50;    /* cap_next → ISR cap */
    cfg[0x42] = 0x10;    /* cap_len = 16 */
    cfg[0x43] = 0x01;    /* cfg_type = VIRTIO_PCI_CAP_COMMON_CFG */
    cfg[0x44] = 0x00;    /* bar = 0 */
    cfg[0x45] = 0x00;    /* id */
    cfg[0x46] = 0x00;    /* padding */
    cfg[0x47] = 0x00;    /* padding */
    *(uint32_t *)&cfg[0x48] = 0;          /* offset within BAR */
    *(uint32_t *)&cfg[0x4C] = bar0_size;  /* length */

    /* --- Cap 2: VIRTIO_PCI_CAP_ISR_CFG at offset 0x50 (16 bytes) --- */
    cfg[0x50] = 0x09;    /* cap_vndr */
    cfg[0x51] = 0x60;    /* cap_next → notify cap */
    cfg[0x52] = 0x10;    /* cap_len = 16 */
    cfg[0x53] = 0x03;    /* cfg_type = VIRTIO_PCI_CAP_ISR_CFG */
    cfg[0x54] = 0x01;    /* bar = 1 */
    cfg[0x55] = 0x00;
    cfg[0x56] = 0x00;
    cfg[0x57] = 0x00;
    *(uint32_t *)&cfg[0x58] = 0;          /* offset */
    *(uint32_t *)&cfg[0x5C] = bar1_size;  /* length */

    /* --- Cap 3: VIRTIO_PCI_CAP_NOTIFY_CFG at offset 0x60 (20 bytes) --- */
    cfg[0x60] = 0x09;    /* cap_vndr */
    cfg[0x61] = 0x74;    /* cap_next → device cfg cap */
    cfg[0x62] = 0x14;    /* cap_len = 20 (16 + notify_off_multiplier) */
    cfg[0x63] = 0x02;    /* cfg_type = VIRTIO_PCI_CAP_NOTIFY_CFG */
    cfg[0x64] = 0x02;    /* bar = 2 */
    cfg[0x65] = 0x00;
    cfg[0x66] = 0x00;
    cfg[0x67] = 0x00;
    *(uint32_t *)&cfg[0x68] = 0;          /* offset */
    *(uint32_t *)&cfg[0x6C] = bar2_size;  /* length */
    *(uint32_t *)&cfg[0x70] = 0;          /* notify_off_multiplier (0 = all at offset 0) */

    /* --- Cap 4: VIRTIO_PCI_CAP_DEVICE_CFG at offset 0x74 (16 bytes) --- */
    cfg[0x74] = 0x09;    /* cap_vndr */
    cfg[0x75] = 0x00;    /* cap_next = 0 (last capability) */
    cfg[0x76] = 0x10;    /* cap_len = 16 */
    cfg[0x77] = 0x04;    /* cfg_type = VIRTIO_PCI_CAP_DEVICE_CFG */
    cfg[0x78] = 0x03;    /* bar = 3 */
    cfg[0x79] = 0x00;
    cfg[0x7A] = 0x00;
    cfg[0x7B] = 0x00;
    *(uint32_t *)&cfg[0x7C] = 0;          /* offset */
    *(uint32_t *)&cfg[0x80] = bar3_size;  /* length */
}

static int init_virtio_console(void)
{
    int ret;

    if (!g_pci_host) {
        kprintf("[VIRTIO] No PCI host, skipping VirtIO console\n");
        return -1;
    }

    /* Create VirtIO core device (type 3 = console, 2 queues: RX + TX) */
    g_virtio_dev = virtio_device_create(3, 2);
    if (!g_virtio_dev) {
        kprintf("[VIRTIO] Failed to create VirtIO device\n");
        return -1;
    }

    /* Set guest memory access callbacks (identity mapped) */
    virtio_device_set_memory_callbacks(g_virtio_dev,
                                       guest_mem_read, guest_mem_write, NULL);

    /* Create VirtIO PCI transport */
    g_virtio_pci = virtio_pci_create(g_virtio_dev);
    if (!g_virtio_pci) {
        kprintf("[VIRTIO] Failed to create VirtIO PCI transport\n");
        virtio_device_destroy(g_virtio_dev);
        g_virtio_dev = NULL;
        return -1;
    }

    /* Set IRQ callback (no-op for now) */
    virtio_pci_set_irq_callback(g_virtio_pci, virtio_irq_noop, NULL);

    /* Set BAR addresses (I/O space) */
    virtio_pci_set_bar_addr(g_virtio_pci, 0, VIRTIO_BAR0_BASE);
    virtio_pci_set_bar_addr(g_virtio_pci, 1, VIRTIO_BAR1_BASE);
    virtio_pci_set_bar_addr(g_virtio_pci, 2, VIRTIO_BAR2_BASE);
    virtio_pci_set_bar_addr(g_virtio_pci, 3, VIRTIO_BAR3_BASE);

    /* Register PIO regions for each BAR */
    ret = pio_register_region(NULL, VIRTIO_BAR0_BASE, VIRTIO_BAR0_SIZE,
                              virtio_bar0_read, virtio_bar0_write,
                              g_virtio_pci, "virtio-common", 0);
    if (ret < 0) {
        kprintf("[VIRTIO] Failed to register BAR0 PIO: %d\n", ret);
        return ret;
    }

    ret = pio_register_region(NULL, VIRTIO_BAR1_BASE, VIRTIO_BAR1_SIZE,
                              virtio_bar1_read, virtio_bar1_write,
                              g_virtio_pci, "virtio-isr", 0);
    if (ret < 0) {
        kprintf("[VIRTIO] Failed to register BAR1 PIO: %d\n", ret);
        return ret;
    }

    ret = pio_register_region(NULL, VIRTIO_BAR2_BASE, VIRTIO_BAR2_SIZE,
                              virtio_bar2_read, virtio_bar2_write,
                              g_virtio_pci, "virtio-notify", 0);
    if (ret < 0) {
        kprintf("[VIRTIO] Failed to register BAR2 PIO: %d\n", ret);
        return ret;
    }

    ret = pio_register_region(NULL, VIRTIO_BAR3_BASE, VIRTIO_BAR3_SIZE,
                              virtio_bar3_read, virtio_bar3_write,
                              g_virtio_pci, "virtio-devcfg", 0);
    if (ret < 0) {
        kprintf("[VIRTIO] Failed to register BAR3 PIO: %d\n", ret);
        return ret;
    }

    /* Allocate a PCI device and register it on the bus */
    g_virtio_pci_dev = pci_device_alloc("virtio-console",
                                         0x1AF4,    /* VirtIO vendor */
                                         0x1043,    /* Modern console */
                                         0x07,      /* Communication */
                                         0x80,      /* Other */
                                         &virtio_console_pci_ops);
    if (!g_virtio_pci_dev) {
        kprintf("[VIRTIO] Failed to allocate PCI device\n");
        return -1;
    }

    /* Store virtio_pci as private data */
    g_virtio_pci_dev->priv = g_virtio_pci;

    /* Set up I/O BAR entries in PCI config space */
    g_virtio_pci_dev->bars[0].base = VIRTIO_BAR0_BASE;
    g_virtio_pci_dev->bars[0].size = VIRTIO_BAR0_SIZE;
    g_virtio_pci_dev->bars[0].type = 1;  /* I/O space */
    g_virtio_pci_dev->bars[0].enabled = true;

    g_virtio_pci_dev->bars[1].base = VIRTIO_BAR1_BASE;
    g_virtio_pci_dev->bars[1].size = VIRTIO_BAR1_SIZE;
    g_virtio_pci_dev->bars[1].type = 1;
    g_virtio_pci_dev->bars[1].enabled = true;

    g_virtio_pci_dev->bars[2].base = VIRTIO_BAR2_BASE;
    g_virtio_pci_dev->bars[2].size = VIRTIO_BAR2_SIZE;
    g_virtio_pci_dev->bars[2].type = 1;
    g_virtio_pci_dev->bars[2].enabled = true;

    g_virtio_pci_dev->bars[3].base = VIRTIO_BAR3_BASE;
    g_virtio_pci_dev->bars[3].size = VIRTIO_BAR3_SIZE;
    g_virtio_pci_dev->bars[3].type = 1;
    g_virtio_pci_dev->bars[3].enabled = true;

    /* Write BAR values into raw PCI config space.
     * BAR registers are at offsets 0x10-0x24 (4 bytes each).
     * I/O BAR format: [base address | reserved | type=01]
     *
     * The wmask must also be set so Linux can size BARs by writing
     * 0xFFFFFFFF and reading back the mask of address bits.
     * For I/O BAR of size S: wmask = ~(S-1) & 0xFFFFFFFC */
    uint32_t *cfg32 = (uint32_t *)g_virtio_pci_dev->config;
    uint32_t *wmk32 = (uint32_t *)g_virtio_pci_dev->wmask;
    cfg32[0x10/4] = (VIRTIO_BAR0_BASE & 0xFFFC) | 0x01;
    wmk32[0x10/4] = ~(VIRTIO_BAR0_SIZE - 1) & 0xFFFFFFFC;
    cfg32[0x14/4] = (VIRTIO_BAR1_BASE & 0xFFFC) | 0x01;
    wmk32[0x14/4] = ~(VIRTIO_BAR1_SIZE - 1) & 0xFFFFFFFC;
    cfg32[0x18/4] = (VIRTIO_BAR2_BASE & 0xFFFC) | 0x01;
    wmk32[0x18/4] = ~(VIRTIO_BAR2_SIZE - 1) & 0xFFFFFFFC;
    cfg32[0x1C/4] = (VIRTIO_BAR3_BASE & 0xFFFC) | 0x01;
    wmk32[0x1C/4] = ~(VIRTIO_BAR3_SIZE - 1) & 0xFFFFFFFC;

    /* Set subsystem vendor/device in config space */
    cfg32[0x2C/4] = 0x00031AF4;  /* subsys_vendor=0x1AF4, subsys_id=3 (console) */

    /* Add VirtIO PCI capability structures for modern driver */
    virtio_pci_setup_caps(g_virtio_pci_dev,
                          VIRTIO_BAR0_SIZE, VIRTIO_BAR1_SIZE,
                          VIRTIO_BAR2_SIZE, VIRTIO_BAR3_SIZE);

    /* Set interrupt line for PCI IRQ routing (IRQ 10, level-triggered) */
    g_virtio_pci_dev->config[PCI_INTERRUPT_LINE] = 10;

    /* Register device on PCI bus slot 1 */
    ret = pci_device_register(g_pci_host->root_bus, g_virtio_pci_dev, 1, 0);
    if (ret < 0) {
        kprintf("[VIRTIO] Failed to register PCI device: %d\n", ret);
        return ret;
    }

    kprintf("[VIRTIO] Console registered at PCI slot 1 (vendor=0x1AF4 device=0x1043)\n");
    kprintf("[VIRTIO]   BAR0 (common):  I/O 0x%x-%x\n",
            VIRTIO_BAR0_BASE, VIRTIO_BAR0_BASE + VIRTIO_BAR0_SIZE - 1);
    kprintf("[VIRTIO]   BAR1 (ISR):     I/O 0x%x-%x\n",
            VIRTIO_BAR1_BASE, VIRTIO_BAR1_BASE + VIRTIO_BAR1_SIZE - 1);
    kprintf("[VIRTIO]   BAR2 (notify):  I/O 0x%x-%x\n",
            VIRTIO_BAR2_BASE, VIRTIO_BAR2_BASE + VIRTIO_BAR2_SIZE - 1);
    kprintf("[VIRTIO]   BAR3 (devcfg):  I/O 0x%x-%x\n",
            VIRTIO_BAR3_BASE, VIRTIO_BAR3_BASE + VIRTIO_BAR3_SIZE - 1);

    return 0;
}

/* ===========================================================================
 * MMIO Test Region
 * ===========================================================================
 * A simple MMIO region at 0x00A00000 (10MB) for testing MMIO decode.
 * Reading offset 0 returns 0xCAFEBABE, offset 4 returns last written value.
 */

#define MMIO_TEST_BASE  0x00A00000ULL
#define MMIO_TEST_SIZE  4096

extern int mmio_register_region(void *mmio, uint64_t base, uint64_t size,
                uint64_t (*read)(void *opaque, uint64_t offset, int size),
                void (*write)(void *opaque, uint64_t offset, uint64_t val, int size),
                void *opaque, const char *name, uint32_t flags, int priority);

static uint32_t mmio_test_scratch = 0;

static uint64_t mmio_test_read(void *opaque, uint64_t offset, int size)
{
    (void)opaque; (void)size;
    if (offset == 0) return 0xCAFEBABE;
    if (offset == 4) return mmio_test_scratch;
    return 0;
}

static void mmio_test_write(void *opaque, uint64_t offset, uint64_t val, int size)
{
    (void)opaque; (void)size;
    if (offset == 4) mmio_test_scratch = (uint32_t)val;
}

/* ===========================================================================
 * Initialization State
 * ===========================================================================
 */

static bool g_devices_initialized = false;

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

int device_init(void)
{
    int ret;

    if (g_devices_initialized) {
        return 0;
    }

    kprintf("\n=== Initializing Device Subsystem ===\n");

    /* Initialize PIO dispatch */
    ret = pio_init();
    if (ret < 0) {
        kprintf("[DEVICE] Failed to initialize PIO dispatch: %d\n", ret);
        return ret;
    }
    kprintf("[DEVICE] PIO dispatch initialized\n");

    /* Initialize MMIO dispatch */
    ret = mmio_init();
    if (ret < 0) {
        kprintf("[DEVICE] Failed to initialize MMIO dispatch: %d\n", ret);
        return ret;
    }
    kprintf("[DEVICE] MMIO dispatch initialized\n");

    /* Initialize PCI host bridge */
    g_pci_host = pci_host_create(NULL);
    if (!g_pci_host) {
        kprintf("[DEVICE] Warning: failed to create PCI host bridge\n");
    } else {
        ret = pio_register_region(NULL, 0xCF8, 8,
                                  pci_cfg_read, pci_cfg_write,
                                  g_pci_host, "pci-config", 0);
        if (ret < 0) {
            kprintf("[DEVICE] Warning: failed to register PCI config ports: %d\n", ret);
        } else {
            kprintf("[DEVICE] PCI host bridge created\n");
        }

        /* Register PCI host bridge device at slot 0.
         * Linux pci_sanity_check() reads bus 0/dev 0/func 0 after
         * detecting type 1 config access — slot 0 must have a valid
         * device or PCI is considered broken. */
        {
            pci_device_t *hostdev = pci_device_alloc(
                "host-bridge", 0x8086, 0x1237, 0x06, 0x00, NULL);
            if (hostdev) {
                pci_device_register(g_pci_host->root_bus, hostdev, 0, 0);
            }
        }
    }

    /* Register standard I/O ports */
    pio_register_region(NULL, 0xE8, 1,
                        irq_inject_read, irq_inject_write,
                        NULL, "irq-inject", 0);
    pio_register_region(NULL, 0xE9, 1,
                        debug_port_read, debug_port_write,
                        NULL, "debug-port", 0);

    /* COM1 — full 16550A UART emulation (guest serial console) */
    pio_register_region(NULL, 0x3F8, 8,
                        guest_uart_read, guest_uart_write,
                        NULL, "com1-uart", 0);

    /* 8259 PIC — master (0x20-0x21) and slave (0xA0-0xA1) */
    pio_register_region(NULL, 0x20, 2,
                        guest_pic_master_read, guest_pic_master_write,
                        NULL, "pic-master", 0);
    pio_register_region(NULL, 0xA0, 2,
                        guest_pic_slave_read, guest_pic_slave_write,
                        NULL, "pic-slave", 0);

    /* 8254 PIT — channels 0-2 + command (0x40-0x43) */
    pio_register_region(NULL, 0x40, 4,
                        guest_pit_read, guest_pit_write,
                        NULL, "pit", 0);

    /* Keyboard controller */
    pio_register_region(NULL, 0x60, 5,
                        kbd_ctrl_read, kbd_ctrl_write,
                        NULL, "kbd-ctrl", 0);

    /* VGA status */
    pio_register_region(NULL, 0x3DA, 1,
                        vga_status_read, vga_status_write,
                        NULL, "vga-status", 0);

    /* ISA stubs for Linux boot */
    pio_register_region(NULL, 0x70, 2,
                        cmos_read, cmos_write,
                        NULL, "cmos-rtc", 0);
    pio_register_region(NULL, 0x80, 1,
                        post_read, post_write,
                        NULL, "post-code", 0);
    pio_register_region(NULL, 0x92, 1,
                        a20_read, a20_write,
                        NULL, "a20-gate", 0);
    pio_register_region(NULL, 0x61, 1,
                        speaker_read, speaker_write,
                        NULL, "speaker", 0);
    pio_register_region(NULL, 0xCF9, 1,
                        reset_read, reset_write,
                        NULL, "reset-port", 0);
    pio_register_region(NULL, 0x600, 12,
                        acpi_pm_read, acpi_pm_write,
                        NULL, "acpi-pm", 0);

    /* Initialize VirtIO console on PCI bus */
    ret = init_virtio_console();
    if (ret < 0) {
        kprintf("[DEVICE] Warning: VirtIO console init failed: %d\n", ret);
    }

    /* Register MMIO test region at 10MB (for MMIO decode testing) */
    ret = mmio_register_region(NULL, MMIO_TEST_BASE, MMIO_TEST_SIZE,
                                mmio_test_read, mmio_test_write,
                                NULL, "mmio-test", 0, 0);
    if (ret < 0) {
        kprintf("[DEVICE] Warning: MMIO test region registration failed: %d\n", ret);
    } else {
        kprintf("[DEVICE] MMIO test region at 0x%lx-%lx\n",
                (unsigned long)MMIO_TEST_BASE,
                (unsigned long)(MMIO_TEST_BASE + MMIO_TEST_SIZE - 1));
    }

    /* Register LAPIC MMIO at 0xFEE00000 (4KB) */
    ret = mmio_register_region(NULL, 0xFEE00000ULL, 4096,
                                lapic_mmio_read, lapic_mmio_write,
                                NULL, "lapic", 0, 0);
    if (ret < 0) {
        kprintf("[DEVICE] Warning: LAPIC MMIO registration failed: %d\n", ret);
    } else {
        kprintf("[DEVICE] LAPIC MMIO at 0xFEE00000\n");
    }

    /* Register IOAPIC MMIO at 0xFEC00000 (4KB) */
    ret = mmio_register_region(NULL, 0xFEC00000ULL, 4096,
                                ioapic_mmio_read, ioapic_mmio_write,
                                NULL, "ioapic", 0, 0);
    if (ret < 0) {
        kprintf("[DEVICE] Warning: IOAPIC MMIO registration failed: %d\n", ret);
    } else {
        kprintf("[DEVICE] IOAPIC MMIO at 0xFEC00000\n");
    }

    g_devices_initialized = true;
    kprintf("[DEVICE] Device subsystem initialized\n");
    return 0;
}

/* ===========================================================================
 * PCI Discovery Guest Test Bytecode
 * ===========================================================================
 * Real-mode guest that enumerates PCI bus 0, finds VirtIO device at slot 1,
 * reads BAR0, accesses VirtIO common config (num_queues), and reports
 * results via debug port 0xE9.
 *
 * Expected output:
 *   'P' = PCI device found (vendor 0x1AF4)
 *   'V' = VirtIO num_queues read successfully (non-zero)
 *   'F' = failure (PCI device not found or VirtIO read failed)
 */
static const uint8_t pci_test_guest_code[] = {
    /* --- Step 1: Write PCI config address for bus=0, dev=1, func=0, offset=0 --- */
    /* PCI config address: [Enable(31)|Bus(23:16)|Dev(15:11)|Func(10:8)|Reg(7:2)|00] */
    /* = 0x80000800 */
    0xBA, 0xF8, 0x0C,                          /* mov dx, 0x0CF8 */
    0x66, 0xB8, 0x00, 0x08, 0x00, 0x80,        /* mov eax, 0x80000800 */
    0x66, 0xEF,                                 /* out dx, eax */

    /* --- Step 2: Read vendor/device ID from PCI data port --- */
    0xBA, 0xFC, 0x0C,                          /* mov dx, 0x0CFC */
    0x66, 0xED,                                 /* in eax, dx */

    /* --- Step 3: Check vendor ID (low 16 bits) == 0x1AF4 --- */
    0x3D, 0xF4, 0x1A,                          /* cmp ax, 0x1AF4 */
    0x75, 0x29,                                 /* jne fail */

    /* Output 'P' — PCI device found */
    0xB0, 0x50,                                 /* mov al, 'P' */
    0xE6, 0xE9,                                 /* out 0xE9, al */

    /* --- Step 4: Read BAR0 from PCI config (offset 0x10) --- */
    /* PCI config address = 0x80000810 */
    0xBA, 0xF8, 0x0C,                          /* mov dx, 0x0CF8 */
    0x66, 0xB8, 0x10, 0x08, 0x00, 0x80,        /* mov eax, 0x80000810 */
    0x66, 0xEF,                                 /* out dx, eax */
    0xBA, 0xFC, 0x0C,                          /* mov dx, 0x0CFC */
    0x66, 0xED,                                 /* in eax, dx */

    /* --- Step 5: Extract I/O base address from BAR0 --- */
    /* BAR format: [base | type=01 (I/O)] — mask off low 2 bits */
    0x25, 0xFC, 0xFF,                          /* and ax, 0xFFFC */
    0x89, 0xC3,                                 /* mov bx, ax */

    /* --- Step 6: Read VirtIO num_queues at BAR0 + 0x12 --- */
    0x89, 0xDA,                                 /* mov dx, bx */
    0x83, 0xC2, 0x12,                          /* add dx, 0x12 */
    0xED,                                       /* in ax, dx */

    /* --- Step 7: Check num_queues != 0 (expect 2) --- */
    0x85, 0xC0,                                 /* test ax, ax */
    0x74, 0x06,                                 /* jz fail */

    /* Output 'V' — VirtIO config read OK */
    0xB0, 0x56,                                 /* mov al, 'V' */
    0xE6, 0xE9,                                 /* out 0xE9, al */
    0xFA,                                       /* cli */
    0xF4,                                       /* hlt */

    /* fail: Output 'F' */
    0xB0, 0x46,                                 /* mov al, 'F' */
    0xE6, 0xE9,                                 /* out 0xE9, al */
    0xFA,                                       /* cli */
    0xF4,                                       /* hlt */
};

void device_get_pci_test_guest(const uint8_t **code_out, size_t *size_out)
{
    *code_out = pci_test_guest_code;
    *size_out = sizeof(pci_test_guest_code);
}

/* ===========================================================================
 * MMIO Test Guest Bytecode
 * ===========================================================================
 * Real-mode guest that reads 32-bit from MMIO address 0x00A00000 (the MMIO
 * test region returns 0xCAFEBABE for offset 0), then stores an immediate to
 * offset 4 and reads it back. The host also checks the device received the
 * immediate (MOV r/m, imm used to store 0).
 */
static const uint8_t mmio_test_guest_code[] = {
    /* MOV EAX, [0x00A00000] — 32-bit load from MMIO */
    0x67, 0x66, 0xA1, 0x00, 0x00, 0xA0, 0x00,     /* mov eax, [0x00A00000] */

    /* Check low byte == 0xBE (low byte of 0xCAFEBABE) */
    0x3C, 0xBE,                                     /* cmp al, 0xBE */
    0x75, 0x21,                                     /* jne fail */

    /* mov dword [0x00A00004], 0x12345678 — immediate store to MMIO */
    0x67, 0x66, 0xC7, 0x05, 0x04, 0x00, 0xA0, 0x00,
    0x78, 0x56, 0x34, 0x12,
    /* mov eax, [0x00A00004] ; cmp eax, 0x12345678 ; jne fail */
    0x67, 0x66, 0xA1, 0x04, 0x00, 0xA0, 0x00,
    0x66, 0x3D, 0x78, 0x56, 0x34, 0x12,
    0x75, 0x06,                                     /* jne fail */

    /* Output 'M' — MMIO read OK */
    0xB0, 0x4D,                                     /* mov al, 'M' */
    0xE6, 0xE9,                                     /* out 0xE9, al */
    0xFA,                                           /* cli */
    0xF4,                                           /* hlt */

    /* fail: */
    0xB0, 0x46,                                     /* mov al, 'F' */
    0xE6, 0xE9,                                     /* out 0xE9, al */
    0xFA,                                           /* cli */
    0xF4,                                           /* hlt */
};

uint32_t device_mmio_test_scratch(void)
{
    return mmio_test_scratch;
}

void device_get_mmio_test_guest(const uint8_t **code_out, size_t *size_out)
{
    mmio_test_scratch = 0;
    *code_out = mmio_test_guest_code;
    *size_out = sizeof(mmio_test_guest_code);
}

/* 64-bit version of the MMIO test guest, for long-mode guests with their own
 * page tables (SVM test 7, VMX test 10): the same load, immediate store and
 * read-back. SIB absolute addressing (mod=00 rm=100 base=101) because
 * mod=00 rm=101 is RIP-relative in 64-bit mode. Position-independent. */
static const uint8_t mmio_test_guest_code64[] = {
    0x8B, 0x04, 0x25, 0x00, 0x00, 0xA0, 0x00,               /* mov eax, [0xA00000] */
    0x3C, 0xBE,                                             /* cmp al, 0xBE */
    0x75, 0x1E,                                             /* jne fail */
    0xC7, 0x04, 0x25, 0x04, 0x00, 0xA0, 0x00,
    0x78, 0x56, 0x34, 0x12,                                 /* mov dword [0xA00004], 0x12345678 */
    0x8B, 0x04, 0x25, 0x04, 0x00, 0xA0, 0x00,               /* mov eax, [0xA00004] */
    0x3D, 0x78, 0x56, 0x34, 0x12,                           /* cmp eax, 0x12345678 */
    0x75, 0x05,                                             /* jne fail */
    0xB0, 0x4D, 0xE6, 0xE9, 0xF4,                           /* mov al,'M'; out 0xE9,al; hlt */
    0xB0, 0x46, 0xE6, 0xE9, 0xF4,                           /* fail: mov al,'F'; out; hlt */
};

void device_get_mmio_test_guest64(const uint8_t **code_out, size_t *size_out)
{
    mmio_test_scratch = 0;
    *code_out = mmio_test_guest_code64;
    *size_out = sizeof(mmio_test_guest_code64);
}

/* ===========================================================================
 * Interrupt Injection Test Guest Bytecode
 * ===========================================================================
 * Real-mode guest that sets up IVT vector 0x30, enables interrupts, then
 * writes vector 0x30 to port 0xE8 to request interrupt injection.
 * The hypervisor injects INT 0x30 on the next VM entry.
 * ISR outputs 'I' via debug port, IRETs, then guest HLTs.
 *
 * Memory layout (code loaded at 0x7C00):
 *   0x7C00: Set up IVT[0x30] = 0x0000:0x7C13
 *   0x7C0C: STI
 *   0x7C0D: OUT 0xE8, 0x30 (request injection)
 *   0x7C11: CLI + HLT (after ISR returns)
 *   0x7C13: ISR — mov al,'I'; out 0xE9,al; iret
 */
static const uint8_t irq_test_guest_code[] = {
    /* Set up IVT[0x30] at address 0xC0 (vector 0x30 * 4) */
    0xC7, 0x06, 0xC0, 0x00, 0x13, 0x7C,    /* mov word [0x00C0], 0x7C13  (ISR offset) */
    0xC7, 0x06, 0xC2, 0x00, 0x00, 0x00,    /* mov word [0x00C2], 0x0000  (ISR segment) */

    /* Enable interrupts */
    0xFB,                                   /* sti */

    /* Request interrupt injection: write vector to port 0xE8 */
    0xB0, 0x30,                             /* mov al, 0x30 */
    0xE6, 0xE8,                             /* out 0xE8, al */

    /* After ISR returns, we reach here */
    0xFA,                                   /* cli */
    0xF4,                                   /* hlt */

    /* ISR at offset 0x13 = absolute 0x7C13 */
    0xB0, 0x49,                             /* mov al, 'I' */
    0xE6, 0xE9,                             /* out 0xE9, al */
    0xCF,                                   /* iret */
};

void device_get_irq_test_guest(const uint8_t **code_out, size_t *size_out)
{
    *code_out = irq_test_guest_code;
    *size_out = sizeof(irq_test_guest_code);
}

/* ===========================================================================
 * VirtIO Initialization Test Guest Bytecode
 * ===========================================================================
 * Real-mode guest that performs the full VirtIO status register dance via PIO.
 * Uses BAR0 at 0xC000 (common config):
 *   device_status at offset 0x14 (1-byte R/W)
 *   device_feature_select at offset 0x00 (4-byte W)
 *   device_feature at offset 0x04 (4-byte R)
 *   driver_feature_select at offset 0x08 (4-byte W)
 *   driver_feature at offset 0x0C (4-byte W)
 *
 * VirtIO status bits: ACKNOWLEDGE=1, DRIVER=2, DRIVER_OK=4, FEATURES_OK=8
 *
 * Expected output: 'D' on success, 'F' on failure
 */
static const uint8_t virtio_init_test_guest_code[] = {
    /* Step 1: Reset device — write 0 to status */
    0xBA, 0x14, 0xC0,                      /* mov dx, 0xC014  (device_status) */
    0xB0, 0x00,                             /* mov al, 0 */
    0xEE,                                   /* out dx, al */

    /* Step 2: ACKNOWLEDGE */
    0xB0, 0x01,                             /* mov al, 1 */
    0xEE,                                   /* out dx, al */

    /* Step 3: DRIVER */
    0xB0, 0x03,                             /* mov al, 3 (ACKNOWLEDGE | DRIVER) */
    0xEE,                                   /* out dx, al */

    /* Step 4: Read device features (select page 0) */
    0xBA, 0x00, 0xC0,                      /* mov dx, 0xC000  (feature_select) */
    0x66, 0x33, 0xC0,                      /* xor eax, eax */
    0x66, 0xEF,                             /* out dx, eax */
    0xBA, 0x04, 0xC0,                      /* mov dx, 0xC004  (device_feature) */
    0x66, 0xED,                             /* in eax, dx */

    /* Step 5: Write driver features (accept none for minimal test) */
    0xBA, 0x08, 0xC0,                      /* mov dx, 0xC008  (driver_feature_select) */
    0x66, 0x33, 0xC0,                      /* xor eax, eax */
    0x66, 0xEF,                             /* out dx, eax */
    0xBA, 0x0C, 0xC0,                      /* mov dx, 0xC00C  (driver_feature) */
    0x66, 0x33, 0xC0,                      /* xor eax, eax */
    0x66, 0xEF,                             /* out dx, eax */

    /* Step 6: Write FEATURES_OK */
    0xBA, 0x14, 0xC0,                      /* mov dx, 0xC014  (device_status) */
    0xB0, 0x0B,                             /* mov al, 0x0B  (ACK|DRIVER|FEATURES_OK) */
    0xEE,                                   /* out dx, al */

    /* Step 7: Read status back, verify FEATURES_OK still set */
    0xEC,                                   /* in al, dx */
    0xA8, 0x08,                             /* test al, 0x08 */
    0x74, 0x09,                             /* jz fail */

    /* Step 8: Write DRIVER_OK */
    0xB0, 0x0F,                             /* mov al, 0x0F  (ACK|DRIVER|FEATURES_OK|DRIVER_OK) */
    0xEE,                                   /* out dx, al */

    /* Output 'D' for success */
    0xB0, 0x44,                             /* mov al, 'D' */
    0xE6, 0xE9,                             /* out 0xE9, al */
    0xFA,                                   /* cli */
    0xF4,                                   /* hlt */

    /* fail: */
    0xB0, 0x46,                             /* mov al, 'F' */
    0xE6, 0xE9,                             /* out 0xE9, al */
    0xFA,                                   /* cli */
    0xF4,                                   /* hlt */
};

void device_get_virtio_init_test_guest(const uint8_t **code_out, size_t *size_out)
{
    *code_out = virtio_init_test_guest_code;
    *size_out = sizeof(virtio_init_test_guest_code);
}

/**
 * VirtIO balloon init test guest bytecode
 *
 * Performs VirtIO init dance on balloon device at 0xF000 (PCI slot 4):
 *   Reset → ACKNOWLEDGE → DRIVER → feature negotiation →
 *   FEATURES_OK → verify → DRIVER_OK → read config (num_pages == 0)
 *
 * Success: outputs 'B', Failure: outputs 'F'
 */
static const uint8_t balloon_init_test_guest_code[] = {
    /* Step 1: Reset device — write 0 to status */
    0xBA, 0x14, 0xF0,                      /* mov dx, 0xF014  (device_status) */
    0xB0, 0x00,                             /* mov al, 0 */
    0xEE,                                   /* out dx, al */

    /* Step 2: ACKNOWLEDGE */
    0xB0, 0x01,                             /* mov al, 1 */
    0xEE,                                   /* out dx, al */

    /* Step 3: DRIVER */
    0xB0, 0x03,                             /* mov al, 3 (ACKNOWLEDGE | DRIVER) */
    0xEE,                                   /* out dx, al */

    /* Step 4: Read device features (select page 0) */
    0xBA, 0x00, 0xF0,                      /* mov dx, 0xF000  (feature_select) */
    0x66, 0x33, 0xC0,                      /* xor eax, eax */
    0x66, 0xEF,                             /* out dx, eax */
    0xBA, 0x04, 0xF0,                      /* mov dx, 0xF004  (device_feature) */
    0x66, 0xED,                             /* in eax, dx */

    /* Step 5: Write driver features (accept none for minimal test) */
    0xBA, 0x08, 0xF0,                      /* mov dx, 0xF008  (driver_feature_select) */
    0x66, 0x33, 0xC0,                      /* xor eax, eax */
    0x66, 0xEF,                             /* out dx, eax */
    0xBA, 0x0C, 0xF0,                      /* mov dx, 0xF00C  (driver_feature) */
    0x66, 0x33, 0xC0,                      /* xor eax, eax */
    0x66, 0xEF,                             /* out dx, eax */

    /* Step 6: Write FEATURES_OK */
    0xBA, 0x14, 0xF0,                      /* mov dx, 0xF014  (device_status) */
    0xB0, 0x0B,                             /* mov al, 0x0B  (ACK|DRIVER|FEATURES_OK) */
    0xEE,                                   /* out dx, al */

    /* Step 7: Read status back, verify FEATURES_OK still set */
    0xEC,                                   /* in al, dx */
    0xA8, 0x08,                             /* test al, 0x08 */
    0x74, 0x13,                             /* jz fail (+19 bytes) */

    /* Step 8: Write DRIVER_OK */
    0xB0, 0x0F,                             /* mov al, 0x0F  (ACK|DRIVER|FEATURES_OK|DRIVER_OK) */
    0xEE,                                   /* out dx, al */

    /* Step 9: Read num_pages from device config (BAR3 @ 0xF200) */
    0xBA, 0x00, 0xF2,                      /* mov dx, 0xF200  (num_pages) */
    0x66, 0xED,                             /* in eax, dx */
    0x66, 0x85, 0xC0,                      /* test eax, eax */
    0x75, 0x06,                             /* jnz fail (+6 bytes) */

    /* Output 'B' for success (Balloon) */
    0xB0, 0x42,                             /* mov al, 'B' */
    0xE6, 0xE9,                             /* out 0xE9, al */
    0xFA,                                   /* cli */
    0xF4,                                   /* hlt */

    /* fail: */
    0xB0, 0x46,                             /* mov al, 'F' */
    0xE6, 0xE9,                             /* out 0xE9, al */
    0xFA,                                   /* cli */
    0xF4,                                   /* hlt */
};

void device_get_balloon_init_test_guest(const uint8_t **code_out, size_t *size_out)
{
    *code_out = balloon_init_test_guest_code;
    *size_out = sizeof(balloon_init_test_guest_code);
}

/**
 * VirtIO-net loopback test guest bytecode
 *
 * Performs VirtIO init dance on net device at BAR0=0xE000 (PCI slot 3),
 * sets up RX queue 0 (desc=0x8000, avail=0x8100, used=0x8200) and
 * TX queue 1 (desc=0x8300, avail=0x8400, used=0x8500), kicks TX queue.
 *
 * The C test function pre-populates descriptor rings at 0x8000-0x8FFF
 * with a TX packet containing "LOOP" payload. Loopback should echo it
 * into the RX queue.
 *
 * Verification: RX used idx at 0x8202 must be 1,
 *               RX payload at 0x870C must be 'L'.
 *
 * Success: outputs 'L', Failure: outputs 'F'
 */
static const uint8_t net_loopback_test_guest_code[] = {
    /* ========== VirtIO Init Dance (BAR0 = 0xE000) ========== */
    /* Step 1: Reset — write 0 to device_status (offset 0x14) */
    0xBA, 0x14, 0xE0,                      /* mov dx, 0xE014 */
    0xB0, 0x00,                             /* mov al, 0 */
    0xEE,                                   /* out dx, al */

    /* Step 2: ACKNOWLEDGE */
    0xB0, 0x01,                             /* mov al, 1 */
    0xEE,                                   /* out dx, al */

    /* Step 3: DRIVER */
    0xB0, 0x03,                             /* mov al, 3 */
    0xEE,                                   /* out dx, al */

    /* Step 4: Read device features (select page 0) */
    0xBA, 0x00, 0xE0,                      /* mov dx, 0xE000 */
    0x66, 0x33, 0xC0,                      /* xor eax, eax */
    0x66, 0xEF,                             /* out dx, eax */
    0xBA, 0x04, 0xE0,                      /* mov dx, 0xE004 */
    0x66, 0xED,                             /* in eax, dx */

    /* Step 5: Write driver features (accept none) */
    0xBA, 0x08, 0xE0,                      /* mov dx, 0xE008 */
    0x66, 0x33, 0xC0,                      /* xor eax, eax */
    0x66, 0xEF,                             /* out dx, eax */
    0xBA, 0x0C, 0xE0,                      /* mov dx, 0xE00C */
    0x66, 0x33, 0xC0,                      /* xor eax, eax */
    0x66, 0xEF,                             /* out dx, eax */

    /* Step 6: Write FEATURES_OK (0x0B = ACK|DRIVER|FEATURES_OK) */
    0xBA, 0x14, 0xE0,                      /* mov dx, 0xE014 */
    0xB0, 0x0B,                             /* mov al, 0x0B */
    0xEE,                                   /* out dx, al */

    /* Step 7: Read status back, verify FEATURES_OK still set */
    0xEC,                                   /* in al, dx */
    0xA8, 0x08,                             /* test al, 0x08 */
    0x0F, 0x84, 0xBE, 0x00,                /* jz fail (near jump) */

    /* Step 8: Write DRIVER_OK (0x0F) */
    0xB0, 0x0F,                             /* mov al, 0x0F */
    0xEE,                                   /* out dx, al */

    /* ========== Setup RX Queue 0 ========== */
    /* queue_select = 0 */
    0xBA, 0x16, 0xE0,                      /* mov dx, 0xE016 */
    0x33, 0xC0,                             /* xor ax, ax */
    0xEF,                                   /* out dx, ax */

    /* queue_size = 16 */
    0xBA, 0x18, 0xE0,                      /* mov dx, 0xE018 */
    0xB8, 0x10, 0x00,                      /* mov ax, 16 */
    0xEF,                                   /* out dx, ax */

    /* queue_desc_lo = 0x8000 */
    0xBA, 0x20, 0xE0,                      /* mov dx, 0xE020 */
    0x66, 0xB8, 0x00, 0x80, 0x00, 0x00,   /* mov eax, 0x8000 */
    0x66, 0xEF,                             /* out dx, eax */

    /* queue_desc_hi = 0 */
    0xBA, 0x24, 0xE0,                      /* mov dx, 0xE024 */
    0x66, 0x33, 0xC0,                      /* xor eax, eax */
    0x66, 0xEF,                             /* out dx, eax */

    /* queue_avail_lo = 0x8100 */
    0xBA, 0x28, 0xE0,                      /* mov dx, 0xE028 */
    0x66, 0xB8, 0x00, 0x81, 0x00, 0x00,   /* mov eax, 0x8100 */
    0x66, 0xEF,                             /* out dx, eax */

    /* queue_avail_hi = 0 */
    0xBA, 0x2C, 0xE0,                      /* mov dx, 0xE02C */
    0x66, 0x33, 0xC0,                      /* xor eax, eax */
    0x66, 0xEF,                             /* out dx, eax */

    /* queue_used_lo = 0x8200 */
    0xBA, 0x30, 0xE0,                      /* mov dx, 0xE030 */
    0x66, 0xB8, 0x00, 0x82, 0x00, 0x00,   /* mov eax, 0x8200 */
    0x66, 0xEF,                             /* out dx, eax */

    /* queue_used_hi = 0 */
    0xBA, 0x34, 0xE0,                      /* mov dx, 0xE034 */
    0x66, 0x33, 0xC0,                      /* xor eax, eax */
    0x66, 0xEF,                             /* out dx, eax */

    /* queue_enable = 1 */
    0xBA, 0x1C, 0xE0,                      /* mov dx, 0xE01C */
    0xB8, 0x01, 0x00,                      /* mov ax, 1 */
    0xEF,                                   /* out dx, ax */

    /* ========== Setup TX Queue 1 ========== */
    /* queue_select = 1 */
    0xBA, 0x16, 0xE0,                      /* mov dx, 0xE016 */
    0xB8, 0x01, 0x00,                      /* mov ax, 1 */
    0xEF,                                   /* out dx, ax */

    /* queue_size = 16 */
    0xBA, 0x18, 0xE0,                      /* mov dx, 0xE018 */
    0xB8, 0x10, 0x00,                      /* mov ax, 16 */
    0xEF,                                   /* out dx, ax */

    /* queue_desc_lo = 0x8300 */
    0xBA, 0x20, 0xE0,                      /* mov dx, 0xE020 */
    0x66, 0xB8, 0x00, 0x83, 0x00, 0x00,   /* mov eax, 0x8300 */
    0x66, 0xEF,                             /* out dx, eax */

    /* queue_desc_hi = 0 */
    0xBA, 0x24, 0xE0,                      /* mov dx, 0xE024 */
    0x66, 0x33, 0xC0,                      /* xor eax, eax */
    0x66, 0xEF,                             /* out dx, eax */

    /* queue_avail_lo = 0x8400 */
    0xBA, 0x28, 0xE0,                      /* mov dx, 0xE028 */
    0x66, 0xB8, 0x00, 0x84, 0x00, 0x00,   /* mov eax, 0x8400 */
    0x66, 0xEF,                             /* out dx, eax */

    /* queue_avail_hi = 0 */
    0xBA, 0x2C, 0xE0,                      /* mov dx, 0xE02C */
    0x66, 0x33, 0xC0,                      /* xor eax, eax */
    0x66, 0xEF,                             /* out dx, eax */

    /* queue_used_lo = 0x8500 */
    0xBA, 0x30, 0xE0,                      /* mov dx, 0xE030 */
    0x66, 0xB8, 0x00, 0x85, 0x00, 0x00,   /* mov eax, 0x8500 */
    0x66, 0xEF,                             /* out dx, eax */

    /* queue_used_hi = 0 */
    0xBA, 0x34, 0xE0,                      /* mov dx, 0xE034 */
    0x66, 0x33, 0xC0,                      /* xor eax, eax */
    0x66, 0xEF,                             /* out dx, eax */

    /* queue_enable = 1 */
    0xBA, 0x1C, 0xE0,                      /* mov dx, 0xE01C */
    0xB8, 0x01, 0x00,                      /* mov ax, 1 */
    0xEF,                                   /* out dx, ax */

    /* ========== Kick TX Queue ========== */
    /* Notify BAR2 offset = queue_idx * 4 = 0xE104 for TX (queue 1) */
    0xBA, 0x04, 0xE1,                      /* mov dx, 0xE104 */
    0xB8, 0x01, 0x00,                      /* mov ax, 1 */
    0xEF,                                   /* out dx, ax */

    /* ========== Verify RX Loopback ========== */
    /* Read RX used ring idx at 0x8202, must be 1 */
    0xBE, 0x02, 0x82,                      /* mov si, 0x8202 */
    0x8B, 0x04,                             /* mov ax, [si] */
    0x3D, 0x01, 0x00,                      /* cmp ax, 1 */
    0x75, 0x0F,                             /* jne fail */

    /* Read RX payload at 0x870C (after 12-byte VirtIO-net hdr) */
    0xBE, 0x0C, 0x87,                      /* mov si, 0x870C */
    0x8A, 0x04,                             /* mov al, [si] */
    0x3C, 0x4C,                             /* cmp al, 'L' (0x4C) */
    0x75, 0x06,                             /* jne fail */

    /* ========== Success ========== */
    0xB0, 0x4C,                             /* mov al, 'L' */
    0xE6, 0xE9,                             /* out 0xE9, al */
    0xFA,                                   /* cli */
    0xF4,                                   /* hlt */

    /* ========== Fail ========== */
    0xB0, 0x46,                             /* mov al, 'F' */
    0xE6, 0xE9,                             /* out 0xE9, al */
    0xFA,                                   /* cli */
    0xF4,                                   /* hlt */
};

void device_get_net_loopback_test_guest(const uint8_t **code_out, size_t *size_out)
{
    *code_out = net_loopback_test_guest_code;
    *size_out = sizeof(net_loopback_test_guest_code);
}

pci_host_t *device_get_pci_host(void)
{
    return g_pci_host;
}

void device_shutdown(void)
{
    if (!g_devices_initialized) {
        return;
    }

    if (g_pci_host) {
        pci_host_destroy(g_pci_host);
        g_pci_host = NULL;
    }
    pio_shutdown();
    mmio_shutdown();
    g_devices_initialized = false;
    kprintf("[DEVICE] Device subsystem shut down\n");
}
