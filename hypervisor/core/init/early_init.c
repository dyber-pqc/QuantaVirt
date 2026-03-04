/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - Early Initialization
 *
 * First-stage initialization that runs before the heap or most
 * subsystems are available. Sets up serial console, parses command
 * line, detects CPU features, and initializes the page allocator.
 */

#include <quantavirt/types.h>
#include <quantavirt/debug.h>

/* Serial console port */
#define SERIAL_PORT     0x3F8
#define SERIAL_BAUD     115200
#define SERIAL_CLOCK    1843200

/* ===========================================================================
 * Serial Console Setup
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
 * early_serial_init - Initialize 16550 UART for early console output
 */
static int early_serial_init(void)
{
    uint16_t divisor = SERIAL_CLOCK / (SERIAL_BAUD * 16);

    outb(SERIAL_PORT + 1, 0x00);  /* Disable interrupts */
    outb(SERIAL_PORT + 3, 0x80);  /* Enable DLAB */
    outb(SERIAL_PORT + 0, (uint8_t)(divisor & 0xFF));  /* Divisor low */
    outb(SERIAL_PORT + 1, (uint8_t)(divisor >> 8));    /* Divisor high */
    outb(SERIAL_PORT + 3, 0x03);  /* 8N1, disable DLAB */
    outb(SERIAL_PORT + 2, 0xC7);  /* Enable FIFO, clear, 14-byte threshold */
    outb(SERIAL_PORT + 4, 0x0B);  /* IRQs enabled, RTS/DSR set */

    /* Test the serial port */
    outb(SERIAL_PORT + 4, 0x1E);  /* Loopback mode */
    outb(SERIAL_PORT + 0, 0xAE);  /* Test byte */

    if (inb(SERIAL_PORT + 0) != 0xAE)
        return -19; /* -ENODEV */

    outb(SERIAL_PORT + 4, 0x0F);  /* Normal operation */
    return 0;
}

/**
 * early_serial_putchar - Write a single character to serial port
 */
static void early_serial_putchar(char c)
{
    /* Wait for transmit buffer empty */
    while (!(inb(SERIAL_PORT + 5) & 0x20))
        ;

    outb(SERIAL_PORT, (uint8_t)c);

    /* Add CR before LF for terminal compatibility */
    if (c == '\n') {
        while (!(inb(SERIAL_PORT + 5) & 0x20))
            ;
        outb(SERIAL_PORT, '\r');
    }
}

/**
 * early_printk - Minimal printk for early boot messages
 * @msg: Null-terminated string to output
 */
static void early_printk(const char *msg)
{
    while (*msg)
        early_serial_putchar(*msg++);
}

/* ===========================================================================
 * BSS Clearing
 * =========================================================================== */

/* Linker-provided BSS section boundaries */
extern char __bss_start[];
extern char __bss_end[];

/**
 * early_clear_bss - Zero the BSS section
 *
 * Must run before any static/global variables are used.
 */
static void early_clear_bss(void)
{
    char *p = __bss_start;

    while (p < __bss_end)
        *p++ = 0;
}

/* ===========================================================================
 * CPU Feature Detection (minimal)
 * =========================================================================== */

static inline void cpuid(uint32_t leaf, uint32_t *eax, uint32_t *ebx,
                          uint32_t *ecx, uint32_t *edx)
{
    __asm__ volatile("cpuid"
                     : "=a"(*eax), "=b"(*ebx), "=c"(*ecx), "=d"(*edx)
                     : "a"(leaf), "c"(0));
}

typedef struct early_cpu_info {
    char vendor[13];
    uint32_t family;
    uint32_t model;
    uint32_t stepping;
    bool has_vmx;
    bool has_svm;
    bool has_x2apic;
    bool has_tsc;
    bool has_sse2;
} early_cpu_info_t;

static early_cpu_info_t g_early_cpu;

static void early_detect_cpu(void)
{
    uint32_t eax, ebx, ecx, edx;
    uint32_t *vendor;

    /* Get vendor string */
    cpuid(0, &eax, &ebx, &ecx, &edx);
    vendor = (uint32_t *)g_early_cpu.vendor;
    vendor[0] = ebx;
    vendor[1] = edx;
    vendor[2] = ecx;
    g_early_cpu.vendor[12] = '\0';

    /* Get family/model/stepping */
    cpuid(1, &eax, &ebx, &ecx, &edx);
    g_early_cpu.stepping = eax & 0xF;
    g_early_cpu.model = (eax >> 4) & 0xF;
    g_early_cpu.family = (eax >> 8) & 0xF;

    if (g_early_cpu.family == 0xF)
        g_early_cpu.family += (eax >> 20) & 0xFF;
    if (g_early_cpu.family >= 6)
        g_early_cpu.model += ((eax >> 16) & 0xF) << 4;

    g_early_cpu.has_vmx = (ecx & (1 << 5)) != 0;
    g_early_cpu.has_x2apic = (ecx & (1 << 21)) != 0;
    g_early_cpu.has_tsc = (edx & (1 << 4)) != 0;
    g_early_cpu.has_sse2 = (edx & (1 << 26)) != 0;

    /* Check for SVM (AMD-V) */
    cpuid(0x80000001, &eax, &ebx, &ecx, &edx);
    g_early_cpu.has_svm = (ecx & (1 << 2)) != 0;
}

/* ===========================================================================
 * Early Initialization Entry Point
 * =========================================================================== */

/* Forward declarations for subsystem init */
extern int cmdline_parse(const char *cmdline);
extern void printf_set_output(void (*fn)(char));
extern int clocksource_init(void);
extern int tsc_init(void);

/**
 * early_init - First-stage hypervisor initialization
 * @cmdline: Boot command line string (may be NULL)
 *
 * Called from the boot entry point before heap/memory management
 * is available. Sets up minimal infrastructure needed by later
 * initialization stages.
 *
 * Returns 0 on success, negative on fatal error.
 */
int early_init(const char *cmdline)
{
    int ret;

    /* Zero BSS */
    early_clear_bss();

    /* Set up serial console */
    ret = early_serial_init();
    if (ret == 0) {
        printf_set_output(early_serial_putchar);
        early_printk("QuantaVirt Hypervisor early init\n");
    }

    /* Detect CPU */
    early_detect_cpu();
    pr_info("early: CPU vendor=%s family=%u model=%u stepping=%u",
            g_early_cpu.vendor, g_early_cpu.family,
            g_early_cpu.model, g_early_cpu.stepping);

    /* Check for hardware virtualization support */
    if (!g_early_cpu.has_vmx && !g_early_cpu.has_svm) {
        pr_err("early: no hardware virtualization support (VMX/SVM) detected");
        return -95; /* -EOPNOTSUPP */
    }

    if (g_early_cpu.has_vmx)
        pr_info("early: Intel VMX supported");
    if (g_early_cpu.has_svm)
        pr_info("early: AMD SVM supported");

    /* Parse command line */
    if (cmdline)
        cmdline_parse(cmdline);

    /* Initialize clocksource framework and TSC */
    clocksource_init();
    tsc_init();

    pr_info("early: initialization complete");
    return 0;
}

/**
 * early_get_cpu_info - Get CPU info detected during early init
 */
const early_cpu_info_t *early_get_cpu_info(void)
{
    return &g_early_cpu;
}
