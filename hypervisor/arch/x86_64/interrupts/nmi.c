// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
/*
 * QuantaVirt Hypervisor - Non-Maskable Interrupt (NMI) Handling
 *
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Handles Non-Maskable Interrupts including:
 *   - NMI watchdog: periodic NMI to detect stuck/hung CPUs
 *   - Hardware error NMIs (memory parity, I/O channel check)
 *   - External NMIs (e.g., crash dump button)
 *   - Machine Check Exception integration
 *
 * NMIs use a dedicated IST stack (IST2) to guarantee a clean stack even
 * if the kernel stack is corrupted. NMI handling must be reentrant-safe
 * because NMIs can nest on x86-64.
 *
 * Reference: Intel SDM Volume 3A, Section 6.7 - Nonmaskable Interrupt (NMI)
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/compiler.h>
#include <quantavirt/debug.h>
#include <quantavirt/mm.h>
#include <asm/x86_64/cpu.h>
#include <asm/x86_64/io.h>
#include <asm/x86_64/msr.h>
#include "idt.h"

/* ===========================================================================
 * Constants
 * =========================================================================== */

/* System Control Port B (for determining NMI source) */
#define PORT_SYSTEM_CTRL_B      0x61

/* Bits in System Control Port B */
#define SYSCTRL_TMR2_OUT        (1 << 5)    /* Timer 2 output */
#define SYSCTRL_IOCHK_NMI       (1 << 6)    /* I/O Channel Check NMI */
#define SYSCTRL_PARITY_NMI      (1 << 7)    /* Memory Parity Error NMI */

/* NMI control port */
#define PORT_NMI_CTRL           0x70
#define NMI_DISABLE_BIT         0x80

/* NMI sources */
#define NMI_SRC_UNKNOWN         0
#define NMI_SRC_WATCHDOG        1
#define NMI_SRC_HARDWARE        2
#define NMI_SRC_EXTERNAL        3
#define NMI_SRC_MCE             4

/* Watchdog configuration */
#define NMI_WATCHDOG_THRESHOLD  5000000000ULL   /* 5 seconds in TSC ticks (approx) */

/* Maximum registered NMI callbacks */
#define NMI_CALLBACK_MAX        16

/* ===========================================================================
 * NMI Callback Descriptor
 * =========================================================================== */

typedef int (*nmi_callback_t)(uint32_t source, void *data);

typedef struct {
    nmi_callback_t  handler;
    void           *data;
    const char     *name;
    uint32_t        source_mask;    /* Bitmask of NMI_SRC_* this callback wants */
    bool            active;
} nmi_callback_desc_t;

/* ===========================================================================
 * Module State
 * =========================================================================== */

static nmi_callback_desc_t nmi_callbacks[NMI_CALLBACK_MAX];
static uint32_t nmi_callback_count;

/* NMI statistics */
static volatile uint64_t nmi_count;
static volatile uint64_t nmi_watchdog_count;
static volatile uint64_t nmi_hardware_count;
static volatile uint64_t nmi_external_count;
static volatile uint64_t nmi_unknown_count;

/* NMI watchdog state (per-CPU in a real SMP system; simplified here) */
static volatile uint64_t nmi_watchdog_last_tsc;
static volatile bool     nmi_watchdog_enabled;
static volatile uint64_t nmi_watchdog_check_tsc;

/* Flag to prevent recursive NMI handling */
static volatile uint32_t nmi_in_progress;

static bool nmi_initialized;

/* ===========================================================================
 * NMI Source Detection
 * =========================================================================== */

/**
 * nmi_detect_source - Determine the source of an NMI
 *
 * Reads the System Control Port B to check for hardware-reported NMI
 * sources (memory parity, I/O channel check). If no hardware source
 * is found, checks the watchdog state.
 *
 * Returns one of the NMI_SRC_* constants.
 */
static uint32_t nmi_detect_source(void)
{
    uint8_t status;

    /* Read System Control Port B for hardware NMI sources */
    status = inb(PORT_SYSTEM_CTRL_B);

    if (status & SYSCTRL_PARITY_NMI) {
        pr_emerg("NMI: memory parity error detected (port 0x61 = 0x%02x)\n",
                 status);
        /* Clear parity error by toggling bit */
        outb(PORT_SYSTEM_CTRL_B, status | SYSCTRL_PARITY_NMI);
        outb(PORT_SYSTEM_CTRL_B, status & ~SYSCTRL_PARITY_NMI);
        return NMI_SRC_HARDWARE;
    }

    if (status & SYSCTRL_IOCHK_NMI) {
        pr_emerg("NMI: I/O channel check error (port 0x61 = 0x%02x)\n",
                 status);
        outb(PORT_SYSTEM_CTRL_B, status | SYSCTRL_IOCHK_NMI);
        outb(PORT_SYSTEM_CTRL_B, status & ~SYSCTRL_IOCHK_NMI);
        return NMI_SRC_HARDWARE;
    }

    /* Check if this is a watchdog NMI */
    if (nmi_watchdog_enabled) {
        uint64_t now = rdtsc();
        uint64_t delta = now - nmi_watchdog_last_tsc;

        if (delta > NMI_WATCHDOG_THRESHOLD) {
            return NMI_SRC_WATCHDOG;
        }

        /* Update last check time */
        nmi_watchdog_check_tsc = now;
        return NMI_SRC_WATCHDOG;
    }

    return NMI_SRC_UNKNOWN;
}

/* ===========================================================================
 * NMI Dispatch
 * =========================================================================== */

/**
 * nmi_dispatch_callbacks - Invoke registered NMI callbacks
 * @source: Detected NMI source
 *
 * Returns the number of callbacks that handled the NMI.
 */
static int nmi_dispatch_callbacks(uint32_t source)
{
    int handled = 0;
    uint32_t i;

    for (i = 0; i < nmi_callback_count; i++) {
        nmi_callback_desc_t *cb = &nmi_callbacks[i];

        if (!cb->active)
            continue;

        /* Check if this callback wants this source type */
        if (cb->source_mask & (1U << source)) {
            int ret = cb->handler(source, cb->data);
            if (ret == 0)
                handled++;
        }
    }

    return handled;
}

/* ===========================================================================
 * NMI Watchdog
 * =========================================================================== */

/**
 * nmi_watchdog_check - Check for stuck CPUs via the NMI watchdog
 *
 * Called when an NMI is identified as a watchdog tick. Compares the
 * current TSC against the last recorded activity to detect hung CPUs.
 */
static void nmi_watchdog_check(void)
{
    uint64_t now = rdtsc();
    uint64_t delta;

    nmi_watchdog_count++;

    delta = now - nmi_watchdog_last_tsc;

    if (delta > NMI_WATCHDOG_THRESHOLD * 2) {
        pr_emerg("NMI: watchdog detected stuck CPU! delta=%llu ticks\n",
                 delta);
        pr_emerg("NMI: last activity at TSC=%llu, now=%llu\n",
                 nmi_watchdog_last_tsc, now);

        /* Dump CPU state for debugging */
        pr_emerg("NMI: CR3=0x%016llx RFLAGS=0x%016llx\n",
                 read_cr3(), read_rflags());

        /* Dispatch to callbacks for potential recovery or crash dump */
        nmi_dispatch_callbacks(NMI_SRC_WATCHDOG);
    }

    nmi_watchdog_last_tsc = now;
}

/* ===========================================================================
 * Core NMI Handler (registered with IDT)
 * =========================================================================== */

/**
 * nmi_handler - Top-level NMI handler called from IDT vector 2
 * @vector: Always EXCEPTION_NMI (2)
 * @error_code: Always 0 for NMI
 * @frame: Interrupt frame
 *
 * Detects the NMI source, updates statistics, and dispatches to the
 * appropriate sub-handler or registered callbacks.
 */
static void nmi_handler(uint8_t vector, uint64_t error_code, void *frame)
{
    uint32_t source;
    int handled;

    (void)vector;
    (void)error_code;

    /* Guard against recursive NMIs */
    if (__sync_lock_test_and_set(&nmi_in_progress, 1)) {
        /* Nested NMI - very limited handling */
        pr_emerg("NMI: nested NMI detected!\n");
        return;
    }

    nmi_count++;
    source = nmi_detect_source();

    /* Update per-source statistics */
    switch (source) {
    case NMI_SRC_WATCHDOG:
        nmi_watchdog_check();
        break;

    case NMI_SRC_HARDWARE:
        nmi_hardware_count++;
        pr_emerg("NMI: hardware error NMI #%llu\n", nmi_hardware_count);
        break;

    case NMI_SRC_EXTERNAL:
        nmi_external_count++;
        pr_info("NMI: external NMI #%llu\n", nmi_external_count);
        break;

    case NMI_SRC_MCE:
        /* Machine Check is handled by #MC (vector 18) in most cases,
         * but some platforms signal it via NMI first */
        pr_emerg("NMI: machine check related NMI\n");
        break;

    default:
        nmi_unknown_count++;
        pr_debug("NMI: unknown source NMI #%llu\n", nmi_unknown_count);
        break;
    }

    /* Dispatch to registered callbacks */
    handled = nmi_dispatch_callbacks(source);

    if (!handled && source == NMI_SRC_UNKNOWN) {
        pr_debug("NMI: unhandled NMI (total=%llu)\n", nmi_count);
    }

    /* Print frame info for hardware NMIs */
    if (source == NMI_SRC_HARDWARE && frame) {
        interrupt_frame_t *ctx = (interrupt_frame_t *)frame;
        pr_emerg("NMI: RIP=0x%016llx RSP=0x%016llx RFLAGS=0x%016llx\n",
                 ctx->rip, ctx->rsp, ctx->rflags);
    }

    __sync_lock_release(&nmi_in_progress);
}

/* ===========================================================================
 * Public API: Initialization
 * =========================================================================== */

/**
 * nmi_init - Initialize the NMI handling subsystem
 *
 * Registers the NMI handler with IDT vector 2 (which uses IST2 for
 * a dedicated stack). Initializes the watchdog state.
 *
 * Returns 0 on success.
 */
int nmi_init(void)
{
    int ret;

    if (nmi_initialized) {
        pr_warn("NMI: already initialized\n");
        return -EALREADY;
    }

    pr_info("NMI: initializing NMI handler subsystem\n");

    /* Clear state */
    memset(nmi_callbacks, 0, sizeof(nmi_callbacks));
    nmi_callback_count = 0;
    nmi_count = 0;
    nmi_watchdog_count = 0;
    nmi_hardware_count = 0;
    nmi_external_count = 0;
    nmi_unknown_count = 0;
    nmi_in_progress = 0;

    /* Initialize watchdog state */
    nmi_watchdog_last_tsc = rdtsc();
    nmi_watchdog_check_tsc = nmi_watchdog_last_tsc;
    nmi_watchdog_enabled = false;

    /* Register NMI handler for IDT vector 2 */
    ret = idt_register_handler(EXCEPTION_NMI, nmi_handler);
    if (ret != 0) {
        pr_err("NMI: failed to register IDT handler: %d\n", ret);
        return ret;
    }

    nmi_initialized = true;
    pr_info("NMI: handler registered on vector %u (IST2)\n", EXCEPTION_NMI);

    return 0;
}

/* ===========================================================================
 * Public API: NMI Callback Registration
 * =========================================================================== */

/**
 * nmi_register_callback - Register a callback for NMI events
 * @handler:     Callback function
 * @data:        Opaque data passed to callback
 * @name:        Descriptive name
 * @source_mask: Bitmask of NMI_SRC_* sources this callback handles
 *
 * Returns 0 on success.
 */
int nmi_register_callback(nmi_callback_t handler, void *data,
                           const char *name, uint32_t source_mask)
{
    uint32_t i;

    if (!handler)
        return -EINVAL;

    if (!nmi_initialized)
        return -EAGAIN;

    /* Find a free slot */
    for (i = 0; i < NMI_CALLBACK_MAX; i++) {
        if (!nmi_callbacks[i].active) {
            nmi_callbacks[i].handler = handler;
            nmi_callbacks[i].data = data;
            nmi_callbacks[i].name = name;
            nmi_callbacks[i].source_mask = source_mask;
            WRITE_ONCE(nmi_callbacks[i].active, true);

            if (i >= nmi_callback_count)
                nmi_callback_count = i + 1;

            pr_info("NMI: registered callback '%s' (mask=0x%x)\n",
                    name ? name : "(unnamed)", source_mask);
            return 0;
        }
    }

    pr_err("NMI: no free callback slots (max %u)\n", NMI_CALLBACK_MAX);
    return -ENOSPC;
}

/**
 * nmi_unregister_callback - Remove a previously registered NMI callback
 * @handler: Callback function to remove
 * @data:    Data pointer used during registration
 */
void nmi_unregister_callback(nmi_callback_t handler, void *data)
{
    uint32_t i;

    for (i = 0; i < nmi_callback_count; i++) {
        if (nmi_callbacks[i].handler == handler &&
            nmi_callbacks[i].data == data) {
            pr_info("NMI: unregistered callback '%s'\n",
                    nmi_callbacks[i].name ? nmi_callbacks[i].name : "(unnamed)");
            WRITE_ONCE(nmi_callbacks[i].active, false);
            nmi_callbacks[i].handler = NULL;
            nmi_callbacks[i].data = NULL;
            nmi_callbacks[i].name = NULL;
            nmi_callbacks[i].source_mask = 0;
            return;
        }
    }

    pr_warn("NMI: callback not found for removal\n");
}

/* ===========================================================================
 * Public API: NMI Watchdog Control
 * =========================================================================== */

/**
 * nmi_watchdog_enable - Enable the NMI watchdog timer
 *
 * The watchdog detects CPUs that are stuck by sending periodic NMIs
 * and checking for forward progress.
 */
void nmi_watchdog_enable(void)
{
    nmi_watchdog_last_tsc = rdtsc();
    WRITE_ONCE(nmi_watchdog_enabled, true);
    pr_info("NMI: watchdog enabled\n");
}

/**
 * nmi_watchdog_disable - Disable the NMI watchdog timer
 */
void nmi_watchdog_disable(void)
{
    WRITE_ONCE(nmi_watchdog_enabled, false);
    pr_info("NMI: watchdog disabled\n");
}

/**
 * nmi_watchdog_touch - Reset the watchdog timer
 *
 * Called periodically by the kernel to indicate forward progress.
 * This prevents the watchdog from falsely triggering.
 */
void nmi_watchdog_touch(void)
{
    WRITE_ONCE(nmi_watchdog_last_tsc, rdtsc());
}

/**
 * nmi_watchdog_is_enabled - Check if the NMI watchdog is active
 */
bool nmi_watchdog_is_enabled(void)
{
    return READ_ONCE(nmi_watchdog_enabled);
}

/* ===========================================================================
 * Public API: NMI Control
 * =========================================================================== */

/**
 * nmi_enable - Enable NMI delivery at the chipset level
 *
 * Clears the NMI disable bit on port 0x70 (CMOS/RTC address port).
 */
void nmi_enable(void)
{
    uint8_t val = inb(PORT_NMI_CTRL);
    outb(PORT_NMI_CTRL, val & ~NMI_DISABLE_BIT);
    pr_debug("NMI: delivery enabled\n");
}

/**
 * nmi_disable - Suppress NMI delivery at the chipset level
 *
 * Sets the NMI disable bit on port 0x70. This does NOT mask NMIs
 * from the CPU perspective; it prevents the chipset from generating them.
 */
void nmi_disable(void)
{
    uint8_t val = inb(PORT_NMI_CTRL);
    outb(PORT_NMI_CTRL, val | NMI_DISABLE_BIT);
    pr_debug("NMI: delivery disabled at chipset\n");
}

/* ===========================================================================
 * Public API: Panic
 * =========================================================================== */

/**
 * nmi_panic - Emergency halt triggered by unrecoverable NMI
 * @reason: Human-readable description of the panic cause
 *
 * This function never returns. It disables interrupts, prints diagnostic
 * information, and halts the CPU.
 */
void __noreturn nmi_panic(const char *reason)
{
    cpu_disable_interrupts();

    pr_emerg("========================================\n");
    pr_emerg("NMI PANIC: %s\n", reason ? reason : "unspecified");
    pr_emerg("========================================\n");
    pr_emerg("NMI: total=%llu watchdog=%llu hw=%llu ext=%llu unknown=%llu\n",
             nmi_count, nmi_watchdog_count, nmi_hardware_count,
             nmi_external_count, nmi_unknown_count);
    pr_emerg("NMI: CR0=0x%016llx CR3=0x%016llx CR4=0x%016llx\n",
             read_cr0(), read_cr3(), read_cr4());
    pr_emerg("NMI: RFLAGS=0x%016llx TSC=%llu\n", read_rflags(), rdtsc());
    pr_emerg("NMI: system halted\n");

    for (;;)
        cpu_halt();
}

/* ===========================================================================
 * Diagnostics
 * =========================================================================== */

/**
 * nmi_dump_stats - Print NMI subsystem statistics
 */
void nmi_dump_stats(void)
{
    uint32_t i;

    pr_info("NMI: statistics:\n");
    pr_info("  Total NMIs    : %llu\n", nmi_count);
    pr_info("  Watchdog NMIs : %llu\n", nmi_watchdog_count);
    pr_info("  Hardware NMIs : %llu\n", nmi_hardware_count);
    pr_info("  External NMIs : %llu\n", nmi_external_count);
    pr_info("  Unknown NMIs  : %llu\n", nmi_unknown_count);
    pr_info("  Watchdog      : %s\n",
            nmi_watchdog_enabled ? "enabled" : "disabled");

    pr_info("NMI: registered callbacks:\n");
    for (i = 0; i < nmi_callback_count; i++) {
        if (nmi_callbacks[i].active) {
            pr_info("  [%u] '%s' mask=0x%x\n", i,
                    nmi_callbacks[i].name ? nmi_callbacks[i].name : "(unnamed)",
                    nmi_callbacks[i].source_mask);
        }
    }
}
