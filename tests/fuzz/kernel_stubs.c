/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt - hosted stubs for fuzzing guest-facing kernel code
 * Copyright (c) 2024 Dyber, Inc.
 *
 * The fuzz harnesses link the REAL device-emulation sources (virtio core,
 * virtio-pci transport, PCI core, PIO dispatch, guest virtio-net/blk) into a
 * normal userspace binary. This file supplies the handful of kernel services
 * those sources call, backed by libc so AddressSanitizer can see every
 * allocation.
 */

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

/* ---- Memory ------------------------------------------------------------ */
void *_kzalloc(size_t size)
{
    return calloc(1, size ? size : 1);
}

void kfree(void *ptr)
{
    free(ptr);
}

/* ---- Logging (silenced; set FUZZ_VERBOSE=1 to see kernel output) ------- */
static int verbose(void)
{
    static int v = -1;
    if (v < 0) {
        const char *e = getenv("FUZZ_VERBOSE");
        v = (e && *e == '1');
    }
    return v;
}

int kprintf(const char *fmt, ...)
{
    if (!verbose())
        return 0;
    va_list ap;
    va_start(ap, fmt);
    int n = vfprintf(stderr, fmt, ap);
    va_end(ap);
    return n;
}

void qv_printk(int level, const char *fmt, ...)
{
    (void)level;
    if (!verbose())
        return;
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
}

/* ---- Locking (single-threaded harness) --------------------------------- */
void spinlock_init(void *lock) { (void)lock; }
uint64_t spinlock_lock_irqsave(void *lock) { (void)lock; return 0; }
void spinlock_unlock_irqrestore(void *lock, uint64_t flags) { (void)lock; (void)flags; }

/* ---- PCI glue not under test ------------------------------------------- */
/* BAR relocation bookkeeping: config-space only, never touches guest RAM. */
void pci_bar_update(void *dev, int bar) { (void)dev; (void)bar; }

/* Writes vendor capability structures into PCI config space only. */
void virtio_pci_setup_caps(void *dev, uint32_t b0, uint32_t b1,
                           uint32_t b2, uint32_t b3)
{
    (void)dev; (void)b0; (void)b1; (void)b2; (void)b3;
}
