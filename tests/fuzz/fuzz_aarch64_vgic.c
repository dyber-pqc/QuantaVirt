/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt - libFuzzer harness: AArch64 virtual GICv3 and the guest DTB
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Everything a guest can make the virtual GIC (hypervisor/arch/aarch64/
 * gic/vgic.c) do, in any order the input picks, over 1-8 vCPUs: any
 * distributor or redistributor access (any offset, size 1/2/4/8, read or
 * write, including just past the regions), ICC_SGI1R_EL1 writes,
 * interrupts injected from outside (SPIs, PPIs, hardware-backed ones), and
 * vCPUs entering and leaving the guest, which in the meantime acknowledges
 * and completes what is in its list registers. Checked after every step:
 *
 *   - an interrupt sits in at most one list register of all the vCPUs
 *     (a private one: of its own vCPU), and the LR a vCPU is given holds
 *     the INTID whose state points back at it
 *   - a read returns no bits beyond its size; accesses outside the GIC's
 *     frames are refused
 *   - SGIs and SPI routes only ever name vCPUs that exist, and an SGI with
 *     IRM = 1 never targets its sender
 *   - the hardware-backed SPI callback gets an SPI and an existing vCPU
 *
 * A second mode reads a guest DTB (vm/fdt.c's vm_fdt_virt) that the input
 * has corrupted: fdt_get_prop() must return NULL or a property that lies
 * wholly inside the blob, whatever the header and offsets say.
 *
 * Runs on the build host through tests/unit/aarch64_host.h.
 */

#include "../unit/aarch64_host.h"

#include "../../hypervisor/arch/aarch64/gic/vgic.c"
#include "../../hypervisor/arch/aarch64/vm/fdt.c"

#include <stdlib.h>

/* --- list registers: one bank a vCPU, as each runs on its own CPU ------- */

#define NR_LRS 4
static uint64_t bank[VGIC_MAX_CPUS][VGIC_MAX_LRS];
static uint32_t cur; /* the vCPU whose LRs gic_*_lr reach */

uint32_t gic_get_num_lrs(void) { return NR_LRS; }
uint32_t gic_get_num_pri_bits(void) { return 5; }
void gic_write_lr(uint32_t lr, uint64_t val) { bank[cur][lr] = val; }
uint64_t gic_read_lr(uint32_t lr) { return bank[cur][lr]; }

static vgic_t vg;
static uint32_t ncpu;

static void hw_spi(void *opaque, uint32_t intid, int enable, uint32_t target) {
    (void)opaque;
    (void)enable;
    if (intid < GIC_SPI_BASE || intid >= GIC_SPI_BASE + vg.nr_spis || target >= ncpu)
        abort();
}

/* --- input ---------------------------------------------------------------- */

typedef struct {
    const uint8_t *p;
    size_t n;
} in_t;

static uint64_t take(in_t *in, unsigned bytes) {
    uint64_t v = 0;
    for (unsigned i = 0; i < bytes; i++) {
        v |= (uint64_t)(in->n ? *in->p : 0) << (8 * i);
        if (in->n) {
            in->p++;
            in->n--;
        }
    }
    return v;
}

/* --- invariants ------------------------------------------------------------ */

#define LR_STATE(v) (((v) >> 62) & 3)
#define LR_INTID(v) ((uint32_t)((v)&0xFFFFFFFFu))

static void check_lrs(void) {
    static uint8_t spi_seen[1024];
    memset(spi_seen, 0, sizeof(spi_seen));
    for (uint32_t c = 0; c < ncpu; c++) {
        uint8_t priv_seen[VGIC_NR_PRIVATE_IRQS] = {0};
        for (uint32_t i = 0; i < NR_LRS; i++) {
            uint64_t lr = vg.cpu[c].ich_lr[i];
            if (!LR_STATE(lr))
                continue;
            uint32_t intid = LR_INTID(lr);
            vgic_irq_t *irq = vgic_get_irq(&vg, c, intid);
            if (!irq)
                abort(); /* an LR naming an interrupt that does not exist */
            if (intid < VGIC_NR_PRIVATE_IRQS) {
                if (priv_seen[intid]++)
                    abort();
            } else if (intid < 1024) {
                if (spi_seen[intid]++)
                    abort();
            }
        }
    }
    if (vg.cpu[0].pending_count > VGIC_NR_PRIVATE_IRQS + vg.nr_spis)
        abort();
}

/* After sync_to_lrs(c): the LRs it wrote are what the vGIC thinks it wrote. */
static void check_written(uint32_t c) {
    for (uint32_t i = 0; i < NR_LRS; i++) {
        if (bank[c][i] != vg.cpu[c].ich_lr[i])
            abort();
        if (!LR_STATE(bank[c][i]))
            continue;
        vgic_irq_t *irq = vgic_get_irq(&vg, c, LR_INTID(bank[c][i]));
        if (!irq || irq->lr != (int)i)
            abort();
    }
}

/* --- the guest running on vCPU c: acknowledges and completes ------------- */

static void guest_runs(uint32_t c, in_t *in) {
    uint64_t moves = take(in, 2);
    for (uint32_t i = 0; i < NR_LRS; i++, moves >>= 2) {
        uint64_t st = LR_STATE(bank[c][i]);
        uint64_t to = st;
        switch (moves & 3) {
        case 1: /* acknowledge */
            to = st & 1 ? 2 : st;
            break;
        case 2: /* acknowledge and complete, or complete */
            to = 0;
            break;
        case 3: /* level re-asserted while active (pending + active) */
            to = st == 2 ? 3 : st;
            break;
        }
        bank[c][i] = (bank[c][i] & ~(3ULL << 62)) | (to << 62);
    }
}

/* --- vGIC mode --------------------------------------------------------- */

static void run_vgic(in_t *in) {
    ncpu = 1 + (uint32_t)(take(in, 1) % VGIC_MAX_CPUS);
    uint32_t nspis = 32 * (uint32_t)(take(in, 1) % 4);
    if (vgic_create(&vg, 3, ncpu, nspis) < 0)
        abort();
    vg.hw_spi_cb = hw_spi;
    for (uint32_t c = 0; c < ncpu; c++)
        if (vgic_vcpu_init(&vg, c) < 0)
            abort();
    memset(bank, 0, sizeof(bank));
    uint8_t running[VGIC_MAX_CPUS] = {0};

    const uint64_t gicd = vg.gicd_base, gicr = vg.gicr_base;
    const uint64_t gicr_end = gicr + (uint64_t)ncpu * VGIC_GICR_STRIDE;

    for (int step = 0; step < 256 && in->n; step++) {
        uint8_t op = (uint8_t)take(in, 1);
        uint32_t c = (uint32_t)(take(in, 1) % ncpu);

        switch (op % 8) {
        case 0:
        case 1: { /* an MMIO access, distributor or redistributors */
            static const int sizes[] = {1, 2, 4, 8};
            int size = sizes[take(in, 1) & 3];
            uint64_t base = (op & 0x10) ? gicr : gicd;
            uint64_t span = (op & 0x10) ? gicr_end - gicr + 0x100 : 0x10100;
            uint64_t addr = base + take(in, 3) % span;
            if (!(op & 0x20))
                addr &= ~3ULL; /* mostly aligned */
            int inside = (addr >= gicd && addr < gicd + 0x10000) ||
                         (addr >= gicr && addr < gicr_end);
            if (op % 8 == 0) {
                uint64_t v = 0xA5A5A5A5A5A5A5A5ULL;
                int r = vgic_mmio_read(&vg, addr, &v, size);
                if (r != 0 && r != -1)
                    abort();
                if (r == 0 && size < 8 && (v >> (8 * size)))
                    abort();
                if (!inside && r == 0)
                    abort();
            } else {
                int r = vgic_mmio_write(&vg, addr, take(in, 8), size);
                if (r != 0 && r != -1)
                    abort();
                if (!inside && r == 0)
                    abort();
            }
            break;
        }
        case 2: { /* ICC_SGI1R_EL1 */
            uint64_t v = take(in, 8);
            uint32_t mask = vgic_sgi1r(&vg, c, v);
            if (ncpu < 32 && (mask >> ncpu))
                abort();
            if ((v & (1ULL << 40)) && (mask & (1u << c)))
                abort();
            break;
        }
        case 3: { /* an interrupt from outside */
            uint32_t intid = (uint32_t)(take(in, 2) % (GIC_SPI_BASE + nspis + 8));
            int level = (int)(take(in, 1) & 1);
            if (intid >= GIC_SPI_BASE)
                vgic_inject_spi(&vg, intid, level);
            else
                vgic_inject_irq(&vg, c, intid, level);
            break;
        }
        case 4: { /* back one with a physical interrupt */
            uint32_t intid = (uint32_t)(take(in, 2) % (GIC_SPI_BASE + nspis + 8));
            vgic_set_hw(&vg, c, intid, intid);
            break;
        }
        case 5: /* vCPU c enters the guest */
            if (!running[c]) {
                cur = c;
                if (vgic_sync_to_lrs(&vg, c) < 0)
                    abort();
                check_written(c);
                running[c] = 1;
            }
            break;
        case 6: /* vCPU c leaves it */
            if (running[c]) {
                guest_runs(c, in);
                cur = c;
                if (vgic_sync_from_lrs(&vg, c) < 0)
                    abort();
                running[c] = 0;
            }
            break;
        case 7: { /* the hypervisor asks around */
            if (nspis) {
                uint32_t t = vgic_spi_target(&vg, GIC_SPI_BASE + (uint32_t)(take(in, 1) % nspis));
                if (t >= ncpu)
                    abort();
            }
            (void)vgic_vcpu_has_pending(&vg, c);
            /* A maintenance interrupt is taken on the CPU running the
             * vCPU, so its list registers are the ones in the hardware. */
            if (running[c]) {
                guest_runs(c, in);
                cur = c;
                vgic_handle_maint_irq(&vg, c);
                check_written(c);
            }
            break;
        }
        }
        check_lrs();
    }
    vgic_destroy(&vg);
}

/* --- DTB mode -------------------------------------------------------------- */

static void run_fdt(in_t *in) {
    static uint8_t blob[4096];
    vm_fdt_cfg_t cfg = {
        .nr_cpus = 1 + (uint32_t)(take(in, 1) % 8),
        .mem_base = 0x48000000,
        .mem_size = 0x20000000,
        .gicd_base = 0x08000000,
        .gicr_base = 0x080A0000,
        .uart_base = 0x09000000,
        .uart_spi = 1,
        .bootargs = "console=ttyAMA0",
    };
    int n = vm_fdt_virt(blob, sizeof(blob), &cfg);
    if (n <= 0)
        abort();
    uint32_t size = (uint32_t)n;

    /* Corrupt it: the rest of the input is (offset, xor) pairs; a final
     * byte, if any, cuts the size. */
    while (in->n >= 3) {
        uint32_t off = (uint32_t)take(in, 2) % size;
        blob[off] ^= (uint8_t)take(in, 1);
    }
    if (in->n)
        size = size * (uint32_t)take(in, 1) / 255u;

    static const char *const paths[] = {"/", "/chosen", "/cpus", "/cpus/cpu@0",
                                        "/cpus/cpu@7", "/psci", "/intc@8000000",
                                        "/pl011@9000000", "/memory@48000000", "/nope",
                                        "/cpus/cpu@0/x", "//"};
    static const char *const names[] = {"compatible", "reg", "bootargs", "interrupts",
                                        "#address-cells", "phandle", "x"};
    for (unsigned i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
        for (unsigned j = 0; j < sizeof(names) / sizeof(names[0]); j++) {
            uint32_t len = 0xFFFFFFFFu;
            const uint8_t *p = fdt_get_prop(blob, size, paths[i], names[j], &len);
            if (p && (p < blob || p > blob + size || len > (uint32_t)(blob + size - p)))
                abort();
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    in_t in = {data, size};
    int base = host_pages_live;
    if (size < 1)
        return 0;
    if (take(&in, 1) & 1)
        run_fdt(&in);
    else
        run_vgic(&in);
    if (host_pages_live != base)
        abort(); /* vgic_destroy returns everything */
    return 0;
}
