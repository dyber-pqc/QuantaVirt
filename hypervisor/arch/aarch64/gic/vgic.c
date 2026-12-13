/* ===========================================================================
 * QuantaVirt Hypervisor - AArch64 Virtual GIC Implementation
 * File: hypervisor/arch/aarch64/gic/vgic.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Virtual GICv3 for guests: interrupt state (pending / active / priority /
 * enable / routing), list-register management for the GICv3 virtualization
 * extensions (ICH_LR<n>_EL2), and MMIO emulation of the distributor.
 *
 * The model:
 *  - Injection latches state in vgic_irq_t; it does not touch hardware.
 *  - vgic_sync_to_lrs() (before entering the guest) puts the highest
 *    priority pending, enabled interrupts into free LRs, refreshes LRs that
 *    already hold an interrupt, and sets ICH_HCR_EL2.UIE when some did not
 *    fit, so the guest exits when LRs drain.
 *  - vgic_sync_from_lrs() (after the guest ran) reads the LRs back: an LR
 *    the guest has completed (EOI) goes back to the pool, and a
 *    level-triggered interrupt whose line is still high is pending again.
 *  - With affinity routing (always on for this GICv3 model) the
 *    distributor's banked registers for INTIDs 0-31 are RAZ/WI; each
 *    vCPU's SGIs and PPIs are configured through its own redistributor
 *    (RD_base + SGI_base frames), emulated here too.
 *  - Guest SGIs: a write to ICC_SGI1R_EL1 traps (HCR_EL2.IMO) and comes
 *    here (vgic_sgi1r); the caller kicks the target vCPUs' CPUs.
 *  - Hardware-backed interrupts (vgic_set_hw: the virtual timer, a
 *    passed-through device's SPI) go into list registers with HW = 1, so
 *    the guest's deactivation also deactivates the physical interrupt.
 *  - The model is a GIC with one security state (GICD_CTLR.DS = 1), as
 *    QEMU's virt machine has without secure=on.
 *  - No locking here: the caller serialises (the VM lock).
 * ===========================================================================
 */

#include "gic.h"
#include "../include/aarch64_hw.h"

/* ===========================================================================
 * Helpers
 * ===========================================================================
 */

static inline void mem_zero(void *ptr, size_t size) {
    uint8_t *p = ptr;
    while (size--)
        *p++ = 0;
}

static void irq_init(vgic_irq_t *irq, uint32_t intid) {
    mem_zero(irq, sizeof(*irq));
    irq->intid = (uint16_t)intid;
    irq->priority = 0xA0;
    irq->group = 1;
    irq->lr = -1;
}

/* ===========================================================================
 * Virtual GIC Creation/Destruction
 * ===========================================================================
 */

int vgic_create(vgic_t *vgic, uint8_t version, uint32_t nr_cpus,
                uint32_t nr_spis) {
    if (!vgic || version < 3 || nr_cpus == 0 || nr_cpus > VGIC_MAX_CPUS ||
        nr_spis > GIC_MAX_IRQS - GIC_SPI_BASE) {
        return -1;
    }

    mem_zero(vgic, sizeof(vgic_t));

    vgic->version = version;
    vgic->nr_cpus = (uint8_t)nr_cpus;
    vgic->nr_spis = nr_spis;
    vgic->are_ns = 1;

    vgic->gicd_base = GICD_BASE_DEFAULT;
    vgic->gicr_base = GICR_BASE_DEFAULT;

    if (nr_spis > 0) {
        vgic->spis = kmalloc(nr_spis * sizeof(vgic_irq_t));
        if (!vgic->spis) {
            return -1;
        }
        for (uint32_t i = 0; i < nr_spis; i++) {
            irq_init(&vgic->spis[i], GIC_SPI_BASE + i); /* level, group 1 */
        }
    }

    for (uint32_t cpu = 0; cpu < nr_cpus; cpu++) {
        vgic_vcpu_init(vgic, cpu);
    }

    return 0;
}

void vgic_destroy(vgic_t *vgic) {
    if (!vgic)
        return;

    if (vgic->spis) {
        kfree(vgic->spis);
        vgic->spis = NULL;
    }
}

int vgic_vcpu_init(vgic_t *vgic, uint32_t vcpu_id) {
    if (!vgic || vcpu_id >= vgic->nr_cpus) {
        return -1;
    }

    vgic_cpu_t *vcpu = &vgic->cpu[vcpu_id];
    mem_zero(vcpu, sizeof(vgic_cpu_t));

    vcpu->num_lrs = gic_get_num_lrs();
    if (vcpu->num_lrs > VGIC_MAX_LRS) {
        vcpu->num_lrs = VGIC_MAX_LRS;
    }
    vcpu->num_pri_bits = gic_get_num_pri_bits();

    vcpu->icc_pmr_el1 = 0xFF;
    vcpu->icc_sre_el1 = 0x7; /* SRE, DFB, DIB */

    vcpu->ich_hcr_el2 = ICH_HCR_EN;
    vcpu->ich_vmcr_el2 = (0xFFULL << ICH_VMCR_VPMR_SHIFT) | ICH_VMCR_VENG1;

    for (int i = 0; i < VGIC_NR_PRIVATE_IRQS; i++) {
        vgic_irq_t *irq = &vcpu->private_irqs[i];
        irq_init(irq, (uint32_t)i);
        if (i < VGIC_NR_SGIS) {
            irq->config = 1;  /* SGIs are edge-triggered */
            irq->enabled = 1; /* and always enabled */
        }
        irq->target = vcpu_id;
    }
    vcpu->waker_sleep = 1; /* GICR_WAKER resets with ProcessorSleep set */

    return 0;
}

void vgic_vcpu_reset(vgic_t *vgic, uint32_t vcpu_id) {
    vgic_vcpu_init(vgic, vcpu_id);
}

/* ===========================================================================
 * Interrupt Injection
 * ===========================================================================
 */

static vgic_irq_t *vgic_get_irq(vgic_t *vgic, uint32_t vcpu_id,
                                uint32_t intid) {
    if (intid < VGIC_NR_PRIVATE_IRQS) {
        if (vcpu_id >= vgic->nr_cpus)
            return NULL;
        return &vgic->cpu[vcpu_id].private_irqs[intid];
    }
    if (intid >= GIC_SPI_BASE && intid - GIC_SPI_BASE < vgic->nr_spis) {
        return &vgic->spis[intid - GIC_SPI_BASE];
    }
    return NULL;
}

/* Make an interrupt pending, remembering it if it sits in an LR (see
 * vgic_irq_t.pend_latch). */
static void set_pending(vgic_irq_t *irq) {
    irq->state |= VGIC_STATE_PENDING;
    if (irq->lr >= 0) {
        irq->pend_latch = 1;
    }
}

/* vCPU an SPI is routed to (Aff0 of GICD_IROUTER; out of range or
 * Aff1-3 set -> 0). */
static uint32_t spi_target(const vgic_t *vgic, const vgic_irq_t *irq) {
    uint32_t cpu = (uint32_t)(irq->target & 0xFF);
    if ((irq->target & 0x000000FF00FFFF00ULL) || cpu >= vgic->nr_cpus) {
        return 0;
    }
    return cpu;
}

uint32_t vgic_spi_target(const vgic_t *vgic, uint32_t intid) {
    if (!vgic || intid < GIC_SPI_BASE || intid - GIC_SPI_BASE >= vgic->nr_spis) {
        return 0;
    }
    return spi_target(vgic, &vgic->spis[intid - GIC_SPI_BASE]);
}

/*
 * Drive an interrupt's input. Edge: level=true is an edge, latching
 * pending. Level: the line follows level; pending is set while it is high
 * and cleared when it drops (unless the guest has it active). Pending is
 * latched even while the interrupt is disabled, as on hardware; it is
 * delivered once enabled.
 */
int vgic_inject_irq(vgic_t *vgic, uint32_t vcpu_id, uint32_t intid,
                    bool level) {
    if (!vgic || vcpu_id >= vgic->nr_cpus) {
        return -1;
    }

    vgic_irq_t *irq = vgic_get_irq(vgic, vcpu_id, intid);
    if (!irq) {
        return -1;
    }

    if (irq->config == 1) {
        if (level) {
            set_pending(irq);
        }
    } else {
        irq->line_level = level ? 1 : 0;
        if (level) {
            set_pending(irq);
        } else {
            irq->state &= (uint8_t)~VGIC_STATE_PENDING;
        }
    }

    return 0;
}

int vgic_inject_spi(vgic_t *vgic, uint32_t intid, bool level) {
    if (!vgic || intid < GIC_SPI_BASE) {
        return -1;
    }

    vgic_irq_t *irq = vgic_get_irq(vgic, 0, intid);
    if (!irq) {
        return -1;
    }

    return vgic_inject_irq(vgic, spi_target(vgic, irq), intid, level);
}

int vgic_set_hw(vgic_t *vgic, uint32_t vcpu_id, uint32_t intid, uint32_t hw_intid) {
    if (!vgic || vcpu_id >= vgic->nr_cpus || intid < GIC_PPI_BASE ||
        hw_intid < GIC_PPI_BASE || hw_intid >= GIC_MAX_IRQS) {
        return -1; /* SGIs cannot be hardware-backed */
    }
    vgic_irq_t *irq = vgic_get_irq(vgic, vcpu_id, intid);
    if (!irq) {
        return -1;
    }
    irq->hw = 1;
    irq->hw_intid = hw_intid;
    irq->config = 0; /* level, from the physical source */
    return 0;
}

uint32_t vgic_sgi1r(vgic_t *vgic, uint32_t from, uint64_t sgi1r) {
    uint32_t intid = (uint32_t)((sgi1r >> 24) & 0xF);
    uint32_t targets = 0;

    if (!vgic || from >= vgic->nr_cpus) {
        return 0;
    }
    if (sgi1r & (1ULL << 40)) { /* IRM: every PE but this one */
        for (uint32_t c = 0; c < vgic->nr_cpus; c++) {
            if (c != from)
                targets |= 1u << c;
        }
    } else {
        uint64_t aff1 = (sgi1r >> 16) & 0xFF, aff2 = (sgi1r >> 32) & 0xFF;
        uint64_t aff3 = (sgi1r >> 48) & 0xFF, rs = (sgi1r >> 44) & 0xF;
        uint32_t list = (uint32_t)(sgi1r & 0xFFFF);
        /* vCPU n has MPIDR Aff0 = n, Aff1-3 = 0: only RS 0, Aff1-3 0. */
        if (aff1 == 0 && aff2 == 0 && aff3 == 0 && rs == 0) {
            for (uint32_t c = 0; c < vgic->nr_cpus && c < 16; c++) {
                if (list & (1u << c))
                    targets |= 1u << c;
            }
        }
    }
    for (uint32_t c = 0; c < vgic->nr_cpus; c++) {
        if (targets & (1u << c)) {
            set_pending(&vgic->cpu[c].private_irqs[intid]);
        }
    }
    return targets;
}

int vgic_inject_lpi(vgic_t *vgic, uint32_t intid) {
    /* LPIs need an ITS; not implemented. */
    (void)vgic;
    (void)intid;
    return -1;
}

/* ===========================================================================
 * List Register Management
 * ===========================================================================
 */

static uint64_t lr_value(const vgic_irq_t *irq) {
    uint64_t lr = irq->intid & ICH_LR_VINTID_MASK;

    lr |= ((uint64_t)irq->priority << ICH_LR_PRIORITY_SHIFT);
    if (irq->group) {
        lr |= ICH_LR_GROUP;
    }
    if (irq->hw) {
        lr |= ICH_LR_HW;
        lr |= ((uint64_t)irq->hw_intid << ICH_LR_PINTID_SHIFT) & ICH_LR_PINTID_MASK;
    }
    if (irq->state & VGIC_STATE_PENDING) {
        lr |= ICH_LR_STATE_PENDING;
    }
    if (irq->state & VGIC_STATE_ACTIVE) {
        lr |= ICH_LR_STATE_ACTIVE;
    }
    return lr;
}

int vgic_populate_lr(vgic_t *vgic, uint32_t vcpu_id, vgic_irq_t *irq, int lr) {
    if (!vgic || !irq || vcpu_id >= vgic->nr_cpus || lr < 0) {
        return -1;
    }

    vgic_cpu_t *vcpu = &vgic->cpu[vcpu_id];
    if (lr >= (int)vcpu->num_lrs) {
        return -1;
    }

    vcpu->ich_lr[lr] = lr_value(irq);
    irq->lr = (int8_t)lr;
    irq->pend_latch = 0;
    return 0;
}

static int lr_in_use(const vgic_cpu_t *vcpu, uint32_t i) {
    return (vcpu->ich_lr[i] & ICH_LR_STATE_MASK) != ICH_LR_STATE_INVALID;
}

/* The interrupt (if any) that owns LR i: the LR's vINTID, pointing back. */
static vgic_irq_t *lr_owner(vgic_t *vgic, uint32_t vcpu_id, uint32_t i) {
    vgic_cpu_t *vcpu = &vgic->cpu[vcpu_id];
    uint32_t intid = (uint32_t)(vcpu->ich_lr[i] & ICH_LR_VINTID_MASK);
    vgic_irq_t *irq = vgic_get_irq(vgic, vcpu_id, intid);
    return (irq && irq->lr == (int)i) ? irq : NULL;
}

static int irq_deliverable(const vgic_t *vgic, uint32_t vcpu_id,
                           const vgic_irq_t *irq) {
    if (!(irq->state & VGIC_STATE_PENDING) || !irq->enabled || irq->lr >= 0 ||
        !vgic->enabled) {
        return 0;
    }
    if (irq->intid >= GIC_SPI_BASE && spi_target(vgic, irq) != vcpu_id) {
        return 0;
    }
    return 1;
}

/* Highest-priority deliverable interrupt not yet in an LR (lowest priority
 * value, then lowest INTID). */
static vgic_irq_t *best_pending(vgic_t *vgic, uint32_t vcpu_id) {
    vgic_cpu_t *vcpu = &vgic->cpu[vcpu_id];
    vgic_irq_t *best = NULL;

    for (int i = 0; i < VGIC_NR_PRIVATE_IRQS; i++) {
        vgic_irq_t *irq = &vcpu->private_irqs[i];
        if (irq_deliverable(vgic, vcpu_id, irq) &&
            (!best || irq->priority < best->priority)) {
            best = irq;
        }
    }
    for (uint32_t i = 0; i < vgic->nr_spis; i++) {
        vgic_irq_t *irq = &vgic->spis[i];
        if (irq_deliverable(vgic, vcpu_id, irq) &&
            (!best || irq->priority < best->priority)) {
            best = irq;
        }
    }
    return best;
}

int vgic_sync_to_lrs(vgic_t *vgic, uint32_t vcpu_id) {
    if (!vgic || vcpu_id >= vgic->nr_cpus) {
        return -1;
    }

    vgic_cpu_t *vcpu = &vgic->cpu[vcpu_id];

    /* Refresh LRs that hold an interrupt: state may have changed since
     * (an edge re-injected while active, a level line dropped). */
    for (uint32_t i = 0; i < vcpu->num_lrs; i++) {
        vgic_irq_t *irq = lr_in_use(vcpu, i) ? lr_owner(vgic, vcpu_id, i) : NULL;
        if (!irq) {
            vcpu->ich_lr[i] = 0;
            continue;
        }
        irq->pend_latch = 0; /* state, written to the LR now, has it */
        if (irq->state == 0) {
            vcpu->ich_lr[i] = 0;
            irq->lr = -1;
        } else {
            vcpu->ich_lr[i] = lr_value(irq);
        }
    }

    /* Fill free LRs, best priority first. */
    vgic_irq_t *irq;
    uint32_t next_lr = 0;
    while ((irq = best_pending(vgic, vcpu_id)) != NULL) {
        while (next_lr < vcpu->num_lrs && lr_in_use(vcpu, next_lr)) {
            next_lr++;
        }
        if (next_lr == vcpu->num_lrs) {
            break;
        }
        vgic_populate_lr(vgic, vcpu_id, irq, (int)next_lr);
    }

    /* Whatever is left waits; ask for an underflow maintenance interrupt
     * so the guest exits when the LRs drain. */
    uint32_t left = 0;
    for (int i = 0; i < VGIC_NR_PRIVATE_IRQS; i++) {
        left += (uint32_t)irq_deliverable(vgic, vcpu_id, &vcpu->private_irqs[i]);
    }
    for (uint32_t i = 0; i < vgic->nr_spis; i++) {
        left += (uint32_t)irq_deliverable(vgic, vcpu_id, &vgic->spis[i]);
    }
    vcpu->pending_count = left;
    if (left) {
        vcpu->ich_hcr_el2 |= ICH_HCR_UIE;
    } else {
        vcpu->ich_hcr_el2 &= ~(uint64_t)ICH_HCR_UIE;
    }

    for (uint32_t i = 0; i < vcpu->num_lrs; i++) {
        gic_write_lr(i, vcpu->ich_lr[i]);
    }
    write_sysreg_s(ICH_VMCR_EL2, vcpu->ich_vmcr_el2);
    write_sysreg_s(ICH_HCR_EL2, vcpu->ich_hcr_el2);
    isb();

    return 0;
}

int vgic_sync_from_lrs(vgic_t *vgic, uint32_t vcpu_id) {
    if (!vgic || vcpu_id >= vgic->nr_cpus) {
        return -1;
    }

    vgic_cpu_t *vcpu = &vgic->cpu[vcpu_id];

    /* The guest may have changed its priority mask and group enables. */
    vcpu->ich_vmcr_el2 = read_sysreg_s(ICH_VMCR_EL2);

    for (uint32_t i = 0; i < vcpu->num_lrs; i++) {
        vgic_irq_t *irq = lr_owner(vgic, vcpu_id, i);

        vcpu->ich_lr[i] = gic_read_lr(i);
        if (!irq) {
            continue;
        }

        uint64_t st = (vcpu->ich_lr[i] & ICH_LR_STATE_MASK) >> ICH_LR_STATE_SHIFT;
        irq->state = (uint8_t)(((st & 1) ? VGIC_STATE_PENDING : 0) |
                               ((st & 2) ? VGIC_STATE_ACTIVE : 0));

        if (st == 0) {
            /* Completed by the guest: the LR is free again. */
            irq->lr = -1;
            vcpu->ich_lr[i] = 0;
            if (irq->hw) {
                /* The guest's deactivation went to the physical interrupt;
                 * if its source is still asserted, it fires again and is
                 * injected again then. */
                irq->line_level = 0;
            } else if (irq->config == 0 && irq->line_level) {
                /* A level interrupt whose line is still high fires again. */
                irq->state |= VGIC_STATE_PENDING;
            }
        }
        if (irq->pend_latch) {
            irq->state |= VGIC_STATE_PENDING;
            irq->pend_latch = 0;
        }
    }

    return 0;
}

/* ===========================================================================
 * Distributor and Redistributor MMIO Emulation
 * ===========================================================================
 */

#define GICD_SIZE 0x10000
#define GICR_SGI_OFF 0x10000

#define VGIC_IIDR 0x0100143B  /* ARM implementer, variant 1 */
#define VGIC_PIDR2 0x3B       /* ArchRev 3: GICv3 */

/* Registers the distributor and a redistributor's SGI_base frame have at
 * the same offsets (1-bit-per-interrupt blocks at 0x080-0x3FF, priorities
 * at 0x400, configuration at 0xC00), for different interrupts: the
 * distributor's are the SPIs, a redistributor's its vCPU's SGIs and PPIs. */
typedef struct {
    vgic_t *vgic;
    int redist;    /* 0: distributor, 1: redistributor SGI_base */
    uint32_t vcpu; /* the redistributor's vCPU */
} frame_t;

static vgic_irq_t *frame_irq(const frame_t *f, uint32_t intid) {
    if (f->redist) {
        return intid < VGIC_NR_PRIVATE_IRQS ? &f->vgic->cpu[f->vcpu].private_irqs[intid]
                                            : NULL;
    }
    return intid >= GIC_SPI_BASE ? vgic_get_irq(f->vgic, 0, intid) : NULL;
}

/* A hardware-backed SPI's enable or route changed: let the owner of the
 * physical interrupt follow. */
static void hw_spi_changed(vgic_t *vgic, const vgic_irq_t *irq) {
    if (irq->hw && irq->intid >= GIC_SPI_BASE && vgic->hw_spi_cb) {
        vgic->hw_spi_cb(vgic->hw_spi_opaque, irq->intid, irq->enabled,
                        spi_target(vgic, irq));
    }
}

static int irq_reg_read32(const frame_t *f, uint32_t off, uint32_t *out) {
    uint32_t val = 0;

    if (off >= 0x0080 && off < 0x0400) {
        uint32_t block = off & ~0x7Fu, first = (off & 0x7F) / 4 * 32;
        for (uint32_t i = 0; i < 32; i++) {
            vgic_irq_t *irq = frame_irq(f, first + i);
            int set;
            if (!irq)
                continue;
            switch (block) {
            case 0x0080: set = irq->group; break;                 /* IGROUPR */
            case 0x0100:                                          /* ISENABLER */
            case 0x0180: set = irq->enabled; break;               /* ICENABLER */
            case 0x0200:                                          /* ISPENDR */
            case 0x0280: set = irq->state & VGIC_STATE_PENDING; break;
            default:     set = irq->state & VGIC_STATE_ACTIVE; break;
            }
            if (set)
                val |= 1u << i;
        }
        *out = val;
        return 1;
    }
    if (off >= 0x0C00 && off < 0x0D00) { /* ICFGR: 2 bits each, 1x = edge */
        uint32_t first = (off - 0x0C00) / 4 * 16;
        for (uint32_t i = 0; i < 16; i++) {
            vgic_irq_t *irq = frame_irq(f, first + i);
            if (irq && irq->config)
                val |= 2u << (i * 2);
        }
        *out = val;
        return 1;
    }
    return 0;
}

static int irq_reg_write32(const frame_t *f, uint32_t off, uint32_t val) {
    if (off >= 0x0080 && off < 0x0400) {
        uint32_t block = off & ~0x7Fu, first = (off & 0x7F) / 4 * 32;
        for (uint32_t i = 0; i < 32; i++) {
            vgic_irq_t *irq = frame_irq(f, first + i);
            int bit = (val >> i) & 1;
            uint8_t was = irq ? irq->enabled : 0;
            if (!irq)
                continue;
            switch (block) {
            case 0x0080: irq->group = (uint8_t)bit; break;
            case 0x0100: if (bit) irq->enabled = 1; break;
            case 0x0180: if (bit) irq->enabled = 0; break;
            case 0x0200: if (bit) irq->state |= VGIC_STATE_PENDING; break;
            case 0x0280: if (bit) irq->state &= (uint8_t)~VGIC_STATE_PENDING; break;
            case 0x0300: if (bit) irq->state |= VGIC_STATE_ACTIVE; break;
            default:     if (bit) irq->state &= (uint8_t)~VGIC_STATE_ACTIVE; break;
            }
            if (irq->enabled != was)
                hw_spi_changed(f->vgic, irq);
        }
        return 1;
    }
    if (off >= 0x0C00 && off < 0x0D00) {
        uint32_t first = (off - 0x0C00) / 4 * 16;
        for (uint32_t i = 0; i < 16; i++) {
            vgic_irq_t *irq = frame_irq(f, first + i);
            /* SGIs are always edge; a hardware-backed interrupt follows
             * its physical source (level) */
            if (irq && irq->intid >= GIC_PPI_BASE && !irq->hw)
                irq->config = ((val >> (i * 2)) & 2) ? 1 : 0;
        }
        return 1;
    }
    return 0;
}

/* IPRIORITYR: byte-accessible, one byte per INTID. 1 = handled. */
static int priority_access(const frame_t *f, uint32_t off, int size, uint64_t *val,
                           int write) {
    if (off < 0x0400 || off >= 0x0800) {
        return 0;
    }
    if ((size != 1 && size != 4) || (off & (uint32_t)(size - 1))) {
        if (!write)
            *val = 0;
        return 1; /* other sizes: RAZ/WI */
    }
    if (!write)
        *val = 0;
    for (int i = 0; i < size; i++) {
        vgic_irq_t *irq = frame_irq(f, off - 0x0400 + (uint32_t)i);
        if (!irq)
            continue;
        if (write)
            irq->priority = (uint8_t)(*val >> (i * 8));
        else
            *val |= (uint64_t)irq->priority << (i * 8);
    }
    return 1;
}

/* --- distributor --------------------------------------------------------- */

/* SPI by INTID, or NULL (INTIDs 0-31 are RAZ/WI at the distributor). */
static vgic_irq_t *dist_spi(vgic_t *vgic, uint32_t intid) {
    return intid >= GIC_SPI_BASE ? vgic_get_irq(vgic, 0, intid) : NULL;
}

static uint32_t dist_read32(vgic_t *vgic, uint32_t off) {
    frame_t f = {vgic, 0, 0};
    uint32_t val;

    switch (off) {
    case GICD_CTLR:
        /* One security state: EnableGrp0 [0], EnableGrp1 [1], ARE [4]
         * (RAO/WI: this model only does affinity routing), DS [6] (RAO). */
        return (vgic->enabled_g0 ? GICD_CTLR_ENABLE_G0_OR_G1 : 0) |
               (vgic->enabled ? GICD_CTLR_ENABLE_G1 : 0) | GICD_CTLR_ARE |
               GICD_CTLR_DS;
    case GICD_TYPER:
        /* ITLinesNumber N: 32 * (N + 1) INTIDs, SGIs/PPIs included; no
         * LPIs, no 1-of-N SPI routing. */
        return (((vgic->nr_spis + 31) / 32) & GICD_TYPER_ITLINES_MASK) |
               ((uint32_t)(vgic->nr_cpus - 1) << GICD_TYPER_CPUNUM_SHIFT) |
               (9u << GICD_TYPER_ID_BITS_SHIFT) | GICD_TYPER_NO1N;
    case GICD_IIDR:
        return VGIC_IIDR;
    case GICD_PIDR2:
        return VGIC_PIDR2;
    default:
        break;
    }
    if (irq_reg_read32(&f, off, &val)) {
        return val;
    }
    return 0; /* unimplemented registers read as zero */
}

static void dist_write32(vgic_t *vgic, uint32_t off, uint32_t val) {
    frame_t f = {vgic, 0, 0};

    if (off == GICD_CTLR) {
        vgic->enabled_g0 = (val & GICD_CTLR_ENABLE_G0_OR_G1) ? 1 : 0;
        vgic->enabled = (val & GICD_CTLR_ENABLE_G1) ? 1 : 0;
        return;
    }
    irq_reg_write32(&f, off, val);
}

static int dist_access(vgic_t *vgic, uint32_t off, int size, uint64_t *val, int write) {
    frame_t f = {vgic, 0, 0};

    if (priority_access(&f, off, size, val, write)) {
        return 0;
    }

    /* GICD_IROUTER<n>: 64-bit, or two 32-bit halves */
    if (off >= 0x6000 && off < 0x8000) {
        vgic_irq_t *irq = dist_spi(vgic, (off - 0x6000) / 8);
        /* Keep Aff3 [39:32], Aff2-Aff0 [23:0], IRM [31] */
        const uint64_t mask = 0x000000FF80FFFFFFULL;
        if (!write) {
            *val = 0;
            if (irq && size == 8 && (off & 7) == 0)
                *val = irq->target;
            else if (irq && size == 4)
                *val = (off & 4) ? (irq->target >> 32) : (irq->target & 0xFFFFFFFF);
            return 0;
        }
        if (!irq)
            return 0;
        uint64_t old = irq->target;
        if (size == 8 && (off & 7) == 0) {
            irq->target = *val & mask;
        } else if (size == 4 && (off & 4)) {
            irq->target = ((irq->target & 0xFFFFFFFFULL) | (*val << 32)) & mask;
        } else if (size == 4) {
            irq->target = ((irq->target & ~0xFFFFFFFFULL) | (*val & 0xFFFFFFFFULL)) & mask;
        }
        if (irq->target != old)
            hw_spi_changed(vgic, irq);
        return 0;
    }

    if (size == 4 && (off & 3) == 0) {
        if (write)
            dist_write32(vgic, off, (uint32_t)*val);
        else
            *val = dist_read32(vgic, off);
    } else if (!write) {
        *val = 0; /* other sizes: RAZ/WI */
    }
    return 0;
}

/* --- redistributors ------------------------------------------------------ */

static int redist_access(vgic_t *vgic, uint32_t vcpu, uint32_t off, int size,
                         uint64_t *val, int write) {
    vgic_cpu_t *c = &vgic->cpu[vcpu];
    uint64_t typer = ((uint64_t)vcpu << GICR_TYPER_AFF_SHIFT) |  /* Aff0 */
                     ((uint64_t)vcpu << GICR_TYPER_PROC_NUM_SHIFT) |
                     (vcpu + 1u == vgic->nr_cpus ? GICR_TYPER_LAST : 0);

    if (!write)
        *val = 0;

    if (off < GICR_SGI_OFF) { /* RD_base */
        if (off == GICR_TYPER && size == 8) {
            if (!write)
                *val = typer;
            return 0;
        }
        if (size != 4 || (off & 3)) {
            return 0; /* RAZ/WI */
        }
        switch (off) {
        case GICR_CTLR: /* no LPIs; RWP/UWP never set */
            break;
        case GICR_IIDR:
            if (!write)
                *val = VGIC_IIDR;
            break;
        case GICR_TYPER:
        case GICR_TYPER + 4:
            if (!write)
                *val = (off == GICR_TYPER) ? (typer & 0xFFFFFFFF) : (typer >> 32);
            break;
        case GICR_WAKER:
            if (write)
                c->waker_sleep = (*val & GICR_WAKER_PROCESSOR_SLEEP) ? 1 : 0;
            else
                *val = c->waker_sleep ? (GICR_WAKER_PROCESSOR_SLEEP |
                                         GICR_WAKER_CHILDREN_ASLEEP)
                                      : 0;
            break;
        case GICR_PIDR2:
            if (!write)
                *val = VGIC_PIDR2;
            break;
        default:
            break; /* PROPBASER, PENDBASER, ...: RAZ/WI (no LPIs) */
        }
        return 0;
    }

    /* SGI_base */
    frame_t f = {vgic, 1, vcpu};
    off -= GICR_SGI_OFF;
    if (priority_access(&f, off, size, val, write)) {
        return 0;
    }
    if (size != 4 || (off & 3)) {
        return 0;
    }
    if (write) {
        irq_reg_write32(&f, off, (uint32_t)*val);
    } else {
        uint32_t v32 = 0;
        irq_reg_read32(&f, off, &v32);
        *val = v32; /* IGRPMODR0, NSACR and the rest: RAZ/WI */
    }
    return 0;
}

static int mmio_access(vgic_t *vgic, uint64_t addr, int size, uint64_t *val, int write) {
    if (!vgic) {
        return -1;
    }
    if (addr >= vgic->gicd_base && addr - vgic->gicd_base < GICD_SIZE) {
        return dist_access(vgic, (uint32_t)(addr - vgic->gicd_base), size, val, write);
    }
    if (addr >= vgic->gicr_base &&
        addr - vgic->gicr_base < (uint64_t)vgic->nr_cpus * VGIC_GICR_STRIDE) {
        uint64_t rel = addr - vgic->gicr_base;
        return redist_access(vgic, (uint32_t)(rel / VGIC_GICR_STRIDE),
                             (uint32_t)(rel % VGIC_GICR_STRIDE), size, val, write);
    }
    return -1;
}

int vgic_mmio_read(vgic_t *vgic, uint64_t addr, uint64_t *val, int size) {
    if (!val) {
        return -1;
    }
    return mmio_access(vgic, addr, size, val, 0);
}

int vgic_mmio_write(vgic_t *vgic, uint64_t addr, uint64_t val, int size) {
    return mmio_access(vgic, addr, size, &val, 1);
}

int vgic_vcpu_has_pending(vgic_t *vgic, uint32_t vcpu_id) {
    if (!vgic || vcpu_id >= vgic->nr_cpus) {
        return 0;
    }
    return best_pending(vgic, vcpu_id) != NULL;
}

/* ===========================================================================
 * Maintenance Interrupt Handling
 * ===========================================================================
 */

void vgic_handle_maint_irq(vgic_t *vgic, uint32_t vcpu_id) {
    if (!vgic || vcpu_id >= vgic->nr_cpus)
        return;

    vgic_sync_from_lrs(vgic, vcpu_id);
    vgic_sync_to_lrs(vgic, vcpu_id);
}
