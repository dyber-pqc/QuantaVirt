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
 *    distributor's banked registers for INTIDs 0-31 are RAZ/WI; SGIs and
 *    PPIs are configured through the redistributor, which is not emulated
 *    yet (its MMIO reads as zero).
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

/* vCPU an SPI is routed to (Aff0 of GICD_IROUTER; out of range -> 0). */
static uint32_t spi_target(const vgic_t *vgic, const vgic_irq_t *irq) {
    uint32_t cpu = (uint32_t)(irq->target & 0xFF);
    return cpu < vgic->nr_cpus ? cpu : 0;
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
            irq->state |= VGIC_STATE_PENDING;
        }
    } else {
        irq->line_level = level ? 1 : 0;
        if (level) {
            irq->state |= VGIC_STATE_PENDING;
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
            /* A level interrupt whose line is still high fires again. */
            if (irq->config == 0 && irq->line_level) {
                irq->state |= VGIC_STATE_PENDING;
            }
        }
    }

    return 0;
}

/* ===========================================================================
 * Distributor MMIO Emulation
 * ===========================================================================
 */

#define GICD_SIZE 0x10000

/* INTID range of a 1-bit-per-interrupt register block at base. */
static int bitreg(uint32_t offset, uint32_t base, uint32_t *first_intid) {
    if (offset >= base && offset < base + 0x80) {
        *first_intid = (offset - base) / 4 * 32;
        return 1;
    }
    return 0;
}

/* SPI by INTID, or NULL (INTIDs 0-31 are RAZ/WI at the distributor). */
static vgic_irq_t *dist_spi(vgic_t *vgic, uint32_t intid) {
    return intid >= GIC_SPI_BASE ? vgic_get_irq(vgic, 0, intid) : NULL;
}

static uint32_t dist_read32(vgic_t *vgic, uint32_t offset) {
    uint32_t intid, val = 0;

    switch (offset) {
    case GICD_CTLR:
        return (vgic->enabled ? GICD_CTLR_EN_GRP1_NS : 0) |
               (vgic->are_ns ? GICD_CTLR_ARE_NS : 0) | GICD_CTLR_DS;
    case GICD_TYPER:
        /* ITLinesNumber N: 32 * (N + 1) INTIDs, SGIs/PPIs included. */
        return (((vgic->nr_spis + 31) / 32) & GICD_TYPER_ITLINES_MASK) |
               ((uint32_t)(vgic->nr_cpus - 1) << GICD_TYPER_CPUNUM_SHIFT) |
               (9u << GICD_TYPER_ID_BITS_SHIFT); /* 10 INTID bits */
    case GICD_IIDR:
        return 0x0100143B; /* ARM implementer, variant 1 */
    case GICD_PIDR2:
        return 0x3B; /* ArchRev 3: GICv3 */
    default:
        break;
    }

    if (bitreg(offset, 0x0080, &intid) || bitreg(offset, 0x0100, &intid) ||
        bitreg(offset, 0x0180, &intid) || bitreg(offset, 0x0200, &intid) ||
        bitreg(offset, 0x0280, &intid) || bitreg(offset, 0x0300, &intid) ||
        bitreg(offset, 0x0380, &intid)) {
        uint32_t block = offset & ~0x7Fu;
        for (uint32_t i = 0; i < 32; i++) {
            vgic_irq_t *irq = dist_spi(vgic, intid + i);
            if (!irq)
                continue;
            int set;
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
        return val;
    }

    if (offset >= 0x0C00 && offset < 0x0D00) { /* ICFGR: 2 bits each */
        intid = (offset - 0x0C00) / 4 * 16;
        for (uint32_t i = 0; i < 16; i++) {
            vgic_irq_t *irq = dist_spi(vgic, intid + i);
            if (irq && irq->config)
                val |= 2u << (i * 2);
        }
        return val;
    }

    return 0; /* unimplemented registers read as zero */
}

static void dist_write32(vgic_t *vgic, uint32_t offset, uint32_t val) {
    uint32_t intid;

    if (offset == GICD_CTLR) {
        vgic->enabled = (val & GICD_CTLR_EN_GRP1_NS) ? 1 : 0;
        /* ARE is RAO/WI: this model only does affinity routing. */
        return;
    }

    if (bitreg(offset, 0x0080, &intid) || bitreg(offset, 0x0100, &intid) ||
        bitreg(offset, 0x0180, &intid) || bitreg(offset, 0x0200, &intid) ||
        bitreg(offset, 0x0280, &intid) || bitreg(offset, 0x0300, &intid) ||
        bitreg(offset, 0x0380, &intid)) {
        uint32_t block = offset & ~0x7Fu;
        for (uint32_t i = 0; i < 32; i++) {
            vgic_irq_t *irq = dist_spi(vgic, intid + i);
            int bit = (val >> i) & 1;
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
        }
        return;
    }

    if (offset >= 0x0C00 && offset < 0x0D00) { /* ICFGR */
        intid = (offset - 0x0C00) / 4 * 16;
        for (uint32_t i = 0; i < 16; i++) {
            vgic_irq_t *irq = dist_spi(vgic, intid + i);
            if (irq)
                irq->config = ((val >> (i * 2)) & 2) ? 1 : 0;
        }
    }
}

static int gicd_offset(vgic_t *vgic, uint64_t addr, uint32_t *offset) {
    if (addr < vgic->gicd_base || addr - vgic->gicd_base >= GICD_SIZE) {
        return 0;
    }
    *offset = (uint32_t)(addr - vgic->gicd_base);
    return 1;
}

int vgic_mmio_read(vgic_t *vgic, uint64_t addr, uint64_t *val, int size) {
    uint32_t off;

    if (!vgic || !val || !gicd_offset(vgic, addr, &off)) {
        return -1;
    }
    *val = 0;

    /* GICD_IPRIORITYR: byte-accessible, one byte per INTID */
    if (off >= 0x0400 && off < 0x0800 && (size == 1 || size == 4) &&
        (off & (uint32_t)(size - 1)) == 0) {
        for (int i = 0; i < size; i++) {
            vgic_irq_t *irq = dist_spi(vgic, off - 0x0400 + (uint32_t)i);
            if (irq)
                *val |= (uint64_t)irq->priority << (i * 8);
        }
        return 0;
    }

    /* GICD_IROUTER<n>: 64-bit, or two 32-bit halves */
    if (off >= 0x6000 && off < 0x8000) {
        vgic_irq_t *irq = dist_spi(vgic, (off - 0x6000) / 8);
        if (irq && size == 8 && (off & 7) == 0) {
            *val = irq->target;
        } else if (irq && size == 4) {
            *val = (off & 4) ? (irq->target >> 32) : (irq->target & 0xFFFFFFFF);
        }
        return 0;
    }

    if (size == 4 && (off & 3) == 0) {
        *val = dist_read32(vgic, off);
    }
    return 0; /* other sizes: RAZ */
}

int vgic_mmio_write(vgic_t *vgic, uint64_t addr, uint64_t val, int size) {
    uint32_t off;

    if (!vgic || !gicd_offset(vgic, addr, &off)) {
        return -1;
    }

    if (off >= 0x0400 && off < 0x0800 && (size == 1 || size == 4) &&
        (off & (uint32_t)(size - 1)) == 0) {
        for (int i = 0; i < size; i++) {
            vgic_irq_t *irq = dist_spi(vgic, off - 0x0400 + (uint32_t)i);
            if (irq)
                irq->priority = (uint8_t)(val >> (i * 8));
        }
        return 0;
    }

    if (off >= 0x6000 && off < 0x8000) {
        vgic_irq_t *irq = dist_spi(vgic, (off - 0x6000) / 8);
        /* Keep Aff3 [39:32], Aff2-Aff0 [23:0], IRM [31] */
        const uint64_t mask = 0x000000FF80FFFFFFULL;
        if (irq && size == 8 && (off & 7) == 0) {
            irq->target = val & mask;
        } else if (irq && size == 4) {
            if (off & 4) {
                irq->target = ((irq->target & 0xFFFFFFFFULL) | (val << 32)) & mask;
            } else {
                irq->target = ((irq->target & ~0xFFFFFFFFULL) | (val & 0xFFFFFFFFULL)) & mask;
            }
        }
        return 0;
    }

    if (size == 4 && (off & 3) == 0) {
        dist_write32(vgic, off, (uint32_t)val);
    }
    return 0; /* other sizes: WI */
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
