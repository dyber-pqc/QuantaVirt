/* ===========================================================================
 * QuantaVirt Hypervisor - AArch64 Virtual GIC Implementation
 * File: hypervisor/arch/aarch64/gic/vgic.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Virtual GIC (vGIC) for guest interrupt emulation.
 * ===========================================================================
 */

#include "gic.h"

/* Freestanding type definitions */
#ifndef NULL
#define NULL ((void *)0)
#endif

#ifndef _SIZE_T_DEFINED
#define _SIZE_T_DEFINED
typedef unsigned long size_t;
#endif

/* External GIC hardware functions */
extern uint32_t gic_get_num_lrs(void);
extern uint32_t gic_get_num_pri_bits(void);
extern void gic_write_lr(uint32_t lr, uint64_t val);
extern uint64_t gic_read_lr(uint32_t lr);

/* Freestanding type definitions */
#ifndef NULL
#define NULL ((void *)0)
#endif

typedef unsigned long size_t;

/* External GIC hardware functions */
extern uint32_t gic_get_num_lrs(void);
extern uint32_t gic_get_num_pri_bits(void);
extern void gic_write_lr(uint32_t lr, uint64_t val);
extern uint64_t gic_read_lr(uint32_t lr);

/* ===========================================================================
 * Helper Functions
 * ===========================================================================
 */

static inline void *mem_alloc(size_t size) {
    /* Placeholder - would use hypervisor memory allocator */
    extern void *kmalloc(size_t size);
    return kmalloc(size);
}

static inline void mem_free(void *ptr) {
    extern void kfree(void *ptr);
    kfree(ptr);
}

static inline void mem_zero(void *ptr, size_t size) {
    uint8_t *p = ptr;
    while (size--)
        *p++ = 0;
}

/* ===========================================================================
 * Virtual GIC Creation/Destruction
 * ===========================================================================
 */

int vgic_create(vgic_t *vgic, uint8_t version, uint32_t nr_cpus,
                uint32_t nr_spis) {
    if (!vgic || version < 3 || nr_cpus > VGIC_MAX_CPUS) {
        return -1;
    }

    mem_zero(vgic, sizeof(vgic_t));

    vgic->version = version;
    vgic->nr_cpus = nr_cpus;
    vgic->nr_spis = nr_spis;

    /* Set default base addresses */
    vgic->gicd_base = GICD_BASE_DEFAULT;
    vgic->gicr_base = GICR_BASE_DEFAULT;

    /* Allocate SPI state array */
    if (nr_spis > 0) {
        vgic->spis = mem_alloc(nr_spis * sizeof(vgic_irq_t));
        if (!vgic->spis) {
            return -1;
        }
        mem_zero(vgic->spis, nr_spis * sizeof(vgic_irq_t));

        /* Initialize SPIs */
        for (uint32_t i = 0; i < nr_spis; i++) {
            vgic->spis[i].intid = GIC_SPI_BASE + i;
            vgic->spis[i].priority = 0xA0; /* Default priority */
            vgic->spis[i].config = 0;      /* Level triggered */
            vgic->spis[i].group = 1;       /* Group 1 */
        }
    }

    /* Initialize per-CPU state */
    for (uint32_t cpu = 0; cpu < nr_cpus; cpu++) {
        vgic_vcpu_init(vgic, cpu);
    }

    return 0;
}

void vgic_destroy(vgic_t *vgic) {
    if (!vgic)
        return;

    if (vgic->spis) {
        mem_free(vgic->spis);
        vgic->spis = NULL;
    }
}

int vgic_vcpu_init(vgic_t *vgic, uint32_t vcpu_id) {
    if (!vgic || vcpu_id >= vgic->nr_cpus) {
        return -1;
    }

    vgic_cpu_t *vcpu = &vgic->cpu[vcpu_id];
    mem_zero(vcpu, sizeof(vgic_cpu_t));

    /* Set number of LRs from hardware */
    vcpu->num_lrs = gic_get_num_lrs();
    vcpu->num_pri_bits = gic_get_num_pri_bits();

    /* Initialize CPU interface registers */
    vcpu->icc_pmr_el1 = 0xFF; /* Allow all priorities */
    vcpu->icc_bpr0_el1 = 0;
    vcpu->icc_bpr1_el1 = 0;
    vcpu->icc_ctlr_el1 = 0;
    vcpu->icc_sre_el1 = 0x7; /* SRE enabled */

    /* Initialize hypervisor interface */
    vcpu->ich_hcr_el2 = ICH_HCR_EN;
    vcpu->ich_vmcr_el2 = (0xFF << ICH_VMCR_VPMR_SHIFT) | ICH_VMCR_VENG1;

    /* Initialize private interrupts (SGIs + PPIs) */
    for (int i = 0; i < VGIC_NR_PRIVATE_IRQS; i++) {
        vcpu->private_irqs[i].intid = i;
        vcpu->private_irqs[i].priority = 0xA0;
        vcpu->private_irqs[i].group = 1;

        /* SGIs are edge-triggered, PPIs are configurable */
        if (i < VGIC_NR_SGIS) {
            vcpu->private_irqs[i].config = 1;  /* Edge */
            vcpu->private_irqs[i].enabled = 1; /* SGIs always enabled */
        } else {
            vcpu->private_irqs[i].config = 0; /* Level */
        }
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
        /* SGI or PPI */
        if (vcpu_id >= vgic->nr_cpus)
            return NULL;
        return &vgic->cpu[vcpu_id].private_irqs[intid];
    } else if (intid >= GIC_SPI_BASE && intid < GIC_SPI_BASE + vgic->nr_spis) {
        /* SPI */
        return &vgic->spis[intid - GIC_SPI_BASE];
    }
    return NULL;
}

int vgic_inject_irq(vgic_t *vgic, uint32_t vcpu_id, uint32_t intid,
                    bool level) {
    if (!vgic || vcpu_id >= vgic->nr_cpus) {
        return -1;
    }

    vgic_irq_t *irq = vgic_get_irq(vgic, vcpu_id, intid);
    if (!irq) {
        return -1;
    }

    if (!irq->enabled) {
        return 0; /* Interrupt disabled, ignore */
    }

    if (irq->config == 1) {
        /* Edge-triggered: set pending on rising edge */
        if (level) {
            irq->state |= 1; /* Set pending bit */
            vgic->cpu[vcpu_id].pending_count++;
        }
    } else {
        /* Level-triggered */
        if (level) {
            if (!(irq->state & 1)) {
                irq->state |= 1; /* Set pending */
                vgic->cpu[vcpu_id].pending_count++;
            }
        } else {
            irq->state &= ~1; /* Clear pending */
        }
    }

    return 0;
}

int vgic_inject_spi(vgic_t *vgic, uint32_t intid, bool level) {
    if (!vgic || intid < GIC_SPI_BASE) {
        return -1;
    }

    vgic_irq_t *irq = vgic_get_irq(vgic, 0, intid);
    if (!irq || !irq->enabled) {
        return 0;
    }

    /* Find target CPU from affinity routing */
    uint32_t target_cpu = irq->target & 0xFF; /* Simplified */
    if (target_cpu >= vgic->nr_cpus) {
        target_cpu = 0; /* Default to CPU 0 */
    }

    return vgic_inject_irq(vgic, target_cpu, intid, level);
}

int vgic_inject_lpi(vgic_t *vgic, uint32_t intid) {
    /* LPI support - placeholder */
    (void)vgic;
    (void)intid;
    return -1; /* Not implemented */
}

/* ===========================================================================
 * List Register Management
 * ===========================================================================
 */

int vgic_populate_lr(vgic_t *vgic, uint32_t vcpu_id, vgic_irq_t *irq, int lr) {
    if (!vgic || !irq || vcpu_id >= vgic->nr_cpus) {
        return -1;
    }

    vgic_cpu_t *vcpu = &vgic->cpu[vcpu_id];
    if (lr >= (int)vcpu->num_lrs) {
        return -1;
    }

    uint64_t lr_val = 0;

    /* Virtual interrupt ID */
    lr_val |= irq->intid & ICH_LR_VINTID_MASK;

    /* Priority */
    lr_val |= ((uint64_t)irq->priority << ICH_LR_PRIORITY_SHIFT);

    /* Group */
    if (irq->group) {
        lr_val |= ICH_LR_GROUP;
    }

    /* Hardware interrupt (if backed by physical interrupt) */
    if (irq->hw) {
        lr_val |= ICH_LR_HW;
        lr_val |= ((uint64_t)irq->hw_intid << ICH_LR_PINTID_SHIFT);
    }

    /* State */
    if (irq->state & 1) {
        lr_val |= ICH_LR_STATE_PENDING;
    }
    if (irq->state & 2) {
        lr_val |= ICH_LR_STATE_ACTIVE;
    }

    vcpu->ich_lr[lr] = lr_val;

    return 0;
}

static int vgic_find_free_lr(vgic_cpu_t *vcpu) {
    for (uint32_t i = 0; i < vcpu->num_lrs; i++) {
        uint64_t lr = vcpu->ich_lr[i];
        uint64_t state = (lr >> 62) & 0x3;
        if (state == 0) { /* Invalid/inactive */
            return i;
        }
    }
    return -1; /* No free LR */
}

int vgic_sync_to_lrs(vgic_t *vgic, uint32_t vcpu_id) {
    if (!vgic || vcpu_id >= vgic->nr_cpus) {
        return -1;
    }

    vgic_cpu_t *vcpu = &vgic->cpu[vcpu_id];

    /* Find pending interrupts and populate LRs */

    /* Check private interrupts first (higher priority) */
    for (int i = 0; i < VGIC_NR_PRIVATE_IRQS; i++) {
        vgic_irq_t *irq = &vcpu->private_irqs[i];

        if ((irq->state & 1) && irq->enabled) {
            /* Interrupt is pending */
            int lr = vgic_find_free_lr(vcpu);
            if (lr < 0)
                break; /* No more free LRs */

            vgic_populate_lr(vgic, vcpu_id, irq, lr);
            irq->state &= ~1; /* Clear pending (moved to LR) */
        }
    }

    /* Check SPIs */
    for (uint32_t i = 0; i < vgic->nr_spis; i++) {
        vgic_irq_t *irq = &vgic->spis[i];

        if ((irq->state & 1) && irq->enabled) {
            /* Check if this SPI targets this CPU */
            uint32_t target = irq->target & 0xFF;
            if (target != vcpu_id)
                continue;

            int lr = vgic_find_free_lr(vcpu);
            if (lr < 0)
                break;

            vgic_populate_lr(vgic, vcpu_id, irq, lr);
            irq->state &= ~1;
        }
    }

    /* Write LRs to hardware */
    for (uint32_t i = 0; i < vcpu->num_lrs; i++) {
        gic_write_lr(i, vcpu->ich_lr[i]);
    }

    return 0;
}

int vgic_sync_from_lrs(vgic_t *vgic, uint32_t vcpu_id) {
    if (!vgic || vcpu_id >= vgic->nr_cpus) {
        return -1;
    }

    vgic_cpu_t *vcpu = &vgic->cpu[vcpu_id];

    /* Read LRs from hardware */
    for (uint32_t i = 0; i < vcpu->num_lrs; i++) {
        vcpu->ich_lr[i] = gic_read_lr(i);

        uint64_t lr = vcpu->ich_lr[i];
        uint32_t intid = lr & ICH_LR_VINTID_MASK;
        uint64_t state = (lr >> 62) & 0x3;

        if (state == 0)
            continue; /* Inactive */

        vgic_irq_t *irq = vgic_get_irq(vgic, vcpu_id, intid);
        if (!irq)
            continue;

        /* Update interrupt state from LR */
        irq->state = 0;
        if (state & 1)
            irq->state |= 1; /* Pending */
        if (state & 2)
            irq->state |= 2; /* Active */
    }

    return 0;
}

/* ===========================================================================
 * MMIO Emulation
 * ===========================================================================
 */

static int vgic_dist_read(vgic_t *vgic, uint32_t offset, uint32_t *val) {
    *val = 0;

    switch (offset) {
    case GICD_CTLR:
        *val = vgic->enabled ? (GICD_CTLR_EN_GRP1_NS | GICD_CTLR_ARE_NS) : 0;
        break;

    case GICD_TYPER:
        *val = ((vgic->nr_spis / 32) - 1) & GICD_TYPER_ITLINES_MASK;
        *val |= ((vgic->nr_cpus - 1) << GICD_TYPER_CPUNUM_SHIFT);
        break;

    case GICD_IIDR:
        *val = 0x0100143B; /* ARM implementer, variant 1 */
        break;

    case GICD_PIDR2:
        *val = 0x3B; /* GICv3 architecture */
        break;

    default:
        /* Handle banked registers */
        if (offset >= 0x0100 && offset < 0x0180) {
            /* GICD_ISENABLER */
            uint32_t reg_idx = (offset - 0x0100) / 4;
            uint32_t base_intid = reg_idx * 32;

            for (int i = 0;
                 i < 32 && base_intid + i < GIC_SPI_BASE + vgic->nr_spis; i++) {
                vgic_irq_t *irq = vgic_get_irq(vgic, 0, base_intid + i);
                if (irq && irq->enabled) {
                    *val |= (1 << i);
                }
            }
        } else if (offset >= 0x0400 && offset < 0x0800) {
            /* GICD_IPRIORITYR */
            uint32_t reg_idx = (offset - 0x0400) / 4;
            uint32_t base_intid = reg_idx * 4;

            for (int i = 0; i < 4; i++) {
                vgic_irq_t *irq = vgic_get_irq(vgic, 0, base_intid + i);
                if (irq) {
                    *val |= (irq->priority << (i * 8));
                }
            }
        }
        break;
    }

    return 0;
}

static int vgic_dist_write(vgic_t *vgic, uint32_t offset, uint32_t val) {
    switch (offset) {
    case GICD_CTLR:
        vgic->enabled = (val & GICD_CTLR_EN_GRP1_NS) ? 1 : 0;
        vgic->are_ns = (val & GICD_CTLR_ARE_NS) ? 1 : 0;
        break;

    default:
        /* Handle banked registers */
        if (offset >= 0x0100 && offset < 0x0180) {
            /* GICD_ISENABLER - set enable */
            uint32_t reg_idx = (offset - 0x0100) / 4;
            uint32_t base_intid = reg_idx * 32;

            for (int i = 0; i < 32; i++) {
                if (val & (1 << i)) {
                    vgic_irq_t *irq = vgic_get_irq(vgic, 0, base_intid + i);
                    if (irq)
                        irq->enabled = 1;
                }
            }
        } else if (offset >= 0x0180 && offset < 0x0200) {
            /* GICD_ICENABLER - clear enable */
            uint32_t reg_idx = (offset - 0x0180) / 4;
            uint32_t base_intid = reg_idx * 32;

            for (int i = 0; i < 32; i++) {
                if (val & (1 << i)) {
                    vgic_irq_t *irq = vgic_get_irq(vgic, 0, base_intid + i);
                    if (irq)
                        irq->enabled = 0;
                }
            }
        } else if (offset >= 0x0200 && offset < 0x0280) {
            /* GICD_ISPENDR - set pending */
            uint32_t reg_idx = (offset - 0x0200) / 4;
            uint32_t base_intid = reg_idx * 32;

            for (int i = 0; i < 32; i++) {
                if (val & (1 << i)) {
                    vgic_inject_spi(vgic, base_intid + i, true);
                }
            }
        } else if (offset >= 0x0280 && offset < 0x0300) {
            /* GICD_ICPENDR - clear pending */
            uint32_t reg_idx = (offset - 0x0280) / 4;
            uint32_t base_intid = reg_idx * 32;

            for (int i = 0; i < 32; i++) {
                if (val & (1 << i)) {
                    vgic_irq_t *irq = vgic_get_irq(vgic, 0, base_intid + i);
                    if (irq)
                        irq->state &= ~1;
                }
            }
        } else if (offset >= 0x0400 && offset < 0x0800) {
            /* GICD_IPRIORITYR */
            uint32_t reg_idx = (offset - 0x0400) / 4;
            uint32_t base_intid = reg_idx * 4;

            for (int i = 0; i < 4; i++) {
                vgic_irq_t *irq = vgic_get_irq(vgic, 0, base_intid + i);
                if (irq) {
                    irq->priority = (val >> (i * 8)) & 0xFF;
                }
            }
        } else if (offset >= 0x6000 && offset < 0x8000) {
            /* GICD_IROUTER */
            uint32_t intid = GIC_SPI_BASE + (offset - 0x6000) / 8;
            vgic_irq_t *irq = vgic_get_irq(vgic, 0, intid);
            if (irq) {
                irq->target = val;
            }
        }
        break;
    }

    return 0;
}

int vgic_mmio_read(vgic_t *vgic, uint64_t addr, uint32_t *val, int size) {
    if (!vgic || !val)
        return -1;

    (void)size; /* Assume 32-bit for now */

    if (addr >= vgic->gicd_base && addr < vgic->gicd_base + 0x10000) {
        return vgic_dist_read(vgic, addr - vgic->gicd_base, val);
    }

    /* Redistributor access - would need vcpu_id */

    *val = 0;
    return 0;
}

int vgic_mmio_write(vgic_t *vgic, uint64_t addr, uint32_t val, int size) {
    if (!vgic)
        return -1;

    (void)size;

    if (addr >= vgic->gicd_base && addr < vgic->gicd_base + 0x10000) {
        return vgic_dist_write(vgic, addr - vgic->gicd_base, val);
    }

    return 0;
}

/* ===========================================================================
 * Maintenance Interrupt Handling
 * ===========================================================================
 */

void vgic_handle_maint_irq(vgic_t *vgic, uint32_t vcpu_id) {
    if (!vgic || vcpu_id >= vgic->nr_cpus)
        return;

    vgic_cpu_t *vcpu = &vgic->cpu[vcpu_id];

    /* Sync LR state */
    vgic_sync_from_lrs(vgic, vcpu_id);

    /* Clear inactive LRs and repopulate with pending interrupts */
    for (uint32_t i = 0; i < vcpu->num_lrs; i++) {
        uint64_t state = (vcpu->ich_lr[i] >> 62) & 0x3;
        if (state == 0) {
            vcpu->ich_lr[i] = 0; /* Clear LR */
        }
    }

    /* Repopulate */
    vgic_sync_to_lrs(vgic, vcpu_id);
}