/* ===========================================================================
 * QuantaVirt Hypervisor - AArch64 GIC Hardware Implementation
 * File: hypervisor/arch/aarch64/gic/gic.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * GICv3 hardware initialization and access functions.
 * ===========================================================================
 */

#include "gic.h"

/* ===========================================================================
 * System Register Access
 * ===========================================================================
 */

#define read_sysreg(reg)                                                       \
    ({                                                                         \
        uint64_t __val;                                                        \
        __asm__ volatile("mrs %0, " #reg : "=r"(__val));                       \
        __val;                                                                 \
    })

#define write_sysreg(reg, val)                                                 \
    do {                                                                       \
        uint64_t __val = (val);                                                \
        __asm__ volatile("msr " #reg ", %0" : : "r"(__val));                   \
    } while (0)

#define read_sysreg_s(reg)                                                     \
    ({                                                                         \
        uint64_t __val;                                                        \
        __asm__ volatile("mrs %0, " reg : "=r"(__val));                        \
        __val;                                                                 \
    })

#define write_sysreg_s(reg, val)                                               \
    do {                                                                       \
        uint64_t __val = (val);                                                \
        __asm__ volatile("msr " reg ", %0" : : "r"(__val));                    \
    } while (0)

#define isb() __asm__ volatile("isb" ::: "memory")
#define dsb(opt) __asm__ volatile("dsb " #opt ::: "memory")

/* ===========================================================================
 * MMIO Access
 * ===========================================================================
 */

static inline void mmio_write32(uint64_t addr, uint32_t val) {
    *(volatile uint32_t *)addr = val;
}

static inline uint32_t mmio_read32(uint64_t addr) {
    return *(volatile uint32_t *)addr;
}

static inline void mmio_write64(uint64_t addr, uint64_t val) {
    *(volatile uint64_t *)addr = val;
}

static inline uint64_t mmio_read64(uint64_t addr) {
    return *(volatile uint64_t *)addr;
}

/* ===========================================================================
 * GIC State
 * ===========================================================================
 */

typedef struct {
    uint8_t version;
    uint8_t initialized;
    uint8_t num_cpus;
    uint8_t num_lrs;
    uint8_t num_pri_bits;
    uint8_t has_security;
    uint16_t num_irqs;

    uint64_t gicd_base;
    uint64_t gicr_base;
    uint64_t gicr_stride; /* Stride between redistributors */

} gic_state_t;

static gic_state_t gic;

/* ===========================================================================
 * GIC Detection and Initialization
 * ===========================================================================
 */

static int gic_detect_version(void) {
    /* Check ID_AA64PFR0_EL1 GIC field */
    uint64_t pfr0 = read_sysreg(id_aa64pfr0_el1);
    uint32_t gic_field = (pfr0 >> 24) & 0xF;

    if (gic_field >= 1) {
        /* GICv3 system register interface available */
        return GIC_V3;
    }

    /* Fall back to checking distributor PIDR2 */
    if (gic.gicd_base) {
        uint32_t pidr2 = mmio_read32(gic.gicd_base + GICD_PIDR2);
        uint32_t arch_rev = (pidr2 >> 4) & 0xF;

        switch (arch_rev) {
        case 1:
            return GIC_V2;
        case 3:
            return GIC_V3;
        case 4:
            return GIC_V4;
        default:
            return 0;
        }
    }

    return 0;
}

static void gic_probe_distributor(void) {
    uint32_t typer = mmio_read32(gic.gicd_base + GICD_TYPER);

    /* Number of interrupt lines */
    uint32_t it_lines = typer & GICD_TYPER_ITLINES_MASK;
    gic.num_irqs = (it_lines + 1) * 32;
    if (gic.num_irqs > GIC_MAX_IRQS) {
        gic.num_irqs = GIC_MAX_IRQS;
    }

    /* Number of CPUs (GICv2 field, not accurate for GICv3) */
    gic.num_cpus =
        ((typer & GICD_TYPER_CPUNUM_MASK) >> GICD_TYPER_CPUNUM_SHIFT) + 1;

    /* Security extensions */
    gic.has_security = (typer & GICD_TYPER_SECEXT) ? 1 : 0;
}

static void gic_probe_cpu_interface(void) {
    /* Read ICH_VTR_EL2 to get virtualization parameters */
    uint64_t vtr = read_sysreg_s(ICH_VTR_EL2);

    /* Number of list registers */
    gic.num_lrs = (vtr & 0x1F) + 1;
    if (gic.num_lrs > VGIC_MAX_LRS) {
        gic.num_lrs = VGIC_MAX_LRS;
    }

    /* Number of priority bits */
    gic.num_pri_bits = ((vtr >> 29) & 0x7) + 1;
}

int gic_init(void) {
    /* Set default base addresses (can be overridden by device tree) */
    gic.gicd_base = GICD_BASE_DEFAULT;
    gic.gicr_base = GICR_BASE_DEFAULT;
    gic.gicr_stride = 0x20000; /* 128KB per redistributor (RD + SGI frames) */

    /* Detect GIC version */
    gic.version = gic_detect_version();
    if (gic.version < GIC_V3) {
        return -1; /* Only GICv3+ supported */
    }

    /* Probe distributor */
    gic_probe_distributor();

    /* Enable system register access */
    uint64_t sre = read_sysreg_s(ICC_SRE_EL2);
    sre |= (1 << 0); /* SRE bit */
    sre |= (1 << 3); /* Enable */
    write_sysreg_s(ICC_SRE_EL2, sre);
    isb();

    /* Probe CPU interface */
    gic_probe_cpu_interface();

    gic.initialized = 1;

    return 0;
}

int gic_get_version(void) { return gic.version; }

uint64_t gic_get_gicd_base(void) { return gic.gicd_base; }

uint64_t gic_get_gicr_base(void) { return gic.gicr_base; }

/* ===========================================================================
 * Distributor Control
 * ===========================================================================
 */

static void gic_wait_rwp(void) {
    /* Wait for Register Write Pending bit to clear */
    while (mmio_read32(gic.gicd_base + GICD_CTLR) & GICD_CTLR_RWP) {
        /* Spin */
    }
}

void gic_dist_enable(void) {
    uint32_t ctlr = mmio_read32(gic.gicd_base + GICD_CTLR);

    /* Enable affinity routing (GICv3) */
    ctlr |= GICD_CTLR_ARE_NS;

    /* Enable Group 0 and Group 1 interrupts */
    ctlr |= GICD_CTLR_EN_GRP0;
    ctlr |= GICD_CTLR_EN_GRP1_NS;

    mmio_write32(gic.gicd_base + GICD_CTLR, ctlr);
    gic_wait_rwp();
}

void gic_dist_disable(void) {
    uint32_t ctlr = mmio_read32(gic.gicd_base + GICD_CTLR);

    ctlr &= ~(GICD_CTLR_EN_GRP0 | GICD_CTLR_EN_GRP1_NS);

    mmio_write32(gic.gicd_base + GICD_CTLR, ctlr);
    gic_wait_rwp();
}

/* ===========================================================================
 * Redistributor Control
 * ===========================================================================
 */

static uint64_t gic_get_redist_base(uint32_t cpu_id) {
    return gic.gicr_base + cpu_id * gic.gicr_stride;
}

void gic_redist_wakeup(void) {
    /* Get current CPU's redistributor */
    uint64_t mpidr = read_sysreg(mpidr_el1);
    uint32_t cpu_id = mpidr & 0xFF; /* Simplified - use Aff0 */

    uint64_t gicr = gic_get_redist_base(cpu_id);

    /* Clear ProcessorSleep bit */
    uint32_t waker = mmio_read32(gicr + GICR_WAKER);
    waker &= ~GICR_WAKER_PROCESSOR_SLEEP;
    mmio_write32(gicr + GICR_WAKER, waker);

    /* Wait for ChildrenAsleep to clear */
    while (mmio_read32(gicr + GICR_WAKER) & GICR_WAKER_CHILDREN_ASLEEP) {
        /* Spin */
    }
}

/* ===========================================================================
 * Interrupt Configuration
 * ===========================================================================
 */

void gic_set_irq_priority(uint32_t intid, uint8_t priority) {
    if (intid < GIC_SPI_BASE) {
        /* SGI or PPI - use redistributor */
        uint64_t mpidr = read_sysreg(mpidr_el1);
        uint32_t cpu_id = mpidr & 0xFF;
        uint64_t gicr = gic_get_redist_base(cpu_id) + GICR_SGI_BASE;

        uint32_t reg_offset = GICR_IPRIORITYR(intid / 4);
        uint32_t byte_offset = intid % 4;

        uint32_t val = mmio_read32(gicr + reg_offset);
        val &= ~(0xFF << (byte_offset * 8));
        val |= (priority << (byte_offset * 8));
        mmio_write32(gicr + reg_offset, val);
    } else {
        /* SPI - use distributor */
        uint32_t reg_offset = GICD_IPRIORITYR(intid / 4);
        uint32_t byte_offset = intid % 4;

        uint32_t val = mmio_read32(gic.gicd_base + reg_offset);
        val &= ~(0xFF << (byte_offset * 8));
        val |= (priority << (byte_offset * 8));
        mmio_write32(gic.gicd_base + reg_offset, val);
    }
}

void gic_set_irq_target(uint32_t intid, uint64_t mpidr) {
    if (intid >= GIC_SPI_BASE) {
        /* SPI - set affinity routing */
        uint64_t irouter = mpidr & 0xFF00FFFFFF; /* Aff3.Aff2.Aff1.Aff0 */
        mmio_write64(gic.gicd_base + GICD_IROUTER(intid), irouter);
    }
    /* SGI/PPI are always local to the CPU */
}

void gic_enable_irq(uint32_t intid) {
    if (intid < GIC_SPI_BASE) {
        /* SGI or PPI */
        uint64_t mpidr = read_sysreg(mpidr_el1);
        uint32_t cpu_id = mpidr & 0xFF;
        uint64_t gicr = gic_get_redist_base(cpu_id) + GICR_SGI_BASE;

        mmio_write32(gicr + GICR_ISENABLER0, 1 << intid);
    } else {
        /* SPI */
        uint32_t reg_idx = intid / 32;
        uint32_t bit = intid % 32;

        mmio_write32(gic.gicd_base + GICD_ISENABLER(reg_idx), 1 << bit);
    }
}

void gic_disable_irq(uint32_t intid) {
    if (intid < GIC_SPI_BASE) {
        uint64_t mpidr = read_sysreg(mpidr_el1);
        uint32_t cpu_id = mpidr & 0xFF;
        uint64_t gicr = gic_get_redist_base(cpu_id) + GICR_SGI_BASE;

        mmio_write32(gicr + GICR_ICENABLER0, 1 << intid);
    } else {
        uint32_t reg_idx = intid / 32;
        uint32_t bit = intid % 32;

        mmio_write32(gic.gicd_base + GICD_ICENABLER(reg_idx), 1 << bit);
    }

    gic_wait_rwp();
}

void gic_set_irq_pending(uint32_t intid) {
    if (intid < GIC_SPI_BASE) {
        uint64_t mpidr = read_sysreg(mpidr_el1);
        uint32_t cpu_id = mpidr & 0xFF;
        uint64_t gicr = gic_get_redist_base(cpu_id) + GICR_SGI_BASE;

        mmio_write32(gicr + GICR_ISPENDR0, 1 << intid);
    } else {
        uint32_t reg_idx = intid / 32;
        uint32_t bit = intid % 32;

        mmio_write32(gic.gicd_base + GICD_ISPENDR(reg_idx), 1 << bit);
    }
}

void gic_clear_irq_pending(uint32_t intid) {
    if (intid < GIC_SPI_BASE) {
        uint64_t mpidr = read_sysreg(mpidr_el1);
        uint32_t cpu_id = mpidr & 0xFF;
        uint64_t gicr = gic_get_redist_base(cpu_id) + GICR_SGI_BASE;

        mmio_write32(gicr + GICR_ICPENDR0, 1 << intid);
    } else {
        uint32_t reg_idx = intid / 32;
        uint32_t bit = intid % 32;

        mmio_write32(gic.gicd_base + GICD_ICPENDR(reg_idx), 1 << bit);
    }
}

/* ===========================================================================
 * Interrupt Handling
 * ===========================================================================
 */

uint32_t gic_ack_irq(void) {
    /* Read IAR to acknowledge interrupt */
    uint64_t iar = read_sysreg_s(ICC_IAR1_EL1);
    dsb(sy);
    return (uint32_t)iar;
}

void gic_end_irq(uint32_t intid) {
    /* Write EOIR to signal end of interrupt */
    write_sysreg_s(ICC_EOIR1_EL1, intid);
    isb();
}

void gic_deactivate_irq(uint32_t intid) {
    /* Write DIR to deactivate interrupt (when EOImode=1) */
    write_sysreg_s(ICC_DIR_EL1, intid);
    isb();
}

/* ===========================================================================
 * CPU Interface Configuration
 * ===========================================================================
 */

void gic_cpu_init(void) {
    /* Set priority mask to allow all interrupts */
    write_sysreg_s(ICC_PMR_EL1, 0xFF);

    /* Set binary point */
    write_sysreg_s(ICC_BPR1_EL1, 0);

    /* Enable signaling of Group 1 interrupts */
    write_sysreg_s(ICC_IGRPEN1_EL1, 1);

    isb();
}

void gic_cpu_disable(void) {
    /* Disable interrupt signaling */
    write_sysreg_s(ICC_IGRPEN0_EL1, 0);
    write_sysreg_s(ICC_IGRPEN1_EL1, 0);
    isb();
}

/* ===========================================================================
 * Hypervisor Interface
 * ===========================================================================
 */

void gic_hyp_init(void) {
    /* Enable virtual CPU interface */
    uint64_t hcr = ICH_HCR_EN;
    write_sysreg_s(ICH_HCR_EL2, hcr);

    /* Set virtual PMR to allow all priorities */
    uint64_t vmcr = 0xFF << ICH_VMCR_VPMR_SHIFT;
    vmcr |= ICH_VMCR_VENG1; /* Enable virtual Group 1 */
    write_sysreg_s(ICH_VMCR_EL2, vmcr);

    /* Clear all list registers */
    write_sysreg_s(ICH_LR0_EL2, 0);
    write_sysreg_s(ICH_LR1_EL2, 0);
    write_sysreg_s(ICH_LR2_EL2, 0);
    write_sysreg_s(ICH_LR3_EL2, 0);

    if (gic.num_lrs > 4) {
        write_sysreg_s(ICH_LR4_EL2, 0);
        write_sysreg_s(ICH_LR5_EL2, 0);
        write_sysreg_s(ICH_LR6_EL2, 0);
        write_sysreg_s(ICH_LR7_EL2, 0);
    }

    if (gic.num_lrs > 8) {
        write_sysreg_s(ICH_LR8_EL2, 0);
        write_sysreg_s(ICH_LR9_EL2, 0);
        write_sysreg_s(ICH_LR10_EL2, 0);
        write_sysreg_s(ICH_LR11_EL2, 0);
        write_sysreg_s(ICH_LR12_EL2, 0);
        write_sysreg_s(ICH_LR13_EL2, 0);
        write_sysreg_s(ICH_LR14_EL2, 0);
        write_sysreg_s(ICH_LR15_EL2, 0);
    }

    isb();
}

uint32_t gic_get_num_lrs(void) { return gic.num_lrs; }

uint32_t gic_get_num_pri_bits(void) { return gic.num_pri_bits; }

void gic_write_lr(uint32_t lr, uint64_t val) {
    switch (lr) {
    case 0:
        write_sysreg_s(ICH_LR0_EL2, val);
        break;
    case 1:
        write_sysreg_s(ICH_LR1_EL2, val);
        break;
    case 2:
        write_sysreg_s(ICH_LR2_EL2, val);
        break;
    case 3:
        write_sysreg_s(ICH_LR3_EL2, val);
        break;
    case 4:
        write_sysreg_s(ICH_LR4_EL2, val);
        break;
    case 5:
        write_sysreg_s(ICH_LR5_EL2, val);
        break;
    case 6:
        write_sysreg_s(ICH_LR6_EL2, val);
        break;
    case 7:
        write_sysreg_s(ICH_LR7_EL2, val);
        break;
    case 8:
        write_sysreg_s(ICH_LR8_EL2, val);
        break;
    case 9:
        write_sysreg_s(ICH_LR9_EL2, val);
        break;
    case 10:
        write_sysreg_s(ICH_LR10_EL2, val);
        break;
    case 11:
        write_sysreg_s(ICH_LR11_EL2, val);
        break;
    case 12:
        write_sysreg_s(ICH_LR12_EL2, val);
        break;
    case 13:
        write_sysreg_s(ICH_LR13_EL2, val);
        break;
    case 14:
        write_sysreg_s(ICH_LR14_EL2, val);
        break;
    case 15:
        write_sysreg_s(ICH_LR15_EL2, val);
        break;
    }
}

uint64_t gic_read_lr(uint32_t lr) {
    switch (lr) {
    case 0:
        return read_sysreg_s(ICH_LR0_EL2);
    case 1:
        return read_sysreg_s(ICH_LR1_EL2);
    case 2:
        return read_sysreg_s(ICH_LR2_EL2);
    case 3:
        return read_sysreg_s(ICH_LR3_EL2);
    case 4:
        return read_sysreg_s(ICH_LR4_EL2);
    case 5:
        return read_sysreg_s(ICH_LR5_EL2);
    case 6:
        return read_sysreg_s(ICH_LR6_EL2);
    case 7:
        return read_sysreg_s(ICH_LR7_EL2);
    case 8:
        return read_sysreg_s(ICH_LR8_EL2);
    case 9:
        return read_sysreg_s(ICH_LR9_EL2);
    case 10:
        return read_sysreg_s(ICH_LR10_EL2);
    case 11:
        return read_sysreg_s(ICH_LR11_EL2);
    case 12:
        return read_sysreg_s(ICH_LR12_EL2);
    case 13:
        return read_sysreg_s(ICH_LR13_EL2);
    case 14:
        return read_sysreg_s(ICH_LR14_EL2);
    case 15:
        return read_sysreg_s(ICH_LR15_EL2);
    default:
        return 0;
    }
}