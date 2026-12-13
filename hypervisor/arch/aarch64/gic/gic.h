/* ===========================================================================
 * QuantaVirt Hypervisor - AArch64 GIC (Generic Interrupt Controller) Header
 * File: hypervisor/arch/aarch64/gic/gic.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * GICv3 virtualization support for ARM64 hypervisor.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_AARCH64_GIC_H
#define QUANTAVIRT_AARCH64_GIC_H

#include <stdbool.h>
#include <stdint.h>

/* ===========================================================================
 * GIC Architecture Constants
 * ===========================================================================
 */

/* GIC versions */
#define GIC_V2 2
#define GIC_V3 3
#define GIC_V4 4

/* Interrupt types */
#define GIC_SPI_BASE 32 /* Shared Peripheral Interrupts */
#define GIC_PPI_BASE 16 /* Private Peripheral Interrupts */
#define GIC_SGI_BASE 0  /* Software Generated Interrupts */

#define GIC_MAX_IRQS 1020     /* Max interrupt ID */
#define GIC_SPURIOUS_INT 1023 /* Spurious interrupt */

/* Standard PPI assignments */
#define GIC_PPI_VTIMER 27     /* Virtual timer */
#define GIC_PPI_MAINT 25      /* GICv3 virtual interface maintenance */
#define GIC_PPI_HYPTIMER 26   /* EL2 physical timer */
#define GIC_SGI_KICK 8        /* hypervisor IPI: "look at your vCPU's vGIC" */
#define GIC_PPI_PTIMER_SEC 29 /* Secure physical timer */
#define GIC_PPI_PTIMER_NS 30  /* Non-secure physical timer */
#define GIC_PPI_LEGACY_FIQ 28
#define GIC_PPI_LEGACY_IRQ 31

/* ===========================================================================
 * GICv3 Distributor (GICD) Registers
 * ===========================================================================
 */

#define GICD_BASE_DEFAULT 0x08000000

/* GICD register offsets */
#define GICD_CTLR 0x0000
#define GICD_TYPER 0x0004
#define GICD_IIDR 0x0008
#define GICD_TYPER2 0x000C
#define GICD_STATUSR 0x0010
#define GICD_SETSPI_NSR 0x0040
#define GICD_CLRSPI_NSR 0x0048
#define GICD_SETSPI_SR 0x0050
#define GICD_CLRSPI_SR 0x0058
#define GICD_IGROUPR(n) (0x0080 + (n) * 4)
#define GICD_ISENABLER(n) (0x0100 + (n) * 4)
#define GICD_ICENABLER(n) (0x0180 + (n) * 4)
#define GICD_ISPENDR(n) (0x0200 + (n) * 4)
#define GICD_ICPENDR(n) (0x0280 + (n) * 4)
#define GICD_ISACTIVER(n) (0x0300 + (n) * 4)
#define GICD_ICACTIVER(n) (0x0380 + (n) * 4)
#define GICD_IPRIORITYR(n) (0x0400 + (n) * 4)
#define GICD_ITARGETSR(n) (0x0800 + (n) * 4) /* GICv2 only */
#define GICD_ICFGR(n) (0x0C00 + (n) * 4)
#define GICD_IGRPMODR(n) (0x0D00 + (n) * 4)
#define GICD_NSACR(n) (0x0E00 + (n) * 4)
#define GICD_SGIR 0x0F00 /* GICv2 only */
#define GICD_CPENDSGIR(n) (0x0F10 + (n) * 4)
#define GICD_SPENDSGIR(n) (0x0F20 + (n) * 4)
#define GICD_IROUTER(n) (0x6000 + (n) * 8) /* GICv3 only */
#define GICD_PIDR2 0xFFE8

/* GICD_CTLR bits, as Secure software sees them with two security states */
#define GICD_CTLR_EN_GRP0 (1 << 0)
#define GICD_CTLR_EN_GRP1_NS (1 << 1)
#define GICD_CTLR_EN_GRP1_S (1 << 2)
#define GICD_CTLR_ARE_S (1 << 4)
#define GICD_CTLR_ARE_NS (1 << 5)
#define GICD_CTLR_DS (1 << 6)
#define GICD_CTLR_E1NWF (1 << 7)
#define GICD_CTLR_RWP (1u << 31)

/* GICD_CTLR as Non-secure software (this hypervisor, a guest) sees it, and
 * as a GIC with one security state (DS = 1) has it: affinity routing is
 * bit 4 in both, and setting bits 0 and 1 enables group 1 either way
 * (NS view: EnableGrp1 / EnableGrp1A; DS = 1: EnableGrp0 / EnableGrp1). */
#define GICD_CTLR_ARE (1 << 4)
#define GICD_CTLR_ENABLE_G0_OR_G1 (1 << 0)
#define GICD_CTLR_ENABLE_G1 (1 << 1)

/* GICD_TYPER bits */
#define GICD_TYPER_ITLINES_MASK 0x1F
#define GICD_TYPER_CPUNUM_SHIFT 5
#define GICD_TYPER_CPUNUM_MASK (0x7 << 5)
#define GICD_TYPER_SECEXT (1 << 10)
#define GICD_TYPER_MBIS (1 << 16)
#define GICD_TYPER_LPIS (1 << 17)
#define GICD_TYPER_DVIS (1 << 18)
#define GICD_TYPER_ID_BITS_SHIFT 19
#define GICD_TYPER_ID_BITS_MASK (0x1F << 19)
#define GICD_TYPER_A3V (1 << 24)
#define GICD_TYPER_NO1N (1 << 25)
#define GICD_TYPER_RSS (1 << 26)

/* ===========================================================================
 * GICv3 Redistributor (GICR) Registers
 * ===========================================================================
 */

#define GICR_BASE_DEFAULT 0x080A0000

/* GICR frame offsets */
#define GICR_RD_BASE 0x00000  /* RD_base frame */
#define GICR_SGI_BASE 0x10000 /* SGI_base frame */

/* GICR_RD_BASE registers */
#define GICR_CTLR 0x0000
#define GICR_IIDR 0x0004
#define GICR_TYPER 0x0008
#define GICR_STATUSR 0x0010
#define GICR_WAKER 0x0014
#define GICR_SETLPIR 0x0040
#define GICR_CLRLPIR 0x0048
#define GICR_PROPBASER 0x0070
#define GICR_PENDBASER 0x0078
#define GICR_INVLPIR 0x00A0
#define GICR_INVALLR 0x00B0
#define GICR_SYNCR 0x00C0
#define GICR_PIDR2 0xFFE8

/* GICR_SGI_BASE registers (same as GICD for PPIs/SGIs) */
#define GICR_IGROUPR0 0x0080
#define GICR_ISENABLER0 0x0100
#define GICR_ICENABLER0 0x0180
#define GICR_ISPENDR0 0x0200
#define GICR_ICPENDR0 0x0280
#define GICR_ISACTIVER0 0x0300
#define GICR_ICACTIVER0 0x0380
#define GICR_IPRIORITYR(n) (0x0400 + (n) * 4)
#define GICR_ICFGR0 0x0C00
#define GICR_ICFGR1 0x0C04
#define GICR_IGRPMODR0 0x0D00
#define GICR_NSACR 0x0E00

/* GICR_CTLR bits */
#define GICR_CTLR_EN_LPIS (1 << 0)
#define GICR_CTLR_RWP (1 << 3)
#define GICR_CTLR_DPG0 (1 << 24)
#define GICR_CTLR_DPG1NS (1 << 25)
#define GICR_CTLR_DPG1S (1 << 26)
#define GICR_CTLR_UWP (1u << 31)

/* GICR_TYPER bits */
#define GICR_TYPER_PLPIS (1ULL << 0)
#define GICR_TYPER_VLPIS (1ULL << 1)
#define GICR_TYPER_DIRTY (1ULL << 2)
#define GICR_TYPER_DIRECTLPIS (1ULL << 3)
#define GICR_TYPER_LAST (1ULL << 4)
#define GICR_TYPER_DPGS (1ULL << 5)
#define GICR_TYPER_PROC_NUM_SHIFT 8
#define GICR_TYPER_PROC_NUM_MASK (0xFFFFULL << 8)
#define GICR_TYPER_COMMON_LPI_AFF_SHIFT 24
#define GICR_TYPER_AFF_SHIFT 32

/* GICR_WAKER bits */
#define GICR_WAKER_PROCESSOR_SLEEP (1 << 1)
#define GICR_WAKER_CHILDREN_ASLEEP (1 << 2)

/* ===========================================================================
 * GICv3 CPU Interface System Registers
 * ===========================================================================
 */

/* ICC system registers */
#define ICC_PMR_EL1 "S3_0_C4_C6_0"
#define ICC_IAR0_EL1 "S3_0_C12_C8_0"
#define ICC_EOIR0_EL1 "S3_0_C12_C8_1"
#define ICC_HPPIR0_EL1 "S3_0_C12_C8_2"
#define ICC_BPR0_EL1 "S3_0_C12_C8_3"
#define ICC_AP0R0_EL1 "S3_0_C12_C8_4"
#define ICC_AP0R1_EL1 "S3_0_C12_C8_5"
#define ICC_AP0R2_EL1 "S3_0_C12_C8_6"
#define ICC_AP0R3_EL1 "S3_0_C12_C8_7"
#define ICC_AP1R0_EL1 "S3_0_C12_C9_0"
#define ICC_AP1R1_EL1 "S3_0_C12_C9_1"
#define ICC_AP1R2_EL1 "S3_0_C12_C9_2"
#define ICC_AP1R3_EL1 "S3_0_C12_C9_3"
#define ICC_DIR_EL1 "S3_0_C12_C11_1"
#define ICC_RPR_EL1 "S3_0_C12_C11_3"
#define ICC_SGI1R_EL1 "S3_0_C12_C11_5"
#define ICC_ASGI1R_EL1 "S3_0_C12_C11_6"
#define ICC_SGI0R_EL1 "S3_0_C12_C11_7"
#define ICC_IAR1_EL1 "S3_0_C12_C12_0"
#define ICC_EOIR1_EL1 "S3_0_C12_C12_1"
#define ICC_HPPIR1_EL1 "S3_0_C12_C12_2"
#define ICC_BPR1_EL1 "S3_0_C12_C12_3"
#define ICC_CTLR_EL1 "S3_0_C12_C12_4"
#define ICC_SRE_EL1 "S3_0_C12_C12_5"
#define ICC_IGRPEN0_EL1 "S3_0_C12_C12_6"
#define ICC_IGRPEN1_EL1 "S3_0_C12_C12_7"

/* ICH (hypervisor) system registers */
#define ICC_SRE_EL2 "S3_4_C12_C9_5"
#define ICH_AP0R0_EL2 "S3_4_C12_C8_0"
#define ICH_AP0R1_EL2 "S3_4_C12_C8_1"
#define ICH_AP0R2_EL2 "S3_4_C12_C8_2"
#define ICH_AP0R3_EL2 "S3_4_C12_C8_3"
#define ICH_AP1R0_EL2 "S3_4_C12_C9_0"
#define ICH_AP1R1_EL2 "S3_4_C12_C9_1"
#define ICH_AP1R2_EL2 "S3_4_C12_C9_2"
#define ICH_AP1R3_EL2 "S3_4_C12_C9_3"
#define ICH_HCR_EL2 "S3_4_C12_C11_0"
#define ICH_VTR_EL2 "S3_4_C12_C11_1"
#define ICH_MISR_EL2 "S3_4_C12_C11_2"
#define ICH_EISR_EL2 "S3_4_C12_C11_3"
#define ICH_ELRSR_EL2 "S3_4_C12_C11_5"
#define ICH_VMCR_EL2 "S3_4_C12_C11_7"
#define ICH_LR0_EL2 "S3_4_C12_C12_0"
#define ICH_LR1_EL2 "S3_4_C12_C12_1"
#define ICH_LR2_EL2 "S3_4_C12_C12_2"
#define ICH_LR3_EL2 "S3_4_C12_C12_3"
#define ICH_LR4_EL2 "S3_4_C12_C12_4"
#define ICH_LR5_EL2 "S3_4_C12_C12_5"
#define ICH_LR6_EL2 "S3_4_C12_C12_6"
#define ICH_LR7_EL2 "S3_4_C12_C12_7"
#define ICH_LR8_EL2 "S3_4_C12_C13_0"
#define ICH_LR9_EL2 "S3_4_C12_C13_1"
#define ICH_LR10_EL2 "S3_4_C12_C13_2"
#define ICH_LR11_EL2 "S3_4_C12_C13_3"
#define ICH_LR12_EL2 "S3_4_C12_C13_4"
#define ICH_LR13_EL2 "S3_4_C12_C13_5"
#define ICH_LR14_EL2 "S3_4_C12_C13_6"
#define ICH_LR15_EL2 "S3_4_C12_C13_7"

/* ICH_HCR_EL2 bits */
#define ICH_HCR_EN (1 << 0)
#define ICH_HCR_UIE (1 << 1)
#define ICH_HCR_LRENPIE (1 << 2)
#define ICH_HCR_NPIE (1 << 3)
#define ICH_HCR_VGRP0EIE (1 << 4)
#define ICH_HCR_VGRP0DIE (1 << 5)
#define ICH_HCR_VGRP1EIE (1 << 6)
#define ICH_HCR_VGRP1DIE (1 << 7)
#define ICH_HCR_TC (1 << 10)
#define ICH_HCR_TALL0 (1 << 11)
#define ICH_HCR_TALL1 (1 << 12)
#define ICH_HCR_TSEI (1 << 13)
#define ICH_HCR_TDIR (1 << 14)
#define ICH_HCR_EOI_COUNT_SHIFT 27
#define ICH_HCR_EOI_COUNT_MASK (0x1F << 27)

/* ICH_VMCR_EL2 bits */
#define ICH_VMCR_VENG0 (1 << 0)
#define ICH_VMCR_VENG1 (1 << 1)
#define ICH_VMCR_VACKCTL (1 << 2)
#define ICH_VMCR_VFIQEN (1 << 3)
#define ICH_VMCR_VCBPR (1 << 4)
#define ICH_VMCR_VEOIM (1 << 9)
#define ICH_VMCR_VBPR1_SHIFT 18
#define ICH_VMCR_VBPR1_MASK (0x7 << 18)
#define ICH_VMCR_VBPR0_SHIFT 21
#define ICH_VMCR_VBPR0_MASK (0x7 << 21)
#define ICH_VMCR_VPMR_SHIFT 24
#define ICH_VMCR_VPMR_MASK (0xFF << 24)

/* ICH_LR bits */
#define ICH_LR_VINTID_MASK 0xFFFFFFFF
#define ICH_LR_PINTID_SHIFT 32
#define ICH_LR_PINTID_MASK (0x3FFULL << 32)
#define ICH_LR_PRIORITY_SHIFT 48
#define ICH_LR_PRIORITY_MASK (0xFFULL << 48)
#define ICH_LR_GROUP (1ULL << 60)
#define ICH_LR_HW (1ULL << 61)
#define ICH_LR_STATE_SHIFT 62
#define ICH_LR_STATE_MASK (3ULL << 62)
#define ICH_LR_STATE_INVALID (0ULL << 62)
#define ICH_LR_STATE_PENDING (1ULL << 62)
#define ICH_LR_STATE_ACTIVE (2ULL << 62)
#define ICH_LR_STATE_ACTIVE_PENDING (3ULL << 62)

/* ===========================================================================
 * Virtual GIC Data Structures
 * ===========================================================================
 */

#define VGIC_MAX_CPUS 8
#define VGIC_MAX_LRS 16
#define VGIC_NR_PRIVATE_IRQS 32
#define VGIC_NR_SGIS 16
#define VGIC_NR_PPIS 16

/* vgic_irq_t.state bits */
#define VGIC_STATE_PENDING 1
#define VGIC_STATE_ACTIVE 2

/* Virtual interrupt state.
 *
 * While an interrupt sits in a list register (lr >= 0) the LR is the
 * authority for its pending/active state: vgic_sync_from_lrs() copies it
 * back after the guest has run, vgic_sync_to_lrs() rewrites the LR from
 * state before the guest runs again. An interrupt is in at most one LR.
 *
 * pend_latch: made pending (by another CPU, an SGI, a timer) while in an
 * LR. If the guest is running, the LR in the hardware does not show it,
 * and the copy back at its next exit would lose it; vgic_sync_from_lrs()
 * adds it back instead. vgic_sync_to_lrs() clears it when it writes the
 * LR from state, which then includes it.
 */
typedef struct {
    uint16_t intid;
    uint8_t priority;
    uint8_t state;  /* VGIC_STATE_PENDING | VGIC_STATE_ACTIVE */
    uint8_t config; /* 0=level, 1=edge */
    uint8_t group;  /* 0 or 1 */
    uint8_t enabled;
    uint8_t hw;         /* Hardware interrupt backing */
    int8_t lr;          /* list register holding it, or -1 */
    uint8_t line_level; /* level-triggered: input line currently high */
    uint8_t pend_latch; /* see above */
    uint32_t hw_intid;  /* Physical interrupt ID if hw=1 */
    uint64_t target;    /* GICD_IROUTER (affinity; Aff0 picks the vCPU) */
} vgic_irq_t;

/* Per-vCPU GIC state */
typedef struct {
    /* CPU interface state */
    uint64_t icc_sre_el1;
    uint64_t icc_ctlr_el1;
    uint64_t icc_pmr_el1;
    uint64_t icc_bpr0_el1;
    uint64_t icc_bpr1_el1;
    uint64_t icc_igrpen0_el1;
    uint64_t icc_igrpen1_el1;
    uint32_t icc_ap0r[4];
    uint32_t icc_ap1r[4];

    /* Hypervisor state */
    uint64_t ich_hcr_el2;
    uint64_t ich_vmcr_el2;
    uint64_t ich_lr[VGIC_MAX_LRS];
    uint32_t num_lrs;
    uint32_t num_pri_bits;

    /* Private interrupts (SGIs + PPIs) */
    vgic_irq_t private_irqs[VGIC_NR_PRIVATE_IRQS];

    /* Pending interrupts that did not fit in the LRs at the last
     * vgic_sync_to_lrs() (ICH_HCR_EL2.UIE is set while this is non-zero). */
    uint32_t pending_count;

    /* GICR_WAKER.ProcessorSleep (ChildrenAsleep follows it) */
    uint8_t waker_sleep;
} vgic_cpu_t;

/* Called when the guest enables, disables or reroutes a hardware-backed
 * SPI (vgic_set_hw), so the physical interrupt can follow: enable 1/0,
 * target_vcpu the vCPU its GICD_IROUTER now selects. */
typedef void (*vgic_hw_spi_fn)(void *opaque, uint32_t intid, int enable,
                               uint32_t target_vcpu);

/* Virtual GIC distributor */
typedef struct {
    uint8_t version; /* 2 or 3 */
    uint8_t enabled;    /* GICD_CTLR.EnableGrp1 */
    uint8_t are_ns; /* Affinity routing enable */
    uint8_t enabled_g0; /* GICD_CTLR.EnableGrp0 (no group 0 delivery) */
    uint8_t nr_cpus;
    uint32_t nr_spis;

    /* Base addresses (for MMIO emulation) */
    uint64_t gicd_base;
    uint64_t gicr_base;

    /* SPI state */
    vgic_irq_t *spis;

    /* Hardware-backed SPIs: told about guest enable/route changes */
    vgic_hw_spi_fn hw_spi_cb;
    void *hw_spi_opaque;

    /* Per-CPU state */
    vgic_cpu_t cpu[VGIC_MAX_CPUS];

} vgic_t;

/* ===========================================================================
 * Function Declarations
 * ===========================================================================
 */

/* Initialization */
int gic_init(void);
int gic_get_version(void);
uint64_t gic_get_gicd_base(void);
uint64_t gic_get_gicr_base(void);

/* Virtual GIC management */
int vgic_create(vgic_t *vgic, uint8_t version, uint32_t nr_cpus,
                uint32_t nr_spis);
void vgic_destroy(vgic_t *vgic);
int vgic_vcpu_init(vgic_t *vgic, uint32_t vcpu_id);
void vgic_vcpu_reset(vgic_t *vgic, uint32_t vcpu_id);

/* Interrupt injection */
int vgic_inject_irq(vgic_t *vgic, uint32_t vcpu_id, uint32_t intid, bool level);
int vgic_inject_spi(vgic_t *vgic, uint32_t intid, bool level);
int vgic_inject_lpi(vgic_t *vgic, uint32_t intid);
/*
 * Back a virtual interrupt with physical INTID hw_intid: its list register
 * gets HW = 1, so the guest's deactivation deactivates the physical
 * interrupt (which the hypervisor left active after its priority drop).
 * Such an interrupt is level-triggered from the physical source: once the
 * guest completes it, it is pending again only when the physical one
 * fires again. vcpu_id picks the vCPU for a private INTID.
 */
int vgic_set_hw(vgic_t *vgic, uint32_t vcpu_id, uint32_t intid, uint32_t hw_intid);
/*
 * A guest write of ICC_SGI1R_EL1 (or ICC_ASGI1R_EL1) on vCPU from:
 * latches the SGI pending on each target vCPU (Aff0 = vCPU id; Aff1-3
 * must be 0) and returns the bitmask of target vCPUs, so the caller can
 * kick the physical CPUs they run on. IRM = 1 targets all but the sender.
 */
uint32_t vgic_sgi1r(vgic_t *vgic, uint32_t from, uint64_t sgi1r);
/* The vCPU an SPI is routed to (GICD_IROUTER Aff0; 0 if out of range). */
uint32_t vgic_spi_target(const vgic_t *vgic, uint32_t intid);
/* 1 if the vCPU has a deliverable interrupt not yet in a list register. */
int vgic_vcpu_has_pending(vgic_t *vgic, uint32_t vcpu_id);

/* List register management */
int vgic_sync_from_lrs(vgic_t *vgic, uint32_t vcpu_id);
int vgic_sync_to_lrs(vgic_t *vgic, uint32_t vcpu_id);
int vgic_populate_lr(vgic_t *vgic, uint32_t vcpu_id, vgic_irq_t *irq, int lr);

/* MMIO emulation of the distributor (GICD, 64 KiB at gicd_base) and the
 * redistributors (GICR, VGIC_GICR_STRIDE a vCPU at gicr_base: RD_base,
 * then SGI_base). 0 = handled (including RAZ/WI), -1 = neither. size is
 * 1, 2, 4 or 8. */
#define VGIC_GICR_STRIDE 0x20000
int vgic_mmio_read(vgic_t *vgic, uint64_t addr, uint64_t *val, int size);
int vgic_mmio_write(vgic_t *vgic, uint64_t addr, uint64_t val, int size);

/* Maintenance interrupt handling */
void vgic_handle_maint_irq(vgic_t *vgic, uint32_t vcpu_id);

/* Hardware GIC access */
void gic_hyp_init(void);
/* Every CPU, once its MMU is on: system-register interface at EL2, the
 * redistributor awake, the hypervisor's private interrupts (GIC_SGI_KICK,
 * GIC_PPI_MAINT, GIC_PPI_VTIMER) group 1 and enabled, EOImode 1 (a
 * priority drop at EOI; deactivation is separate, by ICC_DIR_EL1 or, for
 * an interrupt forwarded to a guest, by the guest through its list
 * register), and the virtual interface (gic_hyp_init). */
void gic_hyp_cpu_init(void);
/* A physical SPI the hypervisor passes through: group 1, priority 0x80,
 * level-sensitive, left disabled (the guest's enable turns it on). */
void gic_spi_hyp_setup(uint32_t intid);
/* Physical SGI to CPU index cpu (el2_cpu_index numbering). */
void gic_send_sgi(uint32_t cpu, uint32_t sgi);
void gic_cpu_init(void);
uint32_t gic_get_num_lrs(void);
uint32_t gic_get_num_pri_bits(void);
void gic_write_lr(uint32_t lr, uint64_t val);
uint64_t gic_read_lr(uint32_t lr);
void gic_dist_enable(void);
void gic_dist_disable(void);
void gic_redist_wakeup(void);
void gic_set_irq_priority(uint32_t intid, uint8_t priority);
void gic_set_irq_target(uint32_t intid, uint64_t mpidr);
void gic_enable_irq(uint32_t intid);
void gic_disable_irq(uint32_t intid);
void gic_set_irq_pending(uint32_t intid);
void gic_clear_irq_pending(uint32_t intid);
uint32_t gic_ack_irq(void);
void gic_end_irq(uint32_t intid);
void gic_deactivate_irq(uint32_t intid);

#endif /* QUANTAVIRT_AARCH64_GIC_H */