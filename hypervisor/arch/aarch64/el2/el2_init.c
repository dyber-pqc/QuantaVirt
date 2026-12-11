/* ===========================================================================
 * QuantaVirt Hypervisor - AArch64 EL2 Initialization
 * File: hypervisor/arch/aarch64/el2/el2_init.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * EL2 initialization and feature detection for ARMv8-A hypervisor.
 * ===========================================================================
 */

#include "el2.h"
#include "../include/aarch64_hw.h"
#include "../stage2/stage2.h"

/* ===========================================================================
 * Feature Detection
 * ===========================================================================
 */

/* ID register field extraction */
#define ID_FIELD(reg, field, width)                                            \
    (((reg) >> (field)) & ((1ULL << (width)) - 1))

/* ID_AA64MMFR0_EL1 fields */
#define ID_AA64MMFR0_PARANGE_SHIFT 0
#define ID_AA64MMFR0_TGRAN4_SHIFT 28
#define ID_AA64MMFR0_TGRAN64_SHIFT 24
#define ID_AA64MMFR0_TGRAN16_SHIFT 20

/* ID_AA64PFR0_EL1 fields */
#define ID_AA64PFR0_EL2_SHIFT 8
#define ID_AA64PFR0_GIC_SHIFT 24
#define ID_AA64PFR0_SEL2_SHIFT 36

/* ID_AA64MMFR1_EL1 fields */
#define ID_AA64MMFR1_HAFDBS_SHIFT 0
#define ID_AA64MMFR1_VMIDBITS_SHIFT 4
#define ID_AA64MMFR1_VH_SHIFT 8

/* Feature support structure */
typedef struct {
    uint8_t el2_supported;
    uint8_t el2_secure;
    uint8_t vhe_supported;
    uint8_t gicv3_sysreg;
    uint8_t pa_range;
    uint8_t tgran4k;
    uint8_t tgran16k;
    uint8_t tgran64k;
    uint8_t vmid_16bit;
    uint8_t hafdbs; /* Hardware AF/DB update */
    uint8_t ttl;    /* Translation table level hint */
} el2_features_t;

static el2_features_t el2_features;

int el2_check_support(void) {
    uint64_t pfr0 = read_sysreg(id_aa64pfr0_el1);
    uint64_t mmfr0 = read_sysreg(id_aa64mmfr0_el1);
    uint64_t mmfr1 = read_sysreg(id_aa64mmfr1_el1);

    /* Check EL2 support */
    uint64_t el2_field = ID_FIELD(pfr0, ID_AA64PFR0_EL2_SHIFT, 4);
    if (el2_field == 0) {
        return -1; /* EL2 not implemented */
    }

    el2_features.el2_supported = 1;
    /* FEAT_SEL2: EL2 can also be enabled in Secure state */
    el2_features.el2_secure = ID_FIELD(pfr0, ID_AA64PFR0_SEL2_SHIFT, 4) >= 1;

    /* FEAT_VHE (HCR_EL2.E2H): ID_AA64MMFR1_EL1.VH */
    el2_features.vhe_supported = ID_FIELD(mmfr1, ID_AA64MMFR1_VH_SHIFT, 4) >= 1;

    /* Check GICv3 system register interface */
    uint64_t gic_field = ID_FIELD(pfr0, ID_AA64PFR0_GIC_SHIFT, 4);
    el2_features.gicv3_sysreg = (gic_field >= 1);

    /* Check physical address range */
    el2_features.pa_range = (uint8_t)ID_FIELD(mmfr0, ID_AA64MMFR0_PARANGE_SHIFT, 4);

    /* Check supported granule sizes */
    uint64_t tgran4 = ID_FIELD(mmfr0, ID_AA64MMFR0_TGRAN4_SHIFT, 4);
    uint64_t tgran16 = ID_FIELD(mmfr0, ID_AA64MMFR0_TGRAN16_SHIFT, 4);
    uint64_t tgran64 = ID_FIELD(mmfr0, ID_AA64MMFR0_TGRAN64_SHIFT, 4);

    el2_features.tgran4k = (tgran4 == 0 || tgran4 == 1);
    el2_features.tgran16k = (tgran16 == 1 || tgran16 == 2);
    el2_features.tgran64k = (tgran64 == 0);

    /* Check VMID size support */
    uint64_t vmid = ID_FIELD(mmfr1, ID_AA64MMFR1_VMIDBITS_SHIFT, 4);
    el2_features.vmid_16bit = (vmid >= 2);

    /* Check Hardware AF/DB support */
    el2_features.hafdbs = (uint8_t)ID_FIELD(mmfr1, ID_AA64MMFR1_HAFDBS_SHIFT, 4);

    return 0;
}

/* ===========================================================================
 * EL2 Initialization
 * ===========================================================================
 */

static void el2_init_hcr(void) {
    /*
     * No guest yet: EL1 is AArch64 and nothing else is enabled. Each vCPU
     * loads its own HCR_EL2 (vcpu_init) in el2_vcpu_run().
     */
    write_sysreg(hcr_el2, HCR_RW);
    isb();
}

/* PARange encoding -> bits */
static uint8_t pa_range_bits(uint8_t pa_range) {
    static const uint8_t bits[] = {32, 36, 40, 42, 44, 48, 52};
    return pa_range < sizeof(bits) ? bits[pa_range] : 48;
}

static void el2_init_vtcr(void) {
    /*
     * A valid default for an IPA space as large as the PA space (at most
     * 48 bits, 4 KiB granule). Each VM's stage-2 context computes its own
     * (s2_make_vtcr), loaded on entry.
     */
    uint8_t ipa_bits = pa_range_bits(el2_features.pa_range);
    if (ipa_bits > 48) {
        ipa_bits = 48;
    }
    uint64_t vtcr = s2_make_vtcr(ipa_bits, 0 /* 4 KiB */);

    if (el2_features.vmid_16bit) {
        vtcr |= VTCR_VS;
    }

    write_sysreg(vtcr_el2, vtcr);
    isb();
}

/* CPTR_EL2 (E2H=0) bits that are RES1, or that trap SVE (TZ, bit 8) and
 * SME (TSM, bit 12), which guests are not given: 0x33FF, as Linux. */
#define CPTR_EL2_NVHE_RES1 0x33FFULL

static void el2_init_cptr(void) {
    /* FP/SIMD (TFP) and CPACR_EL1 (TCPAC) are not trapped. The hypervisor
     * itself is built -mgeneral-regs-only and never touches FP state, so
     * a guest's FP/SIMD registers stay live in hardware across exits. */
    write_sysreg(cptr_el2, CPTR_EL2_NVHE_RES1);
    isb();
}

static void el2_init_mdcr(void) {
    /* HPMN: give EL1 every implemented counter (PMCR_EL0.N, bits [15:11]).
     * HPME is left clear: EL2 keeps none for itself. */
    uint64_t pmcr_n = (read_sysreg(pmcr_el0) >> 11) & 0x1F;
    write_sysreg(mdcr_el2, pmcr_n & MDCR_HPMN_MASK);
    isb();
}

static void el2_init_vectors(void) {
    /* Set EL2 exception vectors */
    extern void el2_vectors(void);
    write_sysreg(vbar_el2, (uint64_t)(uintptr_t)el2_vectors);
    isb();
}

static void el2_init_timer(void) {
    /* Configure virtual timer offset (initially 0) */
    write_sysreg(cntvoff_el2, 0);

    /* Enable timer access from EL1 */
    uint64_t cnthctl = 0;
    cnthctl |= (1u << 0); /* EL1PCTEN - Physical counter */
    cnthctl |= (1u << 1); /* EL1PCEN - Physical timer */
    write_sysreg(cnthctl_el2, cnthctl);

    isb();
}

int el2_init(void) {
    /* Check current exception level */
    uint64_t current_el = (read_sysreg(CurrentEL) >> 2) & 0x3;

    if (current_el != 2) {
        /* Not running at EL2 */
        return -1;
    }

    /* Check feature support */
    if (el2_check_support() < 0) {
        return -1;
    }

    /* Initialize HCR_EL2 */
    el2_init_hcr();

    /* Initialize VTCR_EL2 */
    el2_init_vtcr();

    /* Initialize CPTR_EL2 */
    el2_init_cptr();

    /* Initialize MDCR_EL2 */
    el2_init_mdcr();

    /* Set up exception vectors */
    el2_init_vectors();

    /* Initialize timer virtualization */
    el2_init_timer();

    /* Clear VTTBR (no guest yet) */
    write_sysreg(vttbr_el2, 0);

    dsb(ish);
    isb();

    return 0;
}

int el2_enable(void) {
    /* At this point EL2 should already be initialized */
    /* This function can enable additional features */

    uint64_t hcr = read_sysreg(hcr_el2);

    /* Verify VM bit is set */
    if (!(hcr & HCR_VM)) {
        hcr |= HCR_VM;
        write_sysreg(hcr_el2, hcr);
        isb();
    }

    return 0;
}

/* ===========================================================================
 * vCPU Initialization
 * ===========================================================================
 */

int vcpu_init(vcpu_state_t *vcpu, uint16_t vmid) {
    if (!vcpu) {
        return -1;
    }

    /* Zero all state */
    uint8_t *p = (uint8_t *)vcpu;
    for (uint32_t i = 0; i < sizeof(vcpu_state_t); i++) {
        p[i] = 0;
    }

    /* Set VMID */
    vcpu->vmid = vmid;

    /* Set default HCR_EL2 */
    vcpu->hcr_el2 = HCR_VM | HCR_RW | HCR_IMO | HCR_FMO | HCR_AMO;
    vcpu->hcr_el2 |= HCR_TSC | HCR_TVM | HCR_TRVM;

    /* Set initial PSTATE: EL1h, interrupts masked */
    vcpu->gp.pstate = 0x3C5; /* EL1h, DAIF masked */

    /* Set VMPIDR and VPIDR to match host */
    vcpu->vmpidr_el2 = read_sysreg(mpidr_el1) & 0xFF00FFFFFF;
    vcpu->vpidr_el2 = read_sysreg(midr_el1);

    /* Initialize system registers */
    vcpu->sys.sctlr_el1 = 0x30D00800; /* Reset value */
    vcpu->sys.cpacr_el1 = 0;
    vcpu->sys.mair_el1 = 0;
    vcpu->sys.tcr_el1 = 0;

    /* Power state */
    vcpu->power_state = VCPU_POWER_ON;

    return 0;
}

int vcpu_reset(vcpu_state_t *vcpu) {
    if (!vcpu) {
        return -1;
    }

    /* Save values that should persist across reset */
    uint16_t vmid = vcpu->vmid;
    uint64_t vttbr = vcpu->vttbr_el2;
    uint64_t vtcr = vcpu->vtcr_el2;

    int ret = vcpu_init(vcpu, vmid);

    /* Restore Stage 2 translation config */
    vcpu->vttbr_el2 = vttbr;
    vcpu->vtcr_el2 = vtcr;

    return ret;
}

void vcpu_set_entry(vcpu_state_t *vcpu, uint64_t entry, uint64_t arg) {
    if (!vcpu) {
        return;
    }

    vcpu->gp.pc = entry;
    vcpu->gp.x[0] = arg; /* DTB pointer or other argument */

    /* Set initial stack pointer (guest should set this properly) */
    vcpu->gp.sp_el1 = 0;
}

/* ===========================================================================
 * Feature Query Functions
 * ===========================================================================
 */

int el2_has_vhe(void) { return el2_features.vhe_supported; }

int el2_has_gicv3_sysreg(void) { return el2_features.gicv3_sysreg; }

int el2_get_pa_range(void) { return el2_features.pa_range; }

int el2_has_16bit_vmid(void) { return el2_features.vmid_16bit; }