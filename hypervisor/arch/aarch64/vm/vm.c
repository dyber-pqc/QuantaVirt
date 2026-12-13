/* ===========================================================================
 * QuantaVirt Hypervisor - AArch64 virtual machine
 * File: hypervisor/arch/aarch64/vm/vm.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * See vm.h.
 * ===========================================================================
 */

#include "vm.h"

#include "../el2/el2_smp.h"

/* The vCPU whose FP/SIMD registers each physical CPU holds (lazy switch). */
static vm_vcpu_t *fp_owner[VM_MAX_PCPUS];

#define CPTR_EL2_RES1_TRAPS 0x33FFULL /* RES1, and TZ/TSM: SVE, SME trap */
#define CNTHCTL_EL1PCTEN (1ULL << 0)
#define HCR_BSU_IS (1ULL << 10)

/* ESR ISS of a trapped MSR/MRS (EC 0x18) */
#define VSYS_OP0(iss) (((iss) >> 20) & 0x3)
#define VSYS_OP2(iss) (((iss) >> 17) & 0x7)
#define VSYS_OP1(iss) (((iss) >> 14) & 0x7)
#define VSYS_CRN(iss) (((iss) >> 10) & 0xF)
#define VSYS_RT(iss) (((iss) >> 5) & 0x1F)
#define VSYS_CRM(iss) (((iss) >> 1) & 0xF)
#define VSYS_READ(iss) ((iss)&0x1)
#define VSYS_ENC(op0, op1, crn, crm, op2)                                       \
    (((uint32_t)(op0) << 14) | ((uint32_t)(op1) << 11) | ((uint32_t)(crn) << 7) | \
     ((uint32_t)(crm) << 3) | (uint32_t)(op2))

#define ENC_ICC_SGI1R VSYS_ENC(3, 0, 12, 11, 5)
#define ENC_ICC_ASGI1R VSYS_ENC(3, 0, 12, 11, 6)
#define ENC_ICC_SGI0R VSYS_ENC(3, 0, 12, 11, 7)
#define ENC_CNTP_TVAL VSYS_ENC(3, 3, 14, 2, 0)
#define ENC_CNTP_CTL VSYS_ENC(3, 3, 14, 2, 1)
#define ENC_CNTP_CVAL VSYS_ENC(3, 3, 14, 2, 2)

/* PSCI / SMCCC function IDs */
#define VPSCI_VERSION 0x84000000U
#define VPSCI_CPU_SUSPEND 0x84000001U
#define VPSCI_CPU_OFF 0x84000002U
#define VPSCI_CPU_ON 0x84000003U
#define VPSCI_AFFINITY_INFO 0x84000004U
#define VPSCI_MIGRATE_INFO_TYPE 0x84000006U
#define VPSCI_SYSTEM_OFF 0x84000008U
#define VPSCI_SYSTEM_RESET 0x84000009U
#define VPSCI_FEATURES 0x8400000AU
#define VPSCI_SMC64 0x40000000U /* SMC64 variant: bit 30 */
#define VSMCCC_VERSION 0x80000000U

static void vm_zero(void *p, size_t n) {
    volatile uint8_t *b = p;
    while (n--)
        *b++ = 0;
}

static uint32_t this_pcpu(void) {
    uint32_t c = el2_cpu_index();
    return c < VM_MAX_PCPUS ? c : 0;
}

/* ===========================================================================
 * Setup
 * ===========================================================================
 */

static uint64_t pcpu_mpidr(uint32_t pcpu) {
    return ((uint64_t)(pcpu / 16) << 8) | (pcpu % 16);
}

/* The guest enabled, disabled or rerouted a passed-through SPI. Called
 * with vm->lock held (from the vGIC's MMIO emulation). */
static void vm_hw_spi_changed(void *opaque, uint32_t intid, int enable, uint32_t target) {
    vm_t *vm = opaque;
    if (target >= vm->nr_vcpus) {
        target = 0;
    }
    if (enable) {
        gic_set_irq_target(intid, pcpu_mpidr(vm->vcpu[target].pcpu));
        gic_enable_irq(intid);
    } else {
        gic_disable_irq(intid);
    }
}

int vm_init(vm_t *vm, uint16_t vmid, uint32_t nr_vcpus, uint32_t nr_spis, uint8_t ipa_bits) {
    if (!vm || nr_vcpus == 0 || nr_vcpus > VM_MAX_VCPUS) {
        return -1;
    }
    vm_zero(vm, sizeof(*vm));
    if (s2_init(&vm->s2, vmid, ipa_bits) < 0) {
        return -1;
    }
    if (vgic_create(&vm->vgic, 3, nr_vcpus, nr_spis) < 0) {
        return -1;
    }
    vm->vgic.gicd_base = VM_GICD_IPA;
    vm->vgic.gicr_base = VM_GICR_IPA;
    vm->vgic.hw_spi_cb = vm_hw_spi_changed;
    vm->vgic.hw_spi_opaque = vm;
    vm->nr_vcpus = nr_vcpus;

    /* Stage 2 and virtual interrupts on; physical interrupts, SErrors and
     * SMCs to EL2; ID registers trapped for vm_sanitize_id_reg; barriers
     * and TLB maintenance broadcast inner shareable (a vCPU may run on any
     * CPU the next time). No TWI/TWE: a vCPU idles in WFI on its own CPU,
     * and a physical interrupt wakes it (and exits). No TVM: the guest
     * owns its MMU. */
    vm->hcr = HCR_VM | HCR_RW | HCR_IMO | HCR_FMO | HCR_AMO | HCR_TSC | HCR_TID3 |
              HCR_FB | HCR_BSU_IS;

    for (uint32_t i = 0; i < nr_vcpus; i++) {
        vm_vcpu_t *v = &vm->vcpu[i];
        v->vm = vm;
        v->id = i;
        v->pcpu = i;
        v->power = VM_VCPU_OFF;
        /* The EL1 virtual timer's interrupt: the physical PPI 27 of the
         * CPU the vCPU runs on, deactivated by the guest. */
        vgic_set_hw(&vm->vgic, i, GIC_PPI_VTIMER, GIC_PPI_VTIMER);
    }
    return 0;
}

int vm_map(vm_t *vm, uint64_t ipa, uint64_t pa, uint64_t size, uint64_t attrs) {
    if (!vm) {
        return -1;
    }
    return s2_map_range(&vm->s2, ipa, pa, size, attrs);
}

int vm_add_mmio(vm_t *vm, uint64_t base, uint64_t size, vm_mmio_fn fn, void *opaque) {
    if (!vm || !fn || !size || vm->nr_mmio == VM_MAX_MMIO || base + size < base) {
        return -1;
    }
    vm->mmio[vm->nr_mmio].base = base;
    vm->mmio[vm->nr_mmio].size = size;
    vm->mmio[vm->nr_mmio].fn = fn;
    vm->mmio[vm->nr_mmio].opaque = opaque;
    vm->nr_mmio++;
    return 0;
}

int vm_forward_spi(vm_t *vm, uint32_t intid) {
    if (!vm || vm->nr_fwd_spis == VM_MAX_FWD_SPIS || intid < GIC_SPI_BASE ||
        intid - GIC_SPI_BASE >= vm->vgic.nr_spis) {
        return -1;
    }
    if (vgic_set_hw(&vm->vgic, 0, intid, intid) < 0) {
        return -1;
    }
    gic_spi_hyp_setup(intid);
    vm->fwd_spi[vm->nr_fwd_spis++] = intid;
    return 0;
}

static int is_forwarded(const vm_t *vm, uint32_t intid) {
    for (uint32_t i = 0; i < vm->nr_fwd_spis; i++) {
        if (vm->fwd_spi[i] == intid)
            return 1;
    }
    return 0;
}

/* ===========================================================================
 * vCPU power
 * ===========================================================================
 */

/* Make vCPU v's CPU look at it again (a new interrupt, a shutdown). */
static void kick(vm_t *vm, vm_vcpu_t *from, uint32_t target) {
    vm_vcpu_t *t = &vm->vcpu[target];
    if (t->pcpu != from->pcpu && t->power != VM_VCPU_OFF) {
        gic_send_sgi(t->pcpu, GIC_SGI_KICK);
        from->stats.kicks_sent++;
    }
}

int64_t vm_vcpu_start(vm_t *vm, uint32_t id, uint64_t entry, uint64_t context) {
    int64_t ret = PSCI_RET_SUCCESS;

    if (!vm || id >= vm->nr_vcpus) {
        return PSCI_RET_INVALID_PARAMS;
    }
    qv_spin_lock(&vm->lock);
    vm_vcpu_t *v = &vm->vcpu[id];
    if (v->power == VM_VCPU_ON) {
        ret = PSCI_RET_ALREADY_ON;
    } else if (v->power == VM_VCPU_ON_PENDING) {
        ret = PSCI_RET_ON_PENDING;
    } else {
        v->on_entry = entry;
        v->on_context = context;
        v->power = VM_VCPU_ON_PENDING;
    }
    qv_spin_unlock(&vm->lock);
    cpu_sev(); /* the target's CPU waits in WFE while its vCPU is off */
    return ret;
}

/* Reset vCPU v to the PSCI CPU_ON entry state: EL1h, interrupts masked,
 * MMU off, x0 = context, registers otherwise zero. On v's own CPU. */
static void vcpu_power_on(vm_t *vm, vm_vcpu_t *v, uint32_t pcpu) {
    vcpu_init(&v->st, vm->s2.vmid);
    v->st.hcr_el2 = vm->hcr;
    v->st.vttbr_el2 = vm->s2.vttbr_el2;
    v->st.vtcr_el2 = vm->s2.vtcr_el2;
    v->st.vmpidr_el2 = (1ULL << 31) | v->id; /* Aff0 = vCPU id */
    v->st.gp.pc = v->on_entry;
    v->st.gp.x[0] = v->on_context;
    v->st.gp.pstate = 0x3C5; /* EL1h, DAIF masked */
    v->st.sys.cntvoff_el2 = 0;
    if (fp_owner[pcpu] == v) {
        fp_owner[pcpu] = NULL; /* its registers are the old life's */
    }
    v->power = VM_VCPU_ON;
}

void vm_shutdown(vm_t *vm, int reason) {
    qv_spin_lock(&vm->lock);
    if (vm->shutdown == VM_RUNNING) {
        vm->shutdown = reason;
    }
    qv_spin_unlock(&vm->lock);
    uint32_t me = this_pcpu();
    for (uint32_t i = 0; i < vm->nr_vcpus; i++) {
        if (vm->vcpu[i].pcpu != me && vm->vcpu[i].power != VM_VCPU_OFF) {
            gic_send_sgi(vm->vcpu[i].pcpu, GIC_SGI_KICK);
        }
    }
    cpu_sev();
}

static void stop_on_error(vm_t *vm, vm_vcpu_t *v, uint64_t exc) {
    qv_spin_lock(&vm->lock);
    if (vm->shutdown == VM_RUNNING) {
        vm->err.vcpu = v->id;
        vm->err.esr = v->st.esr_el2;
        vm->err.pc = v->st.gp.pc;
        vm->err.ipa = el2_fault_ipa(v->st.hpfar_el2, v->st.far_el2);
        vm->err.exc = exc;
    }
    qv_spin_unlock(&vm->lock);
    vm_shutdown(vm, VM_SHUTDOWN_ERROR);
}

/* ===========================================================================
 * PSCI (the guest's firmware interface, by HVC or SMC)
 * ===========================================================================
 */

static int vcpu_by_mpidr(const vm_t *vm, uint64_t mpidr, uint32_t *id) {
    if (mpidr & 0xFF00FFFF00ULL) { /* Aff1-Aff3: every vCPU has 0 */
        return -1;
    }
    if ((mpidr & 0xFF) >= vm->nr_vcpus) {
        return -1;
    }
    *id = (uint32_t)(mpidr & 0xFF);
    return 0;
}

int64_t vm_psci(vm_t *vm, vm_vcpu_t *v, int *stop) {
    uint32_t fn = (uint32_t)v->st.gp.x[0];
    uint32_t base = fn & ~VPSCI_SMC64;
    uint64_t a1 = v->st.gp.x[1], a2 = v->st.gp.x[2], a3 = v->st.gp.x[3];
    uint32_t id;

    *stop = 0;
    v->stats.psci++;
    if (!(fn & VPSCI_SMC64)) { /* SMC32 calls take 32-bit arguments */
        a1 &= 0xFFFFFFFF;
        a2 &= 0xFFFFFFFF;
        a3 &= 0xFFFFFFFF;
    }

    switch (base) {
    case VPSCI_VERSION:
        return fn == VPSCI_VERSION ? 0x00010000 : PSCI_RET_NOT_SUPPORTED; /* 1.0 */
    case VPSCI_CPU_ON:
        if (vcpu_by_mpidr(vm, a1, &id) < 0) {
            return PSCI_RET_INVALID_PARAMS;
        }
        return vm_vcpu_start(vm, id, a2, a3);
    case VPSCI_CPU_OFF:
        if (fn != VPSCI_CPU_OFF) {
            return PSCI_RET_NOT_SUPPORTED;
        }
        qv_spin_lock(&vm->lock);
        v->power = VM_VCPU_OFF;
        qv_spin_unlock(&vm->lock);
        *stop = 1;
        return PSCI_RET_SUCCESS;
    case VPSCI_AFFINITY_INFO:
        if (a2 != 0 || vcpu_by_mpidr(vm, a1, &id) < 0) {
            return PSCI_RET_INVALID_PARAMS;
        }
        switch (vm->vcpu[id].power) {
        case VM_VCPU_ON:
            return 0;
        case VM_VCPU_ON_PENDING:
            return 2;
        default:
            return 1;
        }
    case VPSCI_MIGRATE_INFO_TYPE:
        return fn == base ? 2 : PSCI_RET_NOT_SUPPORTED; /* no Trusted OS */
    case VPSCI_SYSTEM_OFF:
    case VPSCI_SYSTEM_RESET:
        if (fn != base) {
            return PSCI_RET_NOT_SUPPORTED;
        }
        vm_shutdown(vm, base == VPSCI_SYSTEM_OFF ? VM_SHUTDOWN_OFF : VM_SHUTDOWN_RESET);
        *stop = 2;
        return PSCI_RET_SUCCESS;
    case VPSCI_FEATURES:
        if (fn != VPSCI_FEATURES) {
            return PSCI_RET_NOT_SUPPORTED;
        }
        switch ((uint32_t)a1) {
        case VPSCI_VERSION:
        case VPSCI_CPU_OFF:
        case VPSCI_CPU_ON:
        case VPSCI_CPU_ON | VPSCI_SMC64:
        case VPSCI_AFFINITY_INFO:
        case VPSCI_AFFINITY_INFO | VPSCI_SMC64:
        case VPSCI_MIGRATE_INFO_TYPE:
        case VPSCI_SYSTEM_OFF:
        case VPSCI_SYSTEM_RESET:
        case VPSCI_FEATURES:
            return PSCI_RET_SUCCESS;
        default:
            return PSCI_RET_NOT_SUPPORTED;
        }
    default:
        /* CPU_SUSPEND (a vCPU idles in WFI instead), VSMCCC_VERSION (so
         * SMCCC 1.0: no firmware workaround calls), the rest */
        return PSCI_RET_NOT_SUPPORTED;
    }
}

/* A PSCI or SMCCC architecture call (owner 0 or 4, fast call)? */
static int is_psci_call(uint64_t x0) {
    uint32_t fn = (uint32_t)x0;
    uint32_t owner = (fn >> 24) & 0x3F;
    return (x0 >> 32) == 0 && (fn & 0x80000000U) && (owner == 0 || owner == 4);
}

/* ===========================================================================
 * Trapped system registers
 * ===========================================================================
 */

static uint64_t read_id_reg(uint32_t crm, uint32_t op2) {
#define IDR(m, o)                                                              \
    case (m)*8 + (o):                                                          \
        return read_sysreg_s("S3_0_C0_C" #m "_" #o)
    switch (crm * 8 + op2) {
        IDR(1, 0); IDR(1, 1); IDR(1, 2); IDR(1, 3); IDR(1, 4); IDR(1, 5); IDR(1, 6); IDR(1, 7);
        IDR(2, 0); IDR(2, 1); IDR(2, 2); IDR(2, 3); IDR(2, 4); IDR(2, 5); IDR(2, 6); IDR(2, 7);
        IDR(3, 0); IDR(3, 1); IDR(3, 2); IDR(3, 3); IDR(3, 4); IDR(3, 5); IDR(3, 6); IDR(3, 7);
        IDR(4, 0); IDR(4, 1); IDR(4, 2); IDR(4, 3); IDR(4, 4); IDR(4, 5); IDR(4, 6); IDR(4, 7);
        IDR(5, 0); IDR(5, 1); IDR(5, 2); IDR(5, 3); IDR(5, 4); IDR(5, 5); IDR(5, 6); IDR(5, 7);
        IDR(6, 0); IDR(6, 1); IDR(6, 2); IDR(6, 3); IDR(6, 4); IDR(6, 5); IDR(6, 6); IDR(6, 7);
        IDR(7, 0); IDR(7, 1); IDR(7, 2); IDR(7, 3); IDR(7, 4); IDR(7, 5); IDR(7, 6); IDR(7, 7);
    default:
        return 0;
    }
#undef IDR
}

#define FIELD(shift) (0xFULL << (shift))

/*
 * What the guest sees of an ID register (op0 3, op1 0, CRn 0, crm, op2):
 * the hardware's, less the features whose state the world switch does not
 * carry or whose controls it does not virtualise. A guest that believed
 * them present would use registers another vCPU's context leaks through,
 * or that trap here as undefined.
 */
uint64_t vm_sanitize_id_reg(uint32_t crm, uint32_t op2, uint64_t val) {
    switch (crm * 8 + op2) {
    case 4 * 8 + 0: /* ID_AA64PFR0_EL1 */
        /* SVE [35:32], MPAM [43:40], AMU [47:44], RME [55:52] */
        return val & ~(FIELD(32) | FIELD(40) | FIELD(44) | FIELD(52));
    case 4 * 8 + 1: /* ID_AA64PFR1_EL1 */
        /* MTE [11:8], MPAM_frac [19:16], SME [27:24], MTE_frac [43:40],
         * NMI [39:36], GCS [47:44], THE [51:48], MTEX [55:52] */
        return val & ~(FIELD(8) | FIELD(16) | FIELD(24) | FIELD(36) | FIELD(40) |
                       FIELD(44) | FIELD(48) | FIELD(52));
    case 4 * 8 + 2: /* ID_AA64PFR2_EL1: FPMR, MTE extensions (HCRX_EL2) */
    case 4 * 8 + 4: /* ID_AA64ZFR0_EL1: no SVE */
    case 4 * 8 + 5: /* ID_AA64SMFR0_EL1: no SME */
    case 5 * 8 + 1: /* ID_AA64DFR1_EL1: debug/PMU extensions */
    case 7 * 8 + 3: /* ID_AA64MMFR3_EL1: TCR2, SCTLR2, permission indirection
                     * and overlays, D128...: EL1 registers the world switch
                     * does not carry, and that fine-grained traps catch */
        return 0;
    case 5 * 8 + 0: /* ID_AA64DFR0_EL1 */
        /* TraceVer [7:4], PMUVer [11:8], PMSVer [35:32], TraceFilt
         * [43:40], TraceBuffer [47:44], BRBE [55:52] */
        return val & ~(FIELD(4) | FIELD(8) | FIELD(32) | FIELD(40) | FIELD(44) |
                       FIELD(52));
    case 6 * 8 + 1: /* ID_AA64ISAR1_EL1 */
        /* pointer authentication: APA [7:4], API [11:8], GPA [27:24],
         * GPI [31:28]; LS64 [63:60] (enabled by HCRX_EL2) */
        return val & ~(FIELD(4) | FIELD(8) | FIELD(24) | FIELD(28) | FIELD(60));
    case 6 * 8 + 2: /* ID_AA64ISAR2_EL1 */
        /* GPA3 [11:8], APA3 [15:12], MOPS [19:16] (HCRX_EL2.MSCEn),
         * SYSREG_128 [35:32] */
        return val & ~(FIELD(8) | FIELD(12) | FIELD(16) | FIELD(32));
    default:
        return val;
    }
}

/* UNDEFINED at EL1: an exception the guest's own vectors take, as if the
 * instruction had been undefined at EL1. */
void vm_inject_undef(vm_vcpu_t *v) {
    uint64_t pstate = v->st.gp.pstate;
    uint64_t off;

    switch (pstate & 0x1F) {
    case 0x5: /* EL1h: current EL, SP_ELx */
        off = 0x200;
        break;
    case 0x4: /* EL1t: current EL, SP_EL0 */
        off = 0x000;
        break;
    default: /* EL0 (AArch64): lower EL */
        off = 0x400;
        break;
    }
    v->stats.last_undef_esr = v->st.esr_el2;
    v->stats.last_undef_pc = v->st.gp.pc;
    v->st.gp.elr_el1 = v->st.gp.pc;
    v->st.gp.spsr_el1 = pstate;
    v->st.sys.esr_el1 = (1ULL << 25); /* EC 0 (unknown), IL */
    v->st.gp.pstate = 0x3C5;          /* EL1h, DAIF masked */
    v->st.gp.pc = v->st.sys.vbar_el1 + off;
    v->stats.undefs++;
}

/* 0: handled (the guest is stepped past it or sent an exception). */
static int handle_sysreg(vm_t *vm, vm_vcpu_t *v) {
    uint32_t iss = (uint32_t)(v->st.esr_el2 & ESR_ISS_MASK);
    uint32_t enc = VSYS_ENC(VSYS_OP0(iss), VSYS_OP1(iss), VSYS_CRN(iss), VSYS_CRM(iss),
                           VSYS_OP2(iss));
    uint32_t rt = VSYS_RT(iss);
    uint64_t wval = rt == 31 ? 0 : v->st.gp.x[rt];
    uint64_t rval = 0;
    int is_read = VSYS_READ(iss);

    if (VSYS_OP0(iss) == 3 && VSYS_OP1(iss) == 0 && VSYS_CRN(iss) == 0 && VSYS_CRM(iss) >= 1 &&
        is_read) {
        /* ID group 3 (HCR_EL2.TID3) */
        rval = vm_sanitize_id_reg(VSYS_CRM(iss), VSYS_OP2(iss),
                                  read_id_reg(VSYS_CRM(iss), VSYS_OP2(iss)));
        v->stats.id_reads++;
    } else if ((enc == ENC_ICC_SGI1R || enc == ENC_ICC_ASGI1R) && !is_read) {
        qv_spin_lock(&vm->lock);
        uint32_t targets = vgic_sgi1r(&vm->vgic, v->id, wval);
        qv_spin_unlock(&vm->lock);
        v->stats.sgis_sent++;
        for (uint32_t t = 0; t < vm->nr_vcpus; t++) {
            if (targets & (1u << t))
                kick(vm, v, t);
        }
    } else if (enc == ENC_ICC_SGI0R && !is_read) {
        /* group 0 SGIs: there is no group 0 for the guest */
    } else if (enc == ENC_CNTP_TVAL || enc == ENC_CNTP_CTL || enc == ENC_CNTP_CVAL) {
        /* EL1 physical timer (CNTHCTL_EL2.EL1PCEN = 0): the guest uses the
         * virtual one; this reads as zero, writes are ignored. */
    } else {
        vm_inject_undef(v);
        return 0;
    }
    if (is_read && rt != 31) {
        v->st.gp.x[rt] = rval;
    }
    el2_skip_instr(&v->st);
    return 0;
}

/* ===========================================================================
 * MMIO
 * ===========================================================================
 */

static int handle_dabt(vm_t *vm, vm_vcpu_t *v) {
    el2_mmio_t m;
    uint64_t val = 0;
    int rc;

    if (el2_decode_dabt(v->st.esr_el2, v->st.far_el2, v->st.hpfar_el2, &m) < 0) {
        return -1;
    }
    if (m.is_write) {
        val = el2_mmio_store_value(&v->st, &m);
    }
    v->stats.mmio++;

    qv_spin_lock(&vm->lock);
    rc = m.is_write ? vgic_mmio_write(&vm->vgic, m.ipa, val, m.size)
                    : vgic_mmio_read(&vm->vgic, m.ipa, &val, m.size);
    qv_spin_unlock(&vm->lock);
    if (rc == 0) {
        el2_mmio_complete(&v->st, &m, val);
        return 0;
    }
    for (uint32_t i = 0; i < vm->nr_mmio; i++) {
        vm_mmio_t *r = &vm->mmio[i];
        if (m.ipa >= r->base && m.ipa - r->base < r->size) {
            if (r->fn(vm, v, r->opaque, m.ipa - r->base, m.size, m.is_write, &val) < 0) {
                return -1;
            }
            el2_mmio_complete(&v->st, &m, val);
            return 0;
        }
    }
    return -1;
}

/* ===========================================================================
 * Physical interrupts taken while the guest ran
 * ===========================================================================
 */

static void handle_irqs(vm_t *vm, vm_vcpu_t *v) {
    for (;;) {
        uint32_t intid = (uint32_t)(read_sysreg_s(ICC_IAR1_EL1) & 0xFFFFFF);
        if (intid >= 1020 && intid <= 1023) {
            break;
        }
        /* EOImode 1: this only drops the running priority */
        write_sysreg_s(ICC_EOIR1_EL1, intid);
        isb();
        v->stats.irqs++;

        if (intid == GIC_PPI_VTIMER) {
            /* Left active: the guest's deactivation (through the HW
             * list register) deactivates it. */
            qv_spin_lock(&vm->lock);
            vgic_inject_irq(&vm->vgic, v->id, GIC_PPI_VTIMER, true);
            qv_spin_unlock(&vm->lock);
            v->stats.vtimer_irqs++;
        } else if (is_forwarded(vm, intid)) {
            qv_spin_lock(&vm->lock);
            vgic_inject_spi(&vm->vgic, intid, true);
            uint32_t t = vgic_spi_target(&vm->vgic, intid);
            qv_spin_unlock(&vm->lock);
            v->stats.fwd_irqs++;
            if (t != v->id)
                kick(vm, v, t);
        } else {
            /* The kick SGI, the maintenance interrupt, anything else:
             * its work is the re-sync before the next entry. */
            write_sysreg_s(ICC_DIR_EL1, intid);
            isb();
        }
    }
}

/* ===========================================================================
 * FP/SIMD: lazy switch
 * ===========================================================================
 */

static void fp_take(vm_vcpu_t *v, uint32_t pcpu) {
    write_sysreg(cptr_el2, CPTR_EL2_RES1_TRAPS); /* TFP clear: EL2 may touch them */
    isb();
    vm_vcpu_t *o = fp_owner[pcpu];
    if (o == v) {
        return;
    }
    if (o) {
        fpsimd_save(&o->st.fp);
    }
    fpsimd_restore(&v->st.fp);
    fp_owner[pcpu] = v;
    v->stats.fp_switches++;
}

/* ===========================================================================
 * Exits
 * ===========================================================================
 */

/* 0: resume; otherwise a VM_RUN_* for vm_vcpu_run to return. */
static int handle_exit(vm_t *vm, vm_vcpu_t *v, uint64_t exc, uint32_t pcpu) {
    if (exc == EL2_EXC_IRQ) {
        handle_irqs(vm, v);
        return 0;
    }
    if (exc == EL2_EXC_FIQ) {
        return 0; /* no group 0 interrupts are used; FMO keeps them here */
    }
    if (exc != EL2_EXC_SYNC) {
        stop_on_error(vm, v, exc); /* SError */
        return VM_RUN_SHUTDOWN;
    }

    uint32_t ec = (uint32_t)((v->st.esr_el2 >> ESR_EC_SHIFT) & 0x3F);
    int stop = 0;

    switch (ec) {
    case ESR_EC_HVC64:
    case ESR_EC_SMC64:
        if (is_psci_call(v->st.gp.x[0])) {
            v->st.gp.x[0] = (uint64_t)vm_psci(vm, v, &stop);
        } else if (ec == ESR_EC_HVC64 && vm->hvc) {
            int r = vm->hvc(vm, v);
            if (r < 0) {
                vm_shutdown(vm, VM_SHUTDOWN_HOST);
                return VM_RUN_SHUTDOWN;
            }
            if (r == VM_RUN_HOST) {
                return VM_RUN_HOST;
            }
        } else {
            v->st.gp.x[0] = (uint64_t)(int64_t)PSCI_RET_NOT_SUPPORTED;
        }
        if (ec == ESR_EC_SMC64) {
            el2_skip_instr(&v->st); /* ELR_EL2 is the SMC itself */
        }
        if (stop == 1) {
            return VM_RUN_OFF;
        }
        if (stop == 2) {
            return VM_RUN_SHUTDOWN;
        }
        return 0;

    case ESR_EC_SYS64:
        return handle_sysreg(vm, v);

    case ESR_EC_DABT_LOW:
        if (handle_dabt(vm, v) == 0) {
            return 0;
        }
        break;

    case ESR_EC_FP_ASIMD:
        fp_take(v, pcpu); /* and re-execute the instruction */
        return 0;

    case ESR_EC_WFx:
        el2_skip_instr(&v->st); /* not trapped; only if a CPU does anyway */
        return 0;

    case ESR_EC_UNKNOWN:
    case ESR_EC_SVE:
    case ESR_EC_SME:
    case ESR_EC_PAC:
        vm_inject_undef(v);
        return 0;

    default:
        break;
    }
    stop_on_error(vm, v, exc);
    return VM_RUN_SHUTDOWN;
}

/* Fine-grained traps (FEAT_FGT) and HCRX_EL2 (FEAT_HCX) reset UNKNOWN on
 * hardware: set them so that nothing the guest is shown traps, and the
 * features vm_sanitize_id_reg hides stay disabled. */
static void el2_trap_regs(void) {
    uint64_t mmfr0 = read_sysreg(id_aa64mmfr0_el1);
    uint64_t mmfr1 = read_sysreg(id_aa64mmfr1_el1);
    if ((mmfr0 >> 56) & 0xF) {
        write_sysreg_s("S3_4_C1_C1_4", 0); /* HFGRTR_EL2 */
        write_sysreg_s("S3_4_C1_C1_5", 0); /* HFGWTR_EL2 */
        write_sysreg_s("S3_4_C1_C1_6", 0); /* HFGITR_EL2 */
        write_sysreg_s("S3_4_C3_C1_4", 0); /* HDFGRTR_EL2 */
        write_sysreg_s("S3_4_C3_C1_5", 0); /* HDFGWTR_EL2 */
    }
    if ((mmfr1 >> 40) & 0xF) {
        write_sysreg_s("S3_4_C1_C2_2", 0); /* HCRX_EL2 */
    }
    isb();
}

int vm_vcpu_run(vm_t *vm, uint32_t id) {
    if (!vm || id >= vm->nr_vcpus) {
        return VM_RUN_ERROR;
    }
    vm_vcpu_t *v = &vm->vcpu[id];
    uint32_t pcpu = this_pcpu();

    /* EL1 may read the physical counter, not program the physical timer;
     * the event stream bounds this CPU's WFE waits (vm_pcpu_loop) */
    write_sysreg(cnthctl_el2, CNTHCTL_EL1PCTEN | CNTHCTL_EL2_EVNT);
    el2_trap_regs();

    for (;;) {
        if (vm->shutdown != VM_RUNNING) {
            return VM_RUN_SHUTDOWN;
        }
        if (v->power == VM_VCPU_ON_PENDING) {
            qv_spin_lock(&vm->lock);
            vcpu_power_on(vm, v, pcpu);
            qv_spin_unlock(&vm->lock);
        }
        if (v->power != VM_VCPU_ON) {
            return VM_RUN_OFF;
        }

        qv_spin_lock(&vm->lock);
        vgic_sync_to_lrs(&vm->vgic, id);
        qv_spin_unlock(&vm->lock);

        write_sysreg(cptr_el2, CPTR_EL2_RES1_TRAPS | (fp_owner[pcpu] == v ? 0 : CPTR_TFP));
        isb();

        uint64_t exc = el2_vcpu_run(&v->st);
        v->stats.exits++;

        qv_spin_lock(&vm->lock);
        vgic_sync_from_lrs(&vm->vgic, id);
        qv_spin_unlock(&vm->lock);

        int r = handle_exit(vm, v, exc, pcpu);
        if (r != 0) {
            return r;
        }
    }
}

int vm_pcpu_loop(vm_t *vm, uint32_t id) {
    if (!vm || id >= vm->nr_vcpus) {
        return VM_SHUTDOWN_ERROR;
    }
    /* No stage-2 or EL1 translations from before this VM */
    hw_tlbi(alle1);
    dsb(nsh);
    isb();

    while (vm->shutdown == VM_RUNNING) {
        if (vm->vcpu[id].power == VM_VCPU_OFF) {
            cpu_wfe(); /* CPU_ON and vm_shutdown send an event */
            continue;
        }
        vm_vcpu_run(vm, id);
    }
    return vm->shutdown;
}
