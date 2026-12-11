/* ===========================================================================
 * QuantaVirt Hypervisor - AArch64 EL2 Exception Handlers
 * File: hypervisor/arch/aarch64/el2/el2_exit.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Handles VM exits (exceptions taken to EL2 from lower exception levels).
 *
 * Preferred return addresses, which decide who moves the guest PC:
 *  - HVC: ELR_EL2 already points past the HVC. Never advance.
 *  - SMC trapped by HCR_EL2.TSC, a trapped WFI/WFE, MSR/MRS, and a data
 *    abort: ELR_EL2 points at the instruction. Advance past it once it
 *    has been emulated (el2_skip_instr), or leave it to be retried.
 * ===========================================================================
 */

#include "el2.h"
#include "../include/aarch64_hw.h"

/* ===========================================================================
 * Exit Reason Decoding
 * ===========================================================================
 */

static const char *const ec_names[] = {
    [ESR_EC_UNKNOWN] = "Unknown",
    [ESR_EC_WFx] = "WFI/WFE",
    [ESR_EC_CP15_32] = "MCR/MRC CP15",
    [ESR_EC_CP15_64] = "MCRR/MRRC CP15",
    [ESR_EC_CP14_MR] = "MCR/MRC CP14",
    [ESR_EC_CP14_LS] = "LDC/STC CP14",
    [ESR_EC_FP_ASIMD] = "FP/ASIMD",
    [ESR_EC_CP10_ID] = "CP10 ID",
    [ESR_EC_PAC] = "PAC",
    [ESR_EC_CP14_64] = "MRRC CP14",
    [ESR_EC_BTI] = "BTI",
    [ESR_EC_ILL] = "Illegal state",
    [ESR_EC_SVC32] = "SVC (AArch32)",
    [ESR_EC_HVC32] = "HVC (AArch32)",
    [ESR_EC_SMC32] = "SMC (AArch32)",
    [ESR_EC_SVC64] = "SVC (AArch64)",
    [ESR_EC_HVC64] = "HVC (AArch64)",
    [ESR_EC_SMC64] = "SMC (AArch64)",
    [ESR_EC_SYS64] = "MSR/MRS/SYS",
    [ESR_EC_SVE] = "SVE",
    [ESR_EC_ERET] = "ERET/ERETAA/ERETAB",
    [ESR_EC_FPAC] = "FPAC",
    [ESR_EC_SME] = "SME",
    [ESR_EC_IMP_DEF] = "Implementation defined",
    [ESR_EC_IABT_LOW] = "Instruction abort (lower EL)",
    [ESR_EC_IABT_CUR] = "Instruction abort (current EL)",
    [ESR_EC_PC_ALIGN] = "PC alignment",
    [ESR_EC_DABT_LOW] = "Data abort (lower EL)",
    [ESR_EC_DABT_CUR] = "Data abort (current EL)",
    [ESR_EC_SP_ALIGN] = "SP alignment",
    [ESR_EC_FP_EXC32] = "FP exception (AArch32)",
    [ESR_EC_FP_EXC64] = "FP exception (AArch64)",
    [ESR_EC_SERROR] = "SError",
    [ESR_EC_BREAKPT_LOW] = "Breakpoint (lower EL)",
    [ESR_EC_BREAKPT_CUR] = "Breakpoint (current EL)",
    [ESR_EC_SOFTSTP_LOW] = "Software step (lower EL)",
    [ESR_EC_SOFTSTP_CUR] = "Software step (current EL)",
    [ESR_EC_WATCHPT_LOW] = "Watchpoint (lower EL)",
    [ESR_EC_WATCHPT_CUR] = "Watchpoint (current EL)",
    [ESR_EC_BKPT32] = "BKPT (AArch32)",
    [ESR_EC_VECTOR32] = "Vector catch (AArch32)",
    [ESR_EC_BRK64] = "BRK (AArch64)",
};

const char *el2_ec_name(uint32_t ec) {
    if (ec < sizeof(ec_names) / sizeof(ec_names[0]) && ec_names[ec]) {
        return ec_names[ec];
    }
    return "Reserved";
}


static inline uint32_t esr_get_ec(uint64_t esr) {
    return (esr >> ESR_EC_SHIFT) & 0x3F;
}

static inline uint32_t esr_get_iss(uint64_t esr) { return esr & ESR_ISS_MASK; }

void el2_skip_instr(vcpu_state_t *vcpu) {
    vcpu->gp.pc += (vcpu->esr_el2 & ESR_IL) ? 4 : 2;
}

/* ===========================================================================
 * WFI/WFE Handling (only reached when HCR_EL2.TWI/TWE trap them)
 * ===========================================================================
 */

static int handle_wfx(vcpu_state_t *vcpu) {
    uint32_t iss = esr_get_iss(vcpu->esr_el2);
    int is_wfe = (iss & 0x1);

    if (!is_wfe && vcpu->pending_events) {
        /* WFI with an interrupt already pending: it completes at once. */
        el2_skip_instr(vcpu);
        return 0;
    }

    /* Otherwise let the host schedule. The guest resumes at the WFx. */
    vcpu->exit_reason = EXIT_REASON_WFx;
    return 1;
}

/* ===========================================================================
 * HVC/SMC Handling
 * ===========================================================================
 */

/* PSCI function IDs */
#define PSCI_VERSION 0x84000000
#define PSCI_CPU_SUSPEND 0xC4000001
#define PSCI_CPU_OFF 0x84000002
#define PSCI_CPU_ON 0xC4000003
#define PSCI_AFFINITY_INFO 0xC4000004
#define PSCI_MIGRATE 0xC4000005
#define PSCI_MIGRATE_INFO_TYPE 0x84000006
#define PSCI_SYSTEM_OFF 0x84000008
#define PSCI_SYSTEM_RESET 0x84000009
#define PSCI_FEATURES 0x8400000A

/* PSCI return values */
#define PSCI_SUCCESS 0
#define PSCI_NOT_SUPPORTED -1
#define PSCI_INVALID_PARAMS -2
#define PSCI_DENIED -3
#define PSCI_ALREADY_ON -4
#define PSCI_ON_PENDING -5
#define PSCI_INTERNAL_FAILURE -6
#define PSCI_NOT_PRESENT -7
#define PSCI_DISABLED -8
#define PSCI_INVALID_ADDRESS -9

/*
 * from_smc: the call was a trapped SMC, whose ELR_EL2 is the SMC itself;
 * the guest is stepped past it once the call is answered here.
 */
static int handle_psci_call(vcpu_state_t *vcpu, int from_smc) {
    uint64_t func_id = vcpu->gp.x[0];
    int64_t ret;

    switch (func_id) {
    case PSCI_VERSION:
        ret = 0x00010001; /* PSCI v1.1 */
        break;

    case PSCI_CPU_ON:
        /* x1 = target MPIDR, x2 = entry point, x3 = context: the host
         * powers the vCPU on. */
    case PSCI_SYSTEM_OFF:
    case PSCI_SYSTEM_RESET:
        if (from_smc)
            el2_skip_instr(vcpu);
        vcpu->exit_reason = EXIT_REASON_HVC;
        return 1;

    case PSCI_CPU_OFF:
        if (from_smc)
            el2_skip_instr(vcpu);
        vcpu->power_state = VCPU_POWER_OFF;
        vcpu->exit_reason = EXIT_REASON_HVC;
        return 1;

    case PSCI_AFFINITY_INFO:
        ret = 0; /* ON */
        break;

    case PSCI_FEATURES:
        switch (vcpu->gp.x[1]) {
        case PSCI_VERSION:
        case PSCI_CPU_ON:
        case PSCI_CPU_OFF:
        case PSCI_AFFINITY_INFO:
        case PSCI_SYSTEM_OFF:
        case PSCI_SYSTEM_RESET:
        case PSCI_FEATURES:
            ret = PSCI_SUCCESS;
            break;
        default:
            ret = PSCI_NOT_SUPPORTED;
            break;
        }
        break;

    default:
        ret = PSCI_NOT_SUPPORTED;
        break;
    }

    vcpu->gp.x[0] = (uint64_t)ret;
    if (from_smc)
        el2_skip_instr(vcpu);
    return 0;
}

int el2_handle_hvc(vcpu_state_t *vcpu) {
    uint16_t imm = esr_get_iss(vcpu->esr_el2) & 0xFFFF;

    /* HVC #0 is PSCI (SMCCC). */
    if (imm == 0) {
        return handle_psci_call(vcpu, 0);
    }

    /* Other HVC immediates are for the host (ELR already past the HVC). */
    vcpu->exit_reason = EXIT_REASON_HVC;
    return 1;
}

int el2_handle_smc(vcpu_state_t *vcpu) {
    /* SMC trapped to EL2 by HCR_EL2.TSC */
    uint64_t func_id = vcpu->gp.x[0];

    if ((func_id & 0xFF000000) == 0x84000000 ||
        (func_id & 0xFF000000) == 0xC4000000) {
        return handle_psci_call(vcpu, 1);
    }

    /* Anything else: the host decides (ELR still at the SMC). */
    vcpu->exit_reason = EXIT_REASON_SMC;
    return 1;
}

/* ===========================================================================
 * System Register Emulation
 * ===========================================================================
 */

/* System register encoding from the ISS of EC 0x18 */
#define SYS_OP0(iss) (((iss) >> 20) & 0x3)
#define SYS_OP2(iss) (((iss) >> 17) & 0x7)
#define SYS_OP1(iss) (((iss) >> 14) & 0x7)
#define SYS_CRN(iss) (((iss) >> 10) & 0xF)
#define SYS_RT(iss) (((iss) >> 5) & 0x1F)
#define SYS_CRM(iss) (((iss) >> 1) & 0xF)
#define SYS_DIR(iss) ((iss) & 0x1) /* 1 = read (MRS), 0 = write (MSR) */

#define SYSREG_ID(op0, op1, crn, crm, op2)                                     \
    (((op0) << 19) | ((op1) << 16) | ((crn) << 12) | ((crm) << 8) |            \
     ((op2) << 5))

#define SYSREG_MIDR_EL1 SYSREG_ID(3, 0, 0, 0, 0)
#define SYSREG_MPIDR_EL1 SYSREG_ID(3, 0, 0, 0, 5)
#define SYSREG_REVIDR_EL1 SYSREG_ID(3, 0, 0, 0, 6)
#define SYSREG_CNTPCT_EL0 SYSREG_ID(3, 3, 14, 0, 1)
#define SYSREG_CNTVCT_EL0 SYSREG_ID(3, 3, 14, 0, 2)

static uint64_t sysreg_encode(uint32_t iss) {
    return SYSREG_ID(SYS_OP0(iss), SYS_OP1(iss), SYS_CRN(iss), SYS_CRM(iss),
                     SYS_OP2(iss));
}

int el2_handle_sysreg(vcpu_state_t *vcpu, uint32_t iss) {
    uint64_t reg_id = sysreg_encode(iss);
    uint32_t rt = SYS_RT(iss);
    uint64_t val;

    if (!SYS_DIR(iss)) {
        /* MSR: no register is emulated for writes; the host decides. */
        vcpu->exit_reason = EXIT_REASON_SYSREG;
        return 1;
    }

    switch (reg_id) {
    case SYSREG_MIDR_EL1:
        val = vcpu->vpidr_el2;
        break;
    case SYSREG_MPIDR_EL1:
        val = vcpu->vmpidr_el2;
        break;
    case SYSREG_REVIDR_EL1:
        val = 0;
        break;
    case SYSREG_CNTPCT_EL0:
    case SYSREG_CNTVCT_EL0:
        val = read_sysreg(cntvct_el0);
        break;
    default:
        vcpu->exit_reason = EXIT_REASON_SYSREG;
        return 1;
    }

    if (rt != 31) { /* XZR discards */
        vcpu->gp.x[rt] = val;
    }
    el2_skip_instr(vcpu);
    return 0;
}

/* ===========================================================================
 * Memory Abort Handling
 * ===========================================================================
 */

uint64_t el2_fault_ipa(uint64_t hpfar, uint64_t far) {
    /* HPFAR_EL2.FIPA, bits [43:4], holds IPA[51:12]. */
    return (((hpfar >> 4) & 0xFFFFFFFFFFULL) << 12) | (far & 0xFFF);
}

static int fsc_is_s2_fault(uint32_t fsc) {
    return (fsc >= FSC_TRANS_L0 && fsc <= FSC_PERM_L3);
}

int el2_decode_dabt(uint64_t esr, uint64_t far, uint64_t hpfar,
                    el2_mmio_t *mmio) {
    if (!mmio || esr_get_ec(esr) != ESR_EC_DABT_LOW) {
        return -1;
    }

    uint32_t iss = esr_get_iss(esr);
    uint32_t fsc = iss & ESR_DABT_DFSC_MASK;

    /* No syndrome (load/store pair, writeback, SIMD...), a fault on the
     * stage-1 table walk, cache maintenance, an unknown FAR, or something
     * other than a translation/access/permission fault: not emulatable. */
    if (!(iss & ESR_DABT_ISV) || (iss & ESR_DABT_S1PTW) || (iss & ESR_DABT_CM) ||
        (iss & ESR_DABT_FnV) || (iss & ESR_DABT_EA) || !fsc_is_s2_fault(fsc)) {
        return -1;
    }

    mmio->ipa = el2_fault_ipa(hpfar, far);
    mmio->size = (uint8_t)(1u << ((iss & ESR_DABT_SAS_MASK) >> ESR_DABT_SAS_SHIFT));
    mmio->is_write = (iss & ESR_DABT_WnR) ? 1 : 0;
    mmio->srt = (uint8_t)((iss & ESR_DABT_SRT_MASK) >> ESR_DABT_SRT_SHIFT);
    mmio->sign_extend = (iss & ESR_DABT_SSE) ? 1 : 0;
    mmio->sf = (iss & ESR_DABT_SF) ? 1 : 0;
    mmio->fsc = (uint8_t)fsc;
    return 0;
}

static uint64_t size_mask(uint8_t size) {
    return size >= 8 ? ~0ULL : ((1ULL << (size * 8)) - 1);
}

uint64_t el2_mmio_store_value(const vcpu_state_t *vcpu, const el2_mmio_t *mmio) {
    if (mmio->srt == 31) {
        return 0; /* XZR/WZR */
    }
    return vcpu->gp.x[mmio->srt] & size_mask(mmio->size);
}

void el2_mmio_complete(vcpu_state_t *vcpu, const el2_mmio_t *mmio,
                       uint64_t value) {
    if (!mmio->is_write && mmio->srt != 31) {
        value &= size_mask(mmio->size);
        if (mmio->sign_extend && mmio->size < 8) {
            uint64_t sign = 1ULL << (mmio->size * 8 - 1);
            value = (value ^ sign) - sign;
        }
        if (!mmio->sf) {
            value &= 0xFFFFFFFFULL; /* Wn: upper half written as zero */
        }
        vcpu->gp.x[mmio->srt] = value;
    }
    el2_skip_instr(vcpu);
}

int el2_handle_inst_abort(vcpu_state_t *vcpu) {
    /* Translation, permission or other: the host maps or kills. */
    vcpu->fault_ipa = el2_fault_ipa(vcpu->hpfar_el2, vcpu->far_el2);
    vcpu->exit_reason = EXIT_REASON_INST_ABORT;
    return 1;
}

int el2_handle_data_abort(vcpu_state_t *vcpu) {
    /* Unmapped (MMIO or not yet populated), write-protected (dirty
     * logging) or access-flag: all decided by the host, which uses
     * el2_decode_dabt() / el2_mmio_complete() for MMIO. */
    vcpu->fault_ipa = el2_fault_ipa(vcpu->hpfar_el2, vcpu->far_el2);
    vcpu->exit_reason = EXIT_REASON_DATA_ABORT;
    return 1;
}

/* ===========================================================================
 * Main Exit Handler
 * ===========================================================================
 */

int el2_handle_sync(vcpu_state_t *vcpu) {
    uint32_t ec = esr_get_ec(vcpu->esr_el2);
    uint32_t iss = esr_get_iss(vcpu->esr_el2);

    switch (ec) {
    case ESR_EC_WFx:
        return handle_wfx(vcpu);

    case ESR_EC_HVC64:
        return el2_handle_hvc(vcpu);

    case ESR_EC_SMC64:
        return el2_handle_smc(vcpu);

    case ESR_EC_SYS64:
        return el2_handle_sysreg(vcpu, iss);

    case ESR_EC_IABT_LOW:
        return el2_handle_inst_abort(vcpu);

    case ESR_EC_DABT_LOW:
        return el2_handle_data_abort(vcpu);

    case ESR_EC_FP_ASIMD:
        /* FP/SIMD trapped by CPTR_EL2.TFP: the host switches FP state. */
        vcpu->exit_reason = EXIT_REASON_SYNC;
        return 1;

    case ESR_EC_UNKNOWN:
    default:
        vcpu->exit_reason = EXIT_REASON_UNKNOWN;
        return 1;
    }
}

int el2_handle_irq(vcpu_state_t *vcpu) {
    vcpu->exit_reason = EXIT_REASON_IRQ;
    return 1; /* physical interrupts are always the host's */
}

int el2_handle_fiq(vcpu_state_t *vcpu) {
    vcpu->exit_reason = EXIT_REASON_FIQ;
    return 1;
}

int el2_handle_serror(vcpu_state_t *vcpu) {
    vcpu->exit_reason = EXIT_REASON_SERROR;
    return 1;
}

int el2_handle_exit(vcpu_state_t *vcpu) {
    switch (vcpu->exit_reason) {
    case EL2_EXC_SYNC:
        return el2_handle_sync(vcpu);
    case EL2_EXC_IRQ:
        return el2_handle_irq(vcpu);
    case EL2_EXC_FIQ:
        return el2_handle_fiq(vcpu);
    case EL2_EXC_SERROR:
        return el2_handle_serror(vcpu);
    default:
        vcpu->exit_reason = EXIT_REASON_UNKNOWN;
        return 1;
    }
}
