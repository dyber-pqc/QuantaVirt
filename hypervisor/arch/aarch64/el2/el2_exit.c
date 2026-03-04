/* ===========================================================================
 * QuantaVirt Hypervisor - AArch64 EL2 Exception Handlers
 * File: hypervisor/arch/aarch64/el2/el2_exit.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Handles VM exits (exceptions taken to EL2 from lower exception levels).
 * ===========================================================================
 */

#include "el2.h"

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

#define isb() __asm__ volatile("isb" ::: "memory")

/* ===========================================================================
 * Exit Reason Decoding
 * ===========================================================================
 */

static const char *ec_names[] __attribute__((unused)) = {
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

static inline uint32_t esr_get_ec(uint64_t esr) {
    return (esr >> ESR_EC_SHIFT) & 0x3F;
}

static inline uint32_t esr_get_iss(uint64_t esr) { return esr & ESR_ISS_MASK; }

static inline int esr_is_32bit(uint64_t esr) { return !(esr & ESR_IL); }

/* ===========================================================================
 * WFI/WFE Handling
 * ===========================================================================
 */

static int handle_wfx(vcpu_state_t *vcpu) {
    uint32_t iss = esr_get_iss(vcpu->esr_el2);
    int is_wfe = (iss & 0x1);

    if (is_wfe) {
        /* WFE - yield to scheduler */
        vcpu->exit_reason = EXIT_REASON_WFx;
        return 1; /* Exit to host for scheduling */
    } else {
        /* WFI - wait for interrupt */
        if (vcpu->pending_events) {
            /* Pending interrupt - continue immediately */
            vcpu->gp.pc += 4; /* Skip WFI instruction */
            return 0;
        }
        vcpu->exit_reason = EXIT_REASON_WFx;
        return 1; /* Exit to host to wait for interrupt */
    }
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

static int handle_psci_call(vcpu_state_t *vcpu) {
    uint64_t func_id = vcpu->gp.x[0];
    uint64_t arg1 = vcpu->gp.x[1];
    uint64_t arg2 = vcpu->gp.x[2];
    uint64_t arg3 = vcpu->gp.x[3];
    int64_t ret = PSCI_NOT_SUPPORTED;

    switch (func_id) {
    case PSCI_VERSION:
        ret = 0x00010001; /* PSCI v1.1 */
        break;

    case PSCI_CPU_ON:
    (void)arg1; (void)arg2; (void)arg3;
        /* Request to power on a CPU */
        /* arg1 = target CPU MPIDR, arg2 = entry point, arg3 = context */
        vcpu->exit_reason = EXIT_REASON_HVC;
        return 1; /* Let host handle CPU power on */

    case PSCI_CPU_OFF:
        vcpu->power_state = VCPU_POWER_OFF;
        vcpu->exit_reason = EXIT_REASON_HVC;
        return 1;

    case PSCI_AFFINITY_INFO:
        /* Return affinity state of target CPU */
        ret = 0; /* ON */
        break;

    case PSCI_SYSTEM_OFF:
    case PSCI_SYSTEM_RESET:
        vcpu->exit_reason = EXIT_REASON_HVC;
        return 1; /* Let host handle system power */

    case PSCI_FEATURES:
        /* Check if feature is supported */
        switch (arg1) {
        case PSCI_VERSION:
        case PSCI_CPU_ON:
        case PSCI_CPU_OFF:
        case PSCI_SYSTEM_OFF:
        case PSCI_SYSTEM_RESET:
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
    vcpu->gp.pc += 4;
    return 0;
}

int el2_handle_hvc(vcpu_state_t *vcpu) {
    uint32_t iss = esr_get_iss(vcpu->esr_el2);
    uint16_t imm = iss & 0xFFFF;

    /* HVC #0 is typically used for PSCI */
    if (imm == 0) {
        return handle_psci_call(vcpu);
    }

    /* Other HVC calls - let host handle */
    vcpu->exit_reason = EXIT_REASON_HVC;
    return 1;
}

int el2_handle_smc(vcpu_state_t *vcpu) {
    /* SMC trapped to EL2 (TSC bit set in HCR_EL2) */
    /* Typically forward to secure monitor or handle as PSCI */

    uint64_t func_id = vcpu->gp.x[0];

    /* Check if this is a PSCI call */
    if ((func_id & 0xFF000000) == 0x84000000 ||
        (func_id & 0xFF000000) == 0xC4000000) {
        return handle_psci_call(vcpu);
    }

    /* Unknown SMC - inject undefined instruction exception */
    vcpu->exit_reason = EXIT_REASON_SMC;
    return 1;
}

/* ===========================================================================
 * System Register Emulation
 * ===========================================================================
 */

/* System register encoding from ESR */
#define SYS_OP0(esr) (((esr) >> 20) & 0x3)
#define SYS_OP1(esr) (((esr) >> 14) & 0x7)
#define SYS_CRN(esr) (((esr) >> 10) & 0xF)
#define SYS_CRM(esr) (((esr) >> 1) & 0xF)
#define SYS_OP2(esr) (((esr) >> 17) & 0x7)
#define SYS_RT(esr) (((esr) >> 5) & 0x1F)
#define SYS_DIR(esr) ((esr) & 0x1) /* 0=write, 1=read */

/* Common system register IDs */
#define SYSREG_ID(op0, op1, crn, crm, op2)                                     \
    (((op0) << 19) | ((op1) << 16) | ((crn) << 12) | ((crm) << 8) |            \
     ((op2) << 5))

#define SYSREG_MIDR_EL1 SYSREG_ID(3, 0, 0, 0, 0)
#define SYSREG_MPIDR_EL1 SYSREG_ID(3, 0, 0, 0, 5)
#define SYSREG_REVIDR_EL1 SYSREG_ID(3, 0, 0, 0, 6)
#define SYSREG_ID_PFR0_EL1 SYSREG_ID(3, 0, 0, 1, 0)
#define SYSREG_ID_PFR1_EL1 SYSREG_ID(3, 0, 0, 1, 1)
#define SYSREG_CNTPCT_EL0 SYSREG_ID(3, 3, 14, 0, 1)
#define SYSREG_CNTVCT_EL0 SYSREG_ID(3, 3, 14, 0, 2)

static uint64_t sysreg_encode(uint32_t esr) {
    uint32_t op0 = SYS_OP0(esr);
    uint32_t op1 = SYS_OP1(esr);
    uint32_t crn = SYS_CRN(esr);
    uint32_t crm = SYS_CRM(esr);
    uint32_t op2 = SYS_OP2(esr);

    return SYSREG_ID(op0, op1, crn, crm, op2);
}

int el2_handle_sysreg(vcpu_state_t *vcpu, uint32_t esr) {
    uint64_t reg_id = sysreg_encode(esr);
    uint32_t rt = SYS_RT(esr);
    int is_read = SYS_DIR(esr);
    uint64_t val = 0;

    if (is_read) {
        /* MRS - Read system register */
        switch (reg_id) {
        case SYSREG_MIDR_EL1:
            val = vcpu->vpidr_el2;
            break;

        case SYSREG_MPIDR_EL1:
            val = vcpu->vmpidr_el2;
            break;

        case SYSREG_REVIDR_EL1:
            val = 0; /* Implementation defined */
            break;

        case SYSREG_CNTPCT_EL0:
        case SYSREG_CNTVCT_EL0:
            /* Return virtual counter value */
            val = read_sysreg(cntvct_el0);
            break;

        default:
            /* Unknown register - exit to host */
            vcpu->exit_reason = EXIT_REASON_SYSREG;
            return 1;
        }

        /* Write value to destination register */
        if (rt != 31) { /* Not XZR */
            vcpu->gp.x[rt] = val;
        }
    } else {
        /* MSR - Write system register */
        if (rt != 31) {
            val = vcpu->gp.x[rt];
        }

        switch (reg_id) {
        /* Handle writable registers that need emulation */
        default:
            vcpu->exit_reason = EXIT_REASON_SYSREG;
            return 1;
        }
    }

    vcpu->gp.pc += 4;
    return 0;
}

/* ===========================================================================
 * Memory Abort Handling
 * ===========================================================================
 */

int el2_handle_inst_abort(vcpu_state_t *vcpu) {
    uint32_t iss = esr_get_iss(vcpu->esr_el2);
    uint32_t fsc = iss & ESR_DABT_DFSC_MASK;
    uint64_t ipa;

    /* Get faulting IPA from HPFAR_EL2 */
    ipa = (vcpu->hpfar_el2 & 0xFFFFFFFFF0) << 8;
    ipa |= (vcpu->far_el2 & 0xFFF);

    /* Check fault type */
    switch (fsc) {
    case FSC_TRANS_L0:
    case FSC_TRANS_L1:
    case FSC_TRANS_L2:
    case FSC_TRANS_L3:
        /* Translation fault - page not mapped */
        vcpu->exit_reason = EXIT_REASON_INST_ABORT;
        return 1; /* Let host handle mapping */

    case FSC_PERM_L0:
    case FSC_PERM_L1:
    case FSC_PERM_L2:
    case FSC_PERM_L3:
        /* Permission fault - execute on non-executable page */
        vcpu->exit_reason = EXIT_REASON_INST_ABORT;
        return 1;

    default:
        vcpu->exit_reason = EXIT_REASON_INST_ABORT;
        return 1;
    }
}

int el2_handle_data_abort(vcpu_state_t *vcpu) {
    uint32_t iss = esr_get_iss(vcpu->esr_el2);
    uint32_t fsc = iss & ESR_DABT_DFSC_MASK;
    int is_write = (iss & ESR_DABT_WnR) != 0;
    int isv = (iss & ESR_DABT_ISV) != 0;
    uint64_t ipa;

    /* Get faulting IPA */
    ipa = (vcpu->hpfar_el2 & 0xFFFFFFFFF0) << 8;
    ipa |= (vcpu->far_el2 & 0xFFF);

    /* Check fault type */
    switch (fsc) {
    case FSC_TRANS_L0:
    case FSC_TRANS_L1:
    case FSC_TRANS_L2:
    (void)is_write; (void)isv;
    case FSC_TRANS_L3:
        /* Translation fault - need to map page or emulate MMIO */
        vcpu->exit_reason = EXIT_REASON_DATA_ABORT;
        return 1;

    case FSC_PERM_L0:
    case FSC_PERM_L1:
    case FSC_PERM_L2:
    case FSC_PERM_L3:
        /* Permission fault - possibly dirty bit update or write protect */
        vcpu->exit_reason = EXIT_REASON_DATA_ABORT;
        return 1;

    case FSC_ACCESS_L0:
    case FSC_ACCESS_L1:
    case FSC_ACCESS_L2:
    case FSC_ACCESS_L3:
        /* Access flag fault - set accessed bit */
        vcpu->exit_reason = EXIT_REASON_DATA_ABORT;
        return 1;

    default:
        vcpu->exit_reason = EXIT_REASON_DATA_ABORT;
        return 1;
    }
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
        /* FP/SIMD access - enable and retry */
        /* Clear CPTR_EL2.TFP to allow access */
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
    return 1; /* Always exit to host for IRQ handling */
}

int el2_handle_fiq(vcpu_state_t *vcpu) {
    vcpu->exit_reason = EXIT_REASON_FIQ;
    return 1;
}

int el2_handle_serror(vcpu_state_t *vcpu) {
    vcpu->exit_reason = EXIT_REASON_SERROR;
    return 1;
}

/* Main exit handler called from assembly */
int el2_handle_exit(vcpu_state_t *vcpu) {
    uint64_t exit_type = vcpu->exit_reason;

    switch (exit_type) {
    case 0: /* Synchronous */
        return el2_handle_sync(vcpu);
    case 1: /* IRQ */
        return el2_handle_irq(vcpu);
    case 2: /* FIQ */
        return el2_handle_fiq(vcpu);
    case 3: /* SError */
        return el2_handle_serror(vcpu);
    default:
        return 1; /* Unknown - exit to host */
    }
}