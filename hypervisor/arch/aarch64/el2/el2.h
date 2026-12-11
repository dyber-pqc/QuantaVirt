/* ===========================================================================
 * QuantaVirt Hypervisor - AArch64 EL2 (Exception Level 2) Header
 * File: hypervisor/arch/aarch64/el2/el2.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * EL2 is the hypervisor exception level on ARMv8-A processors.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_AARCH64_EL2_H
#define QUANTAVIRT_AARCH64_EL2_H

#include <stdbool.h>
#include <stdint.h>

/* ===========================================================================
 * System Register Definitions
 * ===========================================================================
 */

/* HCR_EL2 - Hypervisor Configuration Register */
#define HCR_VM (1ULL << 0)             /* Virtualization enable */
#define HCR_SWIO (1ULL << 1)           /* Set/Way Invalidation Override */
#define HCR_PTW (1ULL << 2)            /* Protected Table Walk */
#define HCR_FMO (1ULL << 3)            /* FIQ Mask Override */
#define HCR_IMO (1ULL << 4)            /* IRQ Mask Override */
#define HCR_AMO (1ULL << 5)            /* SError Mask Override */
#define HCR_VF (1ULL << 6)             /* Virtual FIQ */
#define HCR_VI (1ULL << 7)             /* Virtual IRQ */
#define HCR_VSE (1ULL << 8)            /* Virtual SError */
#define HCR_FB (1ULL << 9)             /* Force Broadcast */
#define HCR_BSU_MASK (3ULL << 10)      /* Barrier Shareability Upgrade */
#define HCR_DC (1ULL << 12)            /* Default Cacheable */
#define HCR_TWI (1ULL << 13)           /* Trap WFI */
#define HCR_TWE (1ULL << 14)           /* Trap WFE */
#define HCR_TID0 (1ULL << 15)          /* Trap ID group 0 */
#define HCR_TID1 (1ULL << 16)          /* Trap ID group 1 */
#define HCR_TID2 (1ULL << 17)          /* Trap ID group 2 */
#define HCR_TID3 (1ULL << 18)          /* Trap ID group 3 */
#define HCR_TSC (1ULL << 19)           /* Trap SMC */
#define HCR_TIDCP (1ULL << 20)         /* Trap Impl Def CP15 */
#define HCR_TACR (1ULL << 21)          /* Trap ACTLR */
#define HCR_TSW (1ULL << 22)           /* Trap DC ISW, etc. */
#define HCR_TPCP (1ULL << 23)          /* Trap Cache Point of Coherency */
#define HCR_TPU (1ULL << 24)           /* Trap Cache Point of Unification */
#define HCR_TTLB (1ULL << 25)          /* Trap TLB maintenance */
#define HCR_TVM (1ULL << 26)           /* Trap Virtual Memory controls */
#define HCR_TGE (1ULL << 27)           /* Trap General Exceptions */
#define HCR_TDZ (1ULL << 28)           /* Trap DC ZVA */
#define HCR_HCD (1ULL << 29)           /* HVC Instruction Disable */
#define HCR_TRVM (1ULL << 30)          /* Trap Reads of VM controls */
#define HCR_RW (1ULL << 31)            /* Register Width (1=64-bit) */
#define HCR_CD (1ULL << 32)            /* Stage 2 Cacheability Disable */
#define HCR_ID (1ULL << 33)            /* Stage 2 Instruction Cache Disable */
#define HCR_E2H (1ULL << 34)           /* EL2 Host */
#define HCR_TLOR (1ULL << 35)          /* Trap LOR registers */
#define HCR_TERR (1ULL << 36)          /* Trap Error record access */
#define HCR_TEA (1ULL << 37)           /* Route sync ext aborts to EL2 */
#define HCR_MIOCNCE (1ULL << 38)       /* MISCREG Inner to Outer Nc Enable */
#define HCR_APK (1ULL << 40)           /* Trap pointer auth key access */
#define HCR_API (1ULL << 41)           /* Trap pointer auth instructions */
#define HCR_NV (1ULL << 42)            /* Nested Virtualization */
#define HCR_NV1 (1ULL << 43)           /* Nested Virtualization (alt) */
#define HCR_AT (1ULL << 44)            /* AT instruction override */
#define HCR_NV2 (1ULL << 45)           /* Enhanced Nested Virt */
#define HCR_FWB (1ULL << 46)           /* Force Write-Back */
#define HCR_FIEN (1ULL << 47)          /* Fault Injection Enable */
#define HCR_TID4 (1ULL << 49)          /* Trap ID group 4 */
#define HCR_TICAB (1ULL << 50)         /* Trap ICIALLUIS/IC IALLUIS */
#define HCR_AMVOFFEN (1ULL << 51)      /* Activity Monitors Virtual Offset */
#define HCR_TOCU (1ULL << 52)          /* Trap cache maintenance PoU */
#define HCR_ENSCXT (1ULL << 53)        /* Enable EL0/EL1 SCXTNUM */
#define HCR_TTLBIS (1ULL << 54)        /* Trap TLBI Inner Shareable */
#define HCR_TTLBOS (1ULL << 55)        /* Trap TLBI Outer Shareable */
#define HCR_ATA (1ULL << 56)           /* Allocation Tag Access */
#define HCR_DCT (1ULL << 57)           /* Default Cacheability Tagging */
#define HCR_TID5 (1ULL << 58)          /* Trap ID group 5 */
#define HCR_TWEDEN (1ULL << 59)        /* TWE Delay Enable */
#define HCR_TWEDEL_MASK (0xFULL << 60) /* TWE Delay */

/* VTCR_EL2 - Virtualization Translation Control Register */
#define VTCR_T0SZ_MASK (0x3FULL << 0) /* Size offset of memory */
#define VTCR_SL0_MASK (3ULL << 6)     /* Starting level */
#define VTCR_SL0_SHIFT 6
#define VTCR_IRGN0_MASK (3ULL << 8)  /* Inner cacheability */
#define VTCR_ORGN0_MASK (3ULL << 10) /* Outer cacheability */
#define VTCR_SH0_MASK (3ULL << 12)   /* Shareability */
#define VTCR_TG0_MASK (3ULL << 14)   /* Granule size */
#define VTCR_TG0_4K (0ULL << 14)
#define VTCR_TG0_64K (1ULL << 14)
#define VTCR_TG0_16K (2ULL << 14)
#define VTCR_PS_MASK (7ULL << 16) /* Physical address size */
#define VTCR_PS_32BIT (0ULL << 16)
#define VTCR_PS_36BIT (1ULL << 16)
#define VTCR_PS_40BIT (2ULL << 16)
#define VTCR_PS_42BIT (3ULL << 16)
#define VTCR_PS_44BIT (4ULL << 16)
#define VTCR_PS_48BIT (5ULL << 16)
#define VTCR_PS_52BIT (6ULL << 16)
#define VTCR_VS (1ULL << 19)   /* VMID size (0=8bit, 1=16bit) */
#define VTCR_HA (1ULL << 21)   /* Hardware Access flag update */
#define VTCR_HD (1ULL << 22)   /* Hardware Dirty bit update */
#define VTCR_NSW (1ULL << 29)  /* Non-Secure Write permission */
#define VTCR_NSA (1ULL << 30)  /* Non-Secure Access permission */
#define VTCR_RES1 (1ULL << 31) /* Reserved, must be 1 */

/* VTTBR_EL2 - Virtualization Translation Table Base Register */
#define VTTBR_BADDR_MASK 0x0000FFFFFFFFFFFF /* Base address */
#define VTTBR_VMID_SHIFT 48
#define VTTBR_VMID_MASK (0xFFFFULL << 48)

/* CPTR_EL2 - Coprocessor Trap Register */
#define CPTR_TFP (1ULL << 10)   /* Trap FP/SIMD */
#define CPTR_TZ (1ULL << 8)     /* Trap SVE (if FEAT_SVE) */
#define CPTR_TCPAC (1ULL << 31) /* Trap CPACR_EL1 access */

/* HSTR_EL2 - Hypervisor System Trap Register */
#define HSTR_T(n) (1ULL << (n)) /* Trap cp15 c(n) */

/* MDCR_EL2 - Monitor Debug Configuration Register */
#define MDCR_HPMN_MASK (0x1FULL << 0) /* Number of accessible counters */
#define MDCR_TPMCR (1ULL << 5)        /* Trap PMCR_EL0 */
#define MDCR_TPM (1ULL << 6)          /* Trap PM accesses */
#define MDCR_HPME (1ULL << 7)         /* Hypervisor PM Enable */
#define MDCR_TDE (1ULL << 8)          /* Trap Debug exceptions */
#define MDCR_TDA (1ULL << 9)          /* Trap Debug Access */
#define MDCR_TDOSA (1ULL << 10)       /* Trap Debug OS-related */
#define MDCR_TDRA (1ULL << 11)        /* Trap Debug ROM address */
#define MDCR_E2PB_MASK (3ULL << 12)   /* EL2 Profiling Buffer */
#define MDCR_TPMS (1ULL << 14)        /* Trap PM Sampling */
#define MDCR_HPMD (1ULL << 17)        /* Hypervisor PM Debug */
#define MDCR_TTRF (1ULL << 19)        /* Trap Trace Filter */
#define MDCR_HCCD (1ULL << 23)        /* Hypervisor Cycle Counter Disable */
#define MDCR_HLP (1ULL << 26)         /* Hypervisor Long event counter */
#define MDCR_TDCC (1ULL << 27)        /* Trap Debug Comms Channel */
#define MDCR_MTPME (1ULL << 28)       /* Multi-threaded PMU Enable */

/* ESR_EL2 - Exception Syndrome Register */
#define ESR_EC_SHIFT 26
#define ESR_EC_MASK (0x3FULL << ESR_EC_SHIFT)
#define ESR_IL (1ULL << 25)     /* Instruction Length */
#define ESR_ISS_MASK 0x01FFFFFF /* Instruction Specific Syndrome */

/* Exception classes (EC field) */
#define ESR_EC_UNKNOWN 0x00
#define ESR_EC_WFx 0x01
#define ESR_EC_CP15_32 0x03
#define ESR_EC_CP15_64 0x04
#define ESR_EC_CP14_MR 0x05
#define ESR_EC_CP14_LS 0x06
#define ESR_EC_FP_ASIMD 0x07
#define ESR_EC_CP10_ID 0x08
#define ESR_EC_PAC 0x09
#define ESR_EC_CP14_64 0x0C
#define ESR_EC_BTI 0x0D
#define ESR_EC_ILL 0x0E
#define ESR_EC_SVC32 0x11
#define ESR_EC_HVC32 0x12
#define ESR_EC_SMC32 0x13
#define ESR_EC_SVC64 0x15
#define ESR_EC_HVC64 0x16
#define ESR_EC_SMC64 0x17
#define ESR_EC_SYS64 0x18
#define ESR_EC_SVE 0x19
#define ESR_EC_ERET 0x1A
#define ESR_EC_FPAC 0x1C
#define ESR_EC_SME 0x1D
#define ESR_EC_IMP_DEF 0x1F
#define ESR_EC_IABT_LOW 0x20
#define ESR_EC_IABT_CUR 0x21
#define ESR_EC_PC_ALIGN 0x22
#define ESR_EC_DABT_LOW 0x24
#define ESR_EC_DABT_CUR 0x25
#define ESR_EC_SP_ALIGN 0x26
#define ESR_EC_FP_EXC32 0x28
#define ESR_EC_FP_EXC64 0x2C
#define ESR_EC_SERROR 0x2F
#define ESR_EC_BREAKPT_LOW 0x30
#define ESR_EC_BREAKPT_CUR 0x31
#define ESR_EC_SOFTSTP_LOW 0x32
#define ESR_EC_SOFTSTP_CUR 0x33
#define ESR_EC_WATCHPT_LOW 0x34
#define ESR_EC_WATCHPT_CUR 0x35
#define ESR_EC_BKPT32 0x38
#define ESR_EC_VECTOR32 0x3A
#define ESR_EC_BRK64 0x3C

/* Data abort ISS fields */
#define ESR_DABT_ISV (1 << 24)      /* Instruction Syndrome Valid */
#define ESR_DABT_SAS_MASK (3 << 22) /* Syndrome Access Size */
#define ESR_DABT_SAS_SHIFT 22
#define ESR_DABT_SSE (1 << 21)         /* Syndrome Sign Extend */
#define ESR_DABT_SRT_MASK (0x1F << 16) /* Syndrome Register Transfer */
#define ESR_DABT_SRT_SHIFT 16
#define ESR_DABT_SF (1 << 15)       /* Sixty-Four bit register */
#define ESR_DABT_AR (1 << 14)       /* Acquire/Release */
#define ESR_DABT_VNCR (1 << 13)     /* VNCR or similar */
#define ESR_DABT_SET_MASK (3 << 11) /* Synchronous Error Type */
#define ESR_DABT_FnV (1 << 10)      /* FAR not Valid */
#define ESR_DABT_EA (1 << 9)        /* External Abort type */
#define ESR_DABT_CM (1 << 8)        /* Cache Maintenance */
#define ESR_DABT_S1PTW (1 << 7)     /* Stage 1 PTW fault */
#define ESR_DABT_WnR (1 << 6)       /* Write not Read */
#define ESR_DABT_DFSC_MASK 0x3F     /* Data Fault Status Code */

/* Fault status codes */
#define FSC_ADDR_L0 0x00
#define FSC_ADDR_L1 0x01
#define FSC_ADDR_L2 0x02
#define FSC_ADDR_L3 0x03
#define FSC_TRANS_L0 0x04
#define FSC_TRANS_L1 0x05
#define FSC_TRANS_L2 0x06
#define FSC_TRANS_L3 0x07
#define FSC_ACCESS_L0 0x08
#define FSC_ACCESS_L1 0x09
#define FSC_ACCESS_L2 0x0A
#define FSC_ACCESS_L3 0x0B
#define FSC_PERM_L0 0x0C
#define FSC_PERM_L1 0x0D
#define FSC_PERM_L2 0x0E
#define FSC_PERM_L3 0x0F
#define FSC_SYNC_EXT 0x10
#define FSC_SYNC_EXT_L0 0x14
#define FSC_SYNC_EXT_L1 0x15
#define FSC_SYNC_EXT_L2 0x16
#define FSC_SYNC_EXT_L3 0x17
#define FSC_SYNC_PARITY 0x18
#define FSC_SYNC_PARITY_L0 0x1C
#define FSC_SYNC_PARITY_L1 0x1D
#define FSC_SYNC_PARITY_L2 0x1E
#define FSC_SYNC_PARITY_L3 0x1F
#define FSC_ALIGN 0x21
#define FSC_TLB_CONFLICT 0x30
#define FSC_ATOMIC 0x31
#define FSC_LOCKDOWN 0x34
#define FSC_UNSUPPORTED 0x35

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* vCPU general purpose registers */
typedef struct {
    uint64_t x[31];    /* X0-X30 */
    uint64_t sp_el0;   /* SP_EL0 */
    uint64_t sp_el1;   /* SP_EL1 */
    uint64_t elr_el1;  /* ELR_EL1 */
    uint64_t spsr_el1; /* SPSR_EL1 */
    uint64_t pc;       /* Program counter (ELR_EL2) */
    uint64_t pstate;   /* PSTATE (SPSR_EL2) */
} vcpu_gp_regs_t;

/* vCPU system registers */
typedef struct {
    /* EL1 system registers */
    uint64_t sctlr_el1;
    uint64_t actlr_el1;
    uint64_t cpacr_el1;
    uint64_t ttbr0_el1;
    uint64_t ttbr1_el1;
    uint64_t tcr_el1;
    uint64_t esr_el1;
    uint64_t afsr0_el1;
    uint64_t afsr1_el1;
    uint64_t far_el1;
    uint64_t mair_el1;
    uint64_t vbar_el1;
    uint64_t contextidr_el1;
    uint64_t tpidr_el0;
    uint64_t tpidrro_el0;
    uint64_t tpidr_el1;
    uint64_t amair_el1;
    uint64_t cntkctl_el1;
    uint64_t par_el1;
    uint64_t mdscr_el1;

    /* Timer registers */
    uint64_t cntvoff_el2;
    uint64_t cntv_cval_el0;
    uint64_t cntv_ctl_el0;
    uint64_t cntp_cval_el0;
    uint64_t cntp_ctl_el0;

    /* GIC system registers */
    uint64_t icc_sre_el1;
    uint64_t icc_pmr_el1;
    uint64_t icc_ctlr_el1;
    uint64_t ich_hcr_el2;
    uint64_t ich_vmcr_el2;

} vcpu_sys_regs_t;

/* vCPU floating point / SIMD registers */
typedef struct {
    __uint128_t q[32]; /* Q0-Q31 (128-bit) */
    uint32_t fpsr;     /* FPSR */
    uint32_t fpcr;     /* FPCR */
} vcpu_fp_regs_t;

/* vCPU state.
 *
 * el2_entry.S reads and writes this structure by offset: the world-switch
 * block (gp regs through host_regs) and the system registers it switches.
 * Those offsets are in el2_offsets.h and checked against the C layout at
 * the end of this header, so a change here that moves them fails to build.
 */
typedef struct vcpu_state {
    vcpu_gp_regs_t gp; /* General purpose registers, PC, PSTATE */

    /* Hypervisor configuration, loaded on every entry */
    uint64_t hcr_el2;    /* HCR_EL2 value */
    uint64_t vttbr_el2;  /* Stage 2 translation base */
    uint64_t vtcr_el2;   /* Stage 2 translation control */
    uint64_t vmpidr_el2; /* Virtualized MPIDR */
    uint64_t vpidr_el2;  /* Virtualized MIDR */

    /* Exit information, saved on every exit. exit_reason is first the
     * exception type the vector saw (EL2_EXC_*), then el2_handle_exit()
     * replaces it with an EXIT_REASON_* for the host. */
    uint64_t exit_reason;
    uint64_t esr_el2;   /* Exception syndrome */
    uint64_t far_el2;   /* Fault address */
    uint64_t hpfar_el2; /* Hypervisor IPA fault address */

    /* Host callee-saved registers x19-x30 and SP, kept by el2_vcpu_run()
     * while the guest runs. */
    uint64_t host_regs[14];

    vcpu_sys_regs_t sys; /* EL1 system registers */
    vcpu_fp_regs_t fp;   /* FP/SIMD registers */

    /* Decoded by the abort handlers: IPA of the last stage-2 fault */
    uint64_t fault_ipa;

    /* VMID */
    uint16_t vmid;

    /* Flags */
    uint8_t power_state;
    uint8_t pending_events;
    uint32_t reserved;
} vcpu_state_t;

/* Exception types el2_entry.S stores in exit_reason before calling C */
#define EL2_EXC_SYNC 0
#define EL2_EXC_IRQ 1
#define EL2_EXC_FIQ 2
#define EL2_EXC_SERROR 3

/* A data abort decoded for MMIO emulation (el2_decode_dabt) */
typedef struct {
    uint64_t ipa;        /* faulting IPA: page from HPFAR_EL2, offset from FAR */
    uint8_t size;        /* access size in bytes: 1, 2, 4 or 8 */
    uint8_t is_write;    /* store (1) or load (0) */
    uint8_t srt;         /* transfer register, 31 = XZR/WZR */
    uint8_t sign_extend; /* load sign-extends (LDRSB/LDRSH/LDRSW) */
    uint8_t sf;          /* transfer register is 64-bit (Xn) */
    uint8_t fsc;         /* data fault status code */
} el2_mmio_t;

/* Exit reasons */
#define EXIT_REASON_SYNC 0
#define EXIT_REASON_IRQ 1
#define EXIT_REASON_FIQ 2
#define EXIT_REASON_SERROR 3
#define EXIT_REASON_HVC 4
#define EXIT_REASON_SMC 5
#define EXIT_REASON_SYSREG 6
#define EXIT_REASON_INST_ABORT 7
#define EXIT_REASON_DATA_ABORT 8
#define EXIT_REASON_WFx 9
#define EXIT_REASON_ERET 10
#define EXIT_REASON_UNKNOWN 0xFF

/* Power states */
#define VCPU_POWER_OFF 0
#define VCPU_POWER_ON 1
#define VCPU_POWER_SUSPENDED 2

/* ===========================================================================
 * Function Declarations
 * ===========================================================================
 */

/* Initialization */
int el2_init(void);
int el2_check_support(void);
int el2_enable(void);

/* vCPU management */
int vcpu_init(vcpu_state_t *vcpu, uint16_t vmid);
int vcpu_reset(vcpu_state_t *vcpu);
void vcpu_set_entry(vcpu_state_t *vcpu, uint64_t entry, uint64_t arg);

/* Exit handling: 0 = handled, re-enter the guest; 1 = the host must act
 * (exit_reason says why). */
int el2_handle_exit(vcpu_state_t *vcpu);
/* Name of an ESR_EL2 exception class, for logs. */
const char *el2_ec_name(uint32_t ec);

/* Exception handling */
int el2_handle_sync(vcpu_state_t *vcpu);
int el2_handle_irq(vcpu_state_t *vcpu);
int el2_handle_fiq(vcpu_state_t *vcpu);
int el2_handle_serror(vcpu_state_t *vcpu);

/* System register access */
int el2_handle_sysreg(vcpu_state_t *vcpu, uint32_t esr);
int el2_handle_hvc(vcpu_state_t *vcpu);
int el2_handle_smc(vcpu_state_t *vcpu);

/* Memory abort handling */
int el2_handle_inst_abort(vcpu_state_t *vcpu);
int el2_handle_data_abort(vcpu_state_t *vcpu);

/* IPA of a stage-2 fault: HPFAR_EL2.FIPA (IPA[51:12]) plus FAR_EL2[11:0] */
uint64_t el2_fault_ipa(uint64_t hpfar, uint64_t far);
/* Decode a lower-EL data abort for emulation. 0 if it is a single load or
 * store the hypervisor can emulate (ISV=1, a translation, access-flag or
 * permission fault, not on a stage-1 walk or cache maintenance, FAR
 * valid); -1 otherwise. */
int el2_decode_dabt(uint64_t esr, uint64_t far, uint64_t hpfar,
                    el2_mmio_t *mmio);
/* The value a decoded store writes, truncated to its size (0 for XZR). */
uint64_t el2_mmio_store_value(const vcpu_state_t *vcpu, const el2_mmio_t *mmio);
/* Finish an emulated access: for a load, write value to the transfer
 * register (sign- or zero-extended as the instruction would); then step
 * the guest past the instruction. */
void el2_mmio_complete(vcpu_state_t *vcpu, const el2_mmio_t *mmio,
                       uint64_t value);
/* Step the guest past the trapped instruction (ESR_EL2.IL: 4 or 2 bytes). */
void el2_skip_instr(vcpu_state_t *vcpu);

/* Timer virtualization */
void el2_timer_init(void);
void el2_timer_set_offset(vcpu_state_t *vcpu, uint64_t offset);

/* Assembly (el2_entry.S) */
extern void el2_vectors(void);
/* Enter the guest; returns when it exits, with the exception type
 * (EL2_EXC_*), guest state saved in *vcpu and the host's callee-saved
 * registers restored. */
extern uint64_t el2_vcpu_run(vcpu_state_t *vcpu);

/* Called from the EL2 vectors for an exception taken at EL2 itself (a
 * hypervisor bug); provided by whoever links the AArch64 code. */
void el2_hyp_panic(uint64_t type, uint64_t esr, uint64_t elr, uint64_t far);

/* ===========================================================================
 * Layout checks for el2_entry.S
 * ===========================================================================
 */
#include <stddef.h>
#include "el2_offsets.h"

#define EL2_CHECK_OFF(field, off)                                              \
    _Static_assert(offsetof(vcpu_state_t, field) == (off),                     \
                   "el2_offsets.h out of date: " #field)

EL2_CHECK_OFF(gp.x[0], VCPU_GP_X0);
EL2_CHECK_OFF(gp.x[30], VCPU_GP_X30);
EL2_CHECK_OFF(gp.sp_el0, VCPU_GP_SP_EL0);
EL2_CHECK_OFF(gp.sp_el1, VCPU_GP_SP_EL1);
EL2_CHECK_OFF(gp.elr_el1, VCPU_GP_ELR_EL1);
EL2_CHECK_OFF(gp.spsr_el1, VCPU_GP_SPSR_EL1);
EL2_CHECK_OFF(gp.pc, VCPU_GP_PC);
EL2_CHECK_OFF(gp.pstate, VCPU_GP_PSTATE);
EL2_CHECK_OFF(hcr_el2, VCPU_HCR_EL2);
EL2_CHECK_OFF(vttbr_el2, VCPU_VTTBR_EL2);
EL2_CHECK_OFF(vtcr_el2, VCPU_VTCR_EL2);
EL2_CHECK_OFF(vmpidr_el2, VCPU_VMPIDR_EL2);
EL2_CHECK_OFF(vpidr_el2, VCPU_VPIDR_EL2);
EL2_CHECK_OFF(exit_reason, VCPU_EXIT_REASON);
EL2_CHECK_OFF(esr_el2, VCPU_ESR_EL2);
EL2_CHECK_OFF(far_el2, VCPU_FAR_EL2);
EL2_CHECK_OFF(hpfar_el2, VCPU_HPFAR_EL2);
EL2_CHECK_OFF(host_regs, VCPU_HOST_REGS);
EL2_CHECK_OFF(sys.sctlr_el1, VCPU_SYS_SCTLR_EL1);
EL2_CHECK_OFF(sys.cpacr_el1, VCPU_SYS_CPACR_EL1);
EL2_CHECK_OFF(sys.ttbr0_el1, VCPU_SYS_TTBR0_EL1);
EL2_CHECK_OFF(sys.ttbr1_el1, VCPU_SYS_TTBR1_EL1);
EL2_CHECK_OFF(sys.tcr_el1, VCPU_SYS_TCR_EL1);
EL2_CHECK_OFF(sys.esr_el1, VCPU_SYS_ESR_EL1);
EL2_CHECK_OFF(sys.afsr0_el1, VCPU_SYS_AFSR0_EL1);
EL2_CHECK_OFF(sys.afsr1_el1, VCPU_SYS_AFSR1_EL1);
EL2_CHECK_OFF(sys.far_el1, VCPU_SYS_FAR_EL1);
EL2_CHECK_OFF(sys.mair_el1, VCPU_SYS_MAIR_EL1);
EL2_CHECK_OFF(sys.vbar_el1, VCPU_SYS_VBAR_EL1);
EL2_CHECK_OFF(sys.contextidr_el1, VCPU_SYS_CONTEXTIDR_EL1);
EL2_CHECK_OFF(sys.tpidr_el0, VCPU_SYS_TPIDR_EL0);
EL2_CHECK_OFF(sys.tpidrro_el0, VCPU_SYS_TPIDRRO_EL0);
EL2_CHECK_OFF(sys.tpidr_el1, VCPU_SYS_TPIDR_EL1);
EL2_CHECK_OFF(sys.amair_el1, VCPU_SYS_AMAIR_EL1);
EL2_CHECK_OFF(sys.cntkctl_el1, VCPU_SYS_CNTKCTL_EL1);
EL2_CHECK_OFF(sys.par_el1, VCPU_SYS_PAR_EL1);
EL2_CHECK_OFF(sys.cntvoff_el2, VCPU_SYS_CNTVOFF_EL2);
EL2_CHECK_OFF(sys.cntv_cval_el0, VCPU_SYS_CNTV_CVAL_EL0);
EL2_CHECK_OFF(sys.cntv_ctl_el0, VCPU_SYS_CNTV_CTL_EL0);
_Static_assert(sizeof(((vcpu_state_t *)0)->host_regs) >= VCPU_HOST_REGS_SIZE,
               "host_regs too small for el2_vcpu_run");

#endif /* QUANTAVIRT_AARCH64_EL2_H */