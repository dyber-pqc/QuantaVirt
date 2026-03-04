/* ===========================================================================
 * QuantaVirt Hypervisor - AArch64 EL2 Hypervisor Mode
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * EL2 (Hypervisor) exception level definitions, HCR_EL2 bits,
 * and trap configuration for ARM64 virtualization.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_ASM_AARCH64_EL2_H
#define QUANTAVIRT_ASM_AARCH64_EL2_H

#include <quantavirt/types.h>

/* ===========================================================================
 * HCR_EL2 - Hypervisor Configuration Register
 * ===========================================================================
 */

#define HCR_VM          (1ULL << 0)     /* Virtualization enable */
#define HCR_SWIO        (1ULL << 1)     /* Set/Way Invalidation Override */
#define HCR_PTW         (1ULL << 2)     /* Protected Table Walk */
#define HCR_FMO         (1ULL << 3)     /* FIQ Mask Override */
#define HCR_IMO         (1ULL << 4)     /* IRQ Mask Override */
#define HCR_AMO         (1ULL << 5)     /* SError Mask Override */
#define HCR_VF          (1ULL << 6)     /* Virtual FIQ */
#define HCR_VI          (1ULL << 7)     /* Virtual IRQ */
#define HCR_VSE         (1ULL << 8)     /* Virtual SError */
#define HCR_FB          (1ULL << 9)     /* Force Broadcast */
#define HCR_BSU_MASK    (3ULL << 10)    /* Barrier Shareability Upgrade */
#define HCR_DC          (1ULL << 12)    /* Default Cacheable */
#define HCR_TWI         (1ULL << 13)    /* Trap WFI */
#define HCR_TWE         (1ULL << 14)    /* Trap WFE */
#define HCR_TID0        (1ULL << 15)    /* Trap ID group 0 */
#define HCR_TID1        (1ULL << 16)    /* Trap ID group 1 */
#define HCR_TID2        (1ULL << 17)    /* Trap ID group 2 */
#define HCR_TID3        (1ULL << 18)    /* Trap ID group 3 */
#define HCR_TSC         (1ULL << 19)    /* Trap SMC */
#define HCR_TIDCP       (1ULL << 20)    /* Trap Impl. Defined */
#define HCR_TACR        (1ULL << 21)    /* Trap ACTLR */
#define HCR_TSW         (1ULL << 22)    /* Trap Data/Unified Cache */
#define HCR_TPCP        (1ULL << 23)    /* Trap Data/Unified TLB */
#define HCR_TPU         (1ULL << 24)    /* Trap Cache Maint to PoU */
#define HCR_TPC         (1ULL << 23)    /* Trap Data Cache Maint */
#define HCR_TDZ         (1ULL << 28)    /* Trap DC ZVA */
#define HCR_TGE         (1ULL << 27)    /* Trap General Exceptions */
#define HCR_RW          (1ULL << 31)    /* EL1 is AArch64 */
#define HCR_CD          (1ULL << 32)    /* Stage 2 Data Cache Disable */
#define HCR_ID          (1ULL << 33)    /* Stage 2 Inst Cache Disable */
#define HCR_E2H         (1ULL << 34)    /* EL2 Host (VHE) */
#define HCR_TLOR        (1ULL << 35)    /* Trap LOR registers */
#define HCR_TERR        (1ULL << 36)    /* Trap Error record access */
#define HCR_TEA         (1ULL << 37)    /* Route sync ext aborts to EL2 */
#define HCR_APK         (1ULL << 40)    /* Trap key values */
#define HCR_API         (1ULL << 41)    /* Trap key usage */

/* Common HCR configurations */
#define HCR_HOST_VHE_FLAGS  (HCR_RW | HCR_TGE | HCR_E2H)
#define HCR_GUEST_FLAGS     (HCR_VM | HCR_RW | HCR_FMO | HCR_IMO | HCR_AMO | \
                             HCR_SWIO | HCR_TSC)

/* ===========================================================================
 * ESR_EL2 - Exception Syndrome Register
 * ===========================================================================
 */

#define ESR_EC_SHIFT        26
#define ESR_EC_MASK         (0x3FULL << ESR_EC_SHIFT)
#define ESR_ISS_MASK        0x01FFFFFFULL

/* Exception classes (EC field) */
#define ESR_EC_UNKNOWN      0x00
#define ESR_EC_WFI_WFE      0x01
#define ESR_EC_CP15_32      0x03
#define ESR_EC_CP15_64      0x04
#define ESR_EC_CP14_32      0x05
#define ESR_EC_CP14_LS      0x06
#define ESR_EC_SIMD_FP      0x07
#define ESR_EC_CP10         0x08
#define ESR_EC_CP14_64      0x0C
#define ESR_EC_SVC32        0x11
#define ESR_EC_HVC32        0x12
#define ESR_EC_SMC32        0x13
#define ESR_EC_SVC64        0x15
#define ESR_EC_HVC64        0x16
#define ESR_EC_SMC64        0x17
#define ESR_EC_SYS64        0x18
#define ESR_EC_IABT_LOW     0x20
#define ESR_EC_IABT_CUR     0x21
#define ESR_EC_PC_ALIGN     0x22
#define ESR_EC_DABT_LOW     0x24
#define ESR_EC_DABT_CUR     0x25
#define ESR_EC_SP_ALIGN     0x26
#define ESR_EC_SERROR       0x2F

/* ===========================================================================
 * VTTBR_EL2 - Virtualization Translation Table Base Register
 * ===========================================================================
 */

#define VTTBR_VMID_SHIFT    48
#define VTTBR_VMID_MASK     (0xFFFFULL << VTTBR_VMID_SHIFT)
#define VTTBR_BADDR_MASK    0x0000FFFFFFFFFFFCULL

/* ===========================================================================
 * EL2 Lifecycle API
 * ===========================================================================
 */

int  el2_init(void);
void el2_shutdown(void);
bool el2_is_available(void);
int  el2_enter_guest(void *vcpu_ctx);
void el2_return_to_host(uint64_t exit_code);

/* ===========================================================================
 * VGIC / Virtual Interrupt Controller
 * ===========================================================================
 */

#define ICH_HCR_EN          (1ULL << 0)
#define ICH_HCR_UIE         (1ULL << 1)
#define ICH_HCR_NPIE        (1ULL << 3)

int  vgic_init(uint32_t num_irqs);
void vgic_shutdown(void);
int  vgic_inject_irq(uint32_t vcpu_id, uint32_t intid, bool level);

#endif /* QUANTAVIRT_ASM_AARCH64_EL2_H */
