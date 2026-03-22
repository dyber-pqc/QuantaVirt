/* ===========================================================================
 * QuantaVirt Hypervisor - Intel TDX SEAMCALL Interface
 * File: security/confidential_computing/tdx_seamcall.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Low-level SEAMCALL instruction wrapper and TDX Module leaf definitions.
 *
 * Reference: Intel TDX Module v1.5 ABI Specification
 * ===========================================================================
 */

#ifndef QUANTAVIRT_SECURITY_CONFIDENTIAL_COMPUTING_TDX_SEAMCALL_H
#define QUANTAVIRT_SECURITY_CONFIDENTIAL_COMPUTING_TDX_SEAMCALL_H

#include <quantavirt/types.h>

/* ===========================================================================
 * SEAMCALL Instruction Encoding
 * ===========================================================================
 * The SEAMCALL instruction (66 0F 01 CF) invokes a TDX Module leaf function.
 * RAX holds the leaf number; RCX, RDX, R8-R15 carry arguments.
 * On return, RAX holds the status code.
 */

/* ===========================================================================
 * SEAMCALL Leaf Definitions (host-side TDH functions)
 * ===========================================================================
 */
#define TDH_VP_ENTER                0   /* Enter a TD vCPU */
#define TDH_MNG_KEY_CONFIG          5   /* Configure TD encryption key */
#define TDH_MNG_KEY_RECLAIMID       7   /* Reclaim TD key ID */
#define TDH_MNG_CREATE              9   /* Create a new TD */
#define TDH_VP_CREATE               10  /* Create a TD vCPU */
#define TDH_MNG_INIT                11  /* Initialize TD management */
#define TDH_PHYMEM_PAGE_RECLAIM     15  /* Reclaim physical page */
#define TDH_MEM_PAGE_ADD            22  /* Add memory page to TD */
#define TDH_MR_EXTEND               25  /* Extend TD measurement */
#define TDH_MR_FINALIZE             27  /* Finalize TD measurement */
#define TDH_SYS_INFO                32  /* Query TDX Module info */

/* ===========================================================================
 * SEAMCALL Return Codes
 * ===========================================================================
 */
#define TDX_SUCCESS                 0ULL
#define TDX_NON_RECOVERABLE        (1ULL << 63)
#define TDX_OPERAND_INVALID        (TDX_NON_RECOVERABLE | 0x00000C00ULL)
#define TDX_OPERAND_BUSY           0x00000200ULL
#define TDX_PAGE_METADATA_INCORRECT 0x00000C01ULL
#define TDX_KEY_GENERATION_FAILED  (TDX_NON_RECOVERABLE | 0x00000800ULL)
#define TDX_TD_NOT_INITIALIZED     0x00000C10ULL
#define TDX_TD_FATAL               (TDX_NON_RECOVERABLE | 0x00000E00ULL)
#define TDX_LIFECYCLE_STATE_INCORRECT 0x00000C09ULL
#define TDX_SEAMCALL_VMFAILINVALID  (1ULL << 62)  /* #UD or TDX not loaded */

/* ===========================================================================
 * SEAMCALL Argument Structure
 * ===========================================================================
 * All GPRs used by the SEAMCALL ABI. RAX is the leaf (input) and status
 * (output). RCX, RDX, R8-R15 carry leaf-specific operands.
 */
typedef struct {
    uint64_t rax;   /* Leaf (in) / status (out) */
    uint64_t rcx;
    uint64_t rdx;
    uint64_t r8;
    uint64_t r9;
    uint64_t r10;
    uint64_t r11;
    uint64_t r12;
    uint64_t r13;
    uint64_t r14;
    uint64_t r15;
} seamcall_args_t;

/* ===========================================================================
 * Function Declarations
 * ===========================================================================
 */

/** Execute a raw SEAMCALL with the given register arguments */
uint64_t tdx_seamcall(seamcall_args_t *args);

/** Check CPUID for TDX Module presence */
int tdx_check_support(void);

/** Query TDX Module version via TDH_SYS_INFO */
int tdx_sys_info(uint32_t *version_out);

/** Create and initialize a TD: TDH_MNG_CREATE + KEY_CONFIG + MNG_INIT */
int tdx_create_td(uint64_t tdr_pa, uint64_t tdcs_pa, uint64_t attributes);

/** Add a page to a TD and extend its measurement */
int tdx_add_page(uint64_t tdr_pa, uint64_t gpa, uint64_t hpa,
                 uint64_t source_pa);

/** Finalize TD measurement via TDH_MR_FINALIZE */
int tdx_finalize_td(uint64_t tdr_pa);

/** Enter a TD vCPU; returns on TD exit with exit info in args */
int tdx_enter_td(uint64_t tdvps_pa, seamcall_args_t *exit_info);

/** Destroy a TD: reclaim pages and release key ID */
int tdx_destroy_td(uint64_t tdr_pa);

#endif /* QUANTAVIRT_SECURITY_CONFIDENTIAL_COMPUTING_TDX_SEAMCALL_H */
