/* ===========================================================================
 * QuantaVirt Hypervisor - Intel TDX SEAMCALL Implementation
 * File: security/confidential_computing/tdx_seamcall.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Low-level SEAMCALL instruction wrappers for Intel TDX Module interaction.
 * Each function issues one or more SEAMCALLs via inline assembly and
 * translates TDX Module return codes to negative errno values.
 *
 * All functions return -ENOTSUP when TDX hardware is not available, making
 * them safe to call on any platform (they degrade gracefully).
 *
 * Reference: Intel TDX Module v1.5 ABI Specification
 * Reference: Intel TDX GHCI Specification
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/log.h>
#include "tdx_seamcall.h"

/* ===========================================================================
 * Module State
 * ===========================================================================
 */

static bool g_tdx_hw_available = false;
static bool g_tdx_hw_checked   = false;

/* ===========================================================================
 * Private Helpers
 * ===========================================================================
 */

/**
 * Translate a TDX Module status code to a negative errno value.
 *
 * @param status    RAX value returned by SEAMCALL
 * @return          0 on TDX_SUCCESS, negative errno otherwise
 */
static int tdx_status_to_errno(uint64_t status)
{
    if (status == TDX_SUCCESS)
        return 0;

    if (status & TDX_SEAMCALL_VMFAILINVALID) {
        /* SEAMCALL itself faulted -- TDX Module not loaded */
        return -ENOTSUP;
    }

    if (status & TDX_NON_RECOVERABLE) {
        pr_err("tdx_seamcall: non-recoverable error 0x%llx\n",
               (unsigned long long)status);
        return -EIO;
    }

    /* Recoverable / operand errors */
    switch (status) {
    case TDX_OPERAND_BUSY:
        return -EBUSY;
    case TDX_OPERAND_INVALID:
        return -EINVAL;
    case TDX_PAGE_METADATA_INCORRECT:
        return -EFAULT;
    case TDX_TD_NOT_INITIALIZED:
        return -EINVAL;
    case TDX_LIFECYCLE_STATE_INCORRECT:
        return -EINVAL;
    default:
        pr_warn("tdx_seamcall: unrecognized status 0x%llx\n",
                (unsigned long long)status);
        return -EIO;
    }
}

/* ===========================================================================
 * Raw SEAMCALL Instruction
 * ===========================================================================
 */

/**
 * Execute a raw SEAMCALL instruction.
 *
 * The SEAMCALL opcode is 66 0F 01 CF. RAX selects the leaf; RCX, RDX,
 * R8-R15 carry leaf-specific operands. On return RAX holds the status.
 *
 * If the instruction raises #UD (TDX not loaded) the CF flag is set and
 * RAX returns TDX_SEAMCALL_VMFAILINVALID.
 *
 * @param args  In/out register set. args->rax must hold the leaf number.
 * @return      RAX status value
 */
uint64_t tdx_seamcall(seamcall_args_t *args)
{
    register seamcall_args_t *a __asm__("rdi") = args;

    if (!args)
        return TDX_OPERAND_INVALID;

    /*
     * SEAMCALL register convention:
     *   Input:  RAX=leaf, RCX, RDX, R8-R15
     *   Output: RAX=status, RCX, RDX, R8-R15 (leaf-dependent)
     *
     * We pass the struct pointer in RDI, save it on the stack before
     * loading the SEAMCALL arguments, execute the instruction, then
     * restore the pointer and write results back. Callee-saved regs
     * (R12-R15, RBX) are saved/restored around the SEAMCALL.
     */
    __asm__ __volatile__ (
        /* Save callee-saved registers we will clobber */
        "pushq %%rbx\n\t"
        "pushq %%r12\n\t"
        "pushq %%r13\n\t"
        "pushq %%r14\n\t"
        "pushq %%r15\n\t"
        /* Save struct pointer on the stack */
        "pushq %%rdi\n\t"
        /* Load all argument registers from the struct */
        "movq   0(%%rdi), %%rax\n\t"   /* leaf */
        "movq  16(%%rdi), %%rdx\n\t"
        "movq  24(%%rdi), %%r8\n\t"
        "movq  32(%%rdi), %%r9\n\t"
        "movq  40(%%rdi), %%r10\n\t"
        "movq  48(%%rdi), %%r11\n\t"
        "movq  56(%%rdi), %%r12\n\t"
        "movq  64(%%rdi), %%r13\n\t"
        "movq  72(%%rdi), %%r14\n\t"
        "movq  80(%%rdi), %%r15\n\t"
        /* Load RCX last so RDI is still valid */
        "movq   8(%%rdi), %%rcx\n\t"
        /* SEAMCALL instruction: 66 0F 01 CF */
        ".byte 0x66, 0x0f, 0x01, 0xcf\n\t"
        /* Handle CF (VMFAILINVALID) */
        "jnc   1f\n\t"
        "movq  $0x4000000000000000, %%rax\n\t"
        "1:\n\t"
        /* Restore struct pointer */
        "popq  %%rdi\n\t"
        /* Store output registers back to the struct */
        "movq  %%rax,  0(%%rdi)\n\t"
        "movq  %%rcx,  8(%%rdi)\n\t"
        "movq  %%rdx, 16(%%rdi)\n\t"
        "movq  %%r8,  24(%%rdi)\n\t"
        "movq  %%r9,  32(%%rdi)\n\t"
        "movq  %%r10, 40(%%rdi)\n\t"
        "movq  %%r11, 48(%%rdi)\n\t"
        "movq  %%r12, 56(%%rdi)\n\t"
        "movq  %%r13, 64(%%rdi)\n\t"
        "movq  %%r14, 72(%%rdi)\n\t"
        "movq  %%r15, 80(%%rdi)\n\t"
        /* Restore callee-saved registers */
        "popq  %%r15\n\t"
        "popq  %%r14\n\t"
        "popq  %%r13\n\t"
        "popq  %%r12\n\t"
        "popq  %%rbx\n\t"
        : "+D" (a)
        :
        : "rax", "rcx", "rdx",
          "r8", "r9", "r10", "r11",
          "memory", "cc"
    );

    return args->rax;
}

/* ===========================================================================
 * TDX Hardware Detection
 * ===========================================================================
 */

/**
 * Check CPUID for TDX Module presence.
 *
 * CPUID leaf 0x21 enumerates TDX capabilities. If it returns a valid
 * signature ("IntelTDX    ") the TDX Module is loaded and SEAMCALLs
 * can be issued.
 *
 * @return 0 if TDX is available, -ENOTSUP otherwise
 */
int tdx_check_support(void)
{
    uint32_t eax, ebx, ecx, edx;
    uint32_t max_leaf;

    if (g_tdx_hw_checked)
        return g_tdx_hw_available ? 0 : -ENOTSUP;

    g_tdx_hw_checked = true;
    g_tdx_hw_available = false;

    /* Check max CPUID leaf */
    __asm__ __volatile__ (
        "cpuid"
        : "=a" (max_leaf), "=b" (ebx), "=c" (ecx), "=d" (edx)
        : "a" (0)
    );

    if (max_leaf < 0x21) {
        pr_info("tdx_seamcall: CPUID max leaf 0x%x < 0x21, no TDX\n",
                max_leaf);
        return -ENOTSUP;
    }

    /* CPUID leaf 0x21, subleaf 0: TDX enumeration */
    __asm__ __volatile__ (
        "cpuid"
        : "=a" (eax), "=b" (ebx), "=c" (ecx), "=d" (edx)
        : "a" (0x21), "c" (0)
    );

    /*
     * EBX:EDX:ECX should spell "IntelTDX    " (12 bytes):
     *   EBX = 0x65746E49  "Inte"
     *   EDX = 0x5844546C  "lTDX"
     *   ECX = 0x20202020  "    "
     */
    if (ebx != 0x65746E49 || edx != 0x5844546C || ecx != 0x20202020) {
        pr_info("tdx_seamcall: CPUID 0x21 signature mismatch, no TDX\n");
        return -ENOTSUP;
    }

    g_tdx_hw_available = true;
    pr_info("tdx_seamcall: TDX Module detected via CPUID 0x21\n");
    return 0;
}

/* ===========================================================================
 * TDX Module Information
 * ===========================================================================
 */

/**
 * Query TDX Module version via TDH_SYS_INFO.
 *
 * @param version_out   Output: module version (major << 16 | minor)
 * @return              0 on success, negative on error
 */
int tdx_sys_info(uint32_t *version_out)
{
    seamcall_args_t args;
    uint64_t status;
    int ret;

    ret = tdx_check_support();
    if (ret < 0)
        return ret;

    if (!version_out)
        return -EINVAL;

    memset(&args, 0, sizeof(args));
    args.rax = TDH_SYS_INFO;

    status = tdx_seamcall(&args);
    ret = tdx_status_to_errno(status);
    if (ret < 0) {
        pr_err("tdx_seamcall: TDH_SYS_INFO failed (0x%llx)\n",
               (unsigned long long)status);
        return ret;
    }

    /*
     * TDH_SYS_INFO returns:
     *   RCX = TDX Module version (major.minor.build packed)
     *   RDX = number of TDMRs supported
     *   R8  = memory attributes supported
     */
    *version_out = (uint32_t)args.rcx;

    pr_info("tdx_seamcall: TDX Module version 0x%x\n", *version_out);
    return 0;
}

/* ===========================================================================
 * Trust Domain Creation
 * ===========================================================================
 */

/**
 * Create and initialize a Trust Domain.
 *
 * Issues three SEAMCALLs in sequence:
 *   1. TDH_MNG_CREATE   - create the TD Root (TDR) page
 *   2. TDH_MNG_KEY_CONFIG - configure the TD's encryption key
 *   3. TDH_MNG_INIT     - initialize the TD control structure
 *
 * @param tdr_pa      Physical address of the TDR page (4KB aligned)
 * @param tdcs_pa     Physical address of the TDCS pages (4KB aligned)
 * @param attributes  TD attributes (TDX_ATTR_DEBUG etc.)
 * @return            0 on success, negative on error
 */
int tdx_create_td(uint64_t tdr_pa, uint64_t tdcs_pa, uint64_t attributes)
{
    seamcall_args_t args;
    uint64_t status;
    int ret;

    ret = tdx_check_support();
    if (ret < 0)
        return ret;

    /* Alignment checks: TDR and TDCS must be 4KB page-aligned */
    if ((tdr_pa & 0xFFF) || (tdcs_pa & 0xFFF)) {
        pr_err("tdx_seamcall: TDR/TDCS not 4KB aligned\n");
        return -EINVAL;
    }

    /*
     * Step 1: TDH_MNG_CREATE
     * RCX = TDR physical address
     */
    memset(&args, 0, sizeof(args));
    args.rax = TDH_MNG_CREATE;
    args.rcx = tdr_pa;

    status = tdx_seamcall(&args);
    ret = tdx_status_to_errno(status);
    if (ret < 0) {
        pr_err("tdx_seamcall: TDH_MNG_CREATE failed (0x%llx)\n",
               (unsigned long long)status);
        return ret;
    }

    pr_debug("tdx_seamcall: TDH_MNG_CREATE ok (TDR=0x%llx)\n",
             (unsigned long long)tdr_pa);

    /*
     * Step 2: TDH_MNG_KEY_CONFIG
     * RCX = TDR physical address
     */
    memset(&args, 0, sizeof(args));
    args.rax = TDH_MNG_KEY_CONFIG;
    args.rcx = tdr_pa;

    status = tdx_seamcall(&args);
    ret = tdx_status_to_errno(status);
    if (ret < 0) {
        pr_err("tdx_seamcall: TDH_MNG_KEY_CONFIG failed (0x%llx)\n",
               (unsigned long long)status);
        return ret;
    }

    pr_debug("tdx_seamcall: TDH_MNG_KEY_CONFIG ok\n");

    /*
     * Step 3: TDH_MNG_INIT
     * RCX = TDR physical address
     * RDX = TDCS physical address
     * R8  = TD attributes
     */
    memset(&args, 0, sizeof(args));
    args.rax = TDH_MNG_INIT;
    args.rcx = tdr_pa;
    args.rdx = tdcs_pa;
    args.r8  = attributes;

    status = tdx_seamcall(&args);
    ret = tdx_status_to_errno(status);
    if (ret < 0) {
        pr_err("tdx_seamcall: TDH_MNG_INIT failed (0x%llx)\n",
               (unsigned long long)status);
        return ret;
    }

    pr_info("tdx_seamcall: TD created (TDR=0x%llx, attrs=0x%llx)\n",
            (unsigned long long)tdr_pa, (unsigned long long)attributes);
    return 0;
}

/* ===========================================================================
 * Page Management
 * ===========================================================================
 */

/**
 * Add a memory page to a Trust Domain and extend its measurement.
 *
 * Issues two SEAMCALLs:
 *   1. TDH_MEM_PAGE_ADD  - map the page into the TD's secure EPT
 *   2. TDH_MR_EXTEND     - extend MR.TD with the page contents
 *
 * @param tdr_pa      TDR physical address of the target TD
 * @param gpa         Guest physical address for the page
 * @param hpa         Host physical address of the destination page (in TD)
 * @param source_pa   Host physical address of the source data page
 * @return            0 on success, negative on error
 */
int tdx_add_page(uint64_t tdr_pa, uint64_t gpa, uint64_t hpa,
                 uint64_t source_pa)
{
    seamcall_args_t args;
    uint64_t status;
    int ret;

    ret = tdx_check_support();
    if (ret < 0)
        return ret;

    /* All addresses must be 4KB aligned */
    if ((tdr_pa & 0xFFF) || (gpa & 0xFFF) ||
        (hpa & 0xFFF) || (source_pa & 0xFFF)) {
        pr_err("tdx_seamcall: page addresses not 4KB aligned\n");
        return -EINVAL;
    }

    /*
     * Step 1: TDH_MEM_PAGE_ADD
     * RCX = target page HPA (GPA encoded in bits 51:12 with level)
     * RDX = TDR physical address
     * R8  = source page physical address
     */
    memset(&args, 0, sizeof(args));
    args.rax = TDH_MEM_PAGE_ADD;
    args.rcx = hpa | (gpa >> 12);   /* GPA encoded in upper bits */
    args.rdx = tdr_pa;
    args.r8  = source_pa;

    status = tdx_seamcall(&args);
    ret = tdx_status_to_errno(status);
    if (ret < 0) {
        pr_err("tdx_seamcall: TDH_MEM_PAGE_ADD failed at GPA=0x%llx "
               "(0x%llx)\n", (unsigned long long)gpa,
               (unsigned long long)status);
        return ret;
    }

    /*
     * Step 2: TDH_MR_EXTEND
     * RCX = GPA of the page to measure
     * RDX = TDR physical address
     *
     * TDH_MR_EXTEND measures 256-byte chunks. For a full 4KB page we
     * call it 16 times (4096 / 256 = 16). Each invocation extends
     * MR.TD with the next chunk at GPA + offset.
     */
    {
        uint32_t chunk;

        for (chunk = 0; chunk < 16; chunk++) {
            memset(&args, 0, sizeof(args));
            args.rax = TDH_MR_EXTEND;
            args.rcx = gpa + (chunk * 256);
            args.rdx = tdr_pa;

            status = tdx_seamcall(&args);
            ret = tdx_status_to_errno(status);
            if (ret < 0) {
                pr_err("tdx_seamcall: TDH_MR_EXTEND chunk %u failed "
                       "at GPA=0x%llx (0x%llx)\n", chunk,
                       (unsigned long long)(gpa + chunk * 256),
                       (unsigned long long)status);
                return ret;
            }
        }
    }

    pr_debug("tdx_seamcall: page added GPA=0x%llx -> HPA=0x%llx\n",
             (unsigned long long)gpa, (unsigned long long)hpa);
    return 0;
}

/* ===========================================================================
 * Measurement Finalization
 * ===========================================================================
 */

/**
 * Finalize TD measurement via TDH_MR_FINALIZE.
 *
 * After this call no more pages can be added and MR.TD is locked.
 * The TD transitions to the runnable state.
 *
 * @param tdr_pa    TDR physical address
 * @return          0 on success, negative on error
 */
int tdx_finalize_td(uint64_t tdr_pa)
{
    seamcall_args_t args;
    uint64_t status;
    int ret;

    ret = tdx_check_support();
    if (ret < 0)
        return ret;

    if (tdr_pa & 0xFFF)
        return -EINVAL;

    memset(&args, 0, sizeof(args));
    args.rax = TDH_MR_FINALIZE;
    args.rcx = tdr_pa;

    status = tdx_seamcall(&args);
    ret = tdx_status_to_errno(status);
    if (ret < 0) {
        pr_err("tdx_seamcall: TDH_MR_FINALIZE failed (0x%llx)\n",
               (unsigned long long)status);
        return ret;
    }

    pr_info("tdx_seamcall: TD measurement finalized (TDR=0x%llx)\n",
            (unsigned long long)tdr_pa);
    return 0;
}

/* ===========================================================================
 * TD Entry / Exit
 * ===========================================================================
 */

/**
 * Enter a TD vCPU via TDH_VP_ENTER.
 *
 * This is the main TD execution loop entry point. The SEAMCALL transfers
 * control to the TD guest; it returns when the guest performs a TD exit
 * (e.g., TDCALL, interrupt, or exception).
 *
 * @param tdvps_pa   Physical address of the TD VCPU State (TDVPS)
 * @param exit_info  Output: register state at TD exit (caller must inspect
 *                   exit_info->rcx for the exit reason)
 * @return           0 on success (TD exited normally), negative on error
 */
int tdx_enter_td(uint64_t tdvps_pa, seamcall_args_t *exit_info)
{
    seamcall_args_t args;
    uint64_t status;
    int ret;

    ret = tdx_check_support();
    if (ret < 0)
        return ret;

    if (!exit_info)
        return -EINVAL;

    if (tdvps_pa & 0xFFF)
        return -EINVAL;

    memset(&args, 0, sizeof(args));
    args.rax = TDH_VP_ENTER;
    args.rcx = tdvps_pa;

    status = tdx_seamcall(&args);

    /* Copy the full register state back for the caller to inspect */
    memcpy(exit_info, &args, sizeof(seamcall_args_t));

    ret = tdx_status_to_errno(status);
    if (ret < 0) {
        pr_debug("tdx_seamcall: TDH_VP_ENTER returned 0x%llx\n",
                 (unsigned long long)status);
        return ret;
    }

    return 0;
}

/* ===========================================================================
 * Trust Domain Destruction
 * ===========================================================================
 */

/**
 * Destroy a Trust Domain by reclaiming its resources.
 *
 * Issues two SEAMCALLs:
 *   1. TDH_PHYMEM_PAGE_RECLAIM - reclaim the TDR page
 *   2. TDH_MNG_KEY_RECLAIMID   - release the TD's KeyID
 *
 * The caller must have already removed all TD memory pages (via
 * TDH_MEM_PAGE_REMOVE) and torn down vCPUs before calling this.
 *
 * @param tdr_pa    TDR physical address
 * @return          0 on success, negative on error
 */
int tdx_destroy_td(uint64_t tdr_pa)
{
    seamcall_args_t args;
    uint64_t status;
    int ret;

    ret = tdx_check_support();
    if (ret < 0)
        return ret;

    if (tdr_pa & 0xFFF)
        return -EINVAL;

    /*
     * Step 1: TDH_PHYMEM_PAGE_RECLAIM
     * RCX = physical address of the page to reclaim (TDR page)
     */
    memset(&args, 0, sizeof(args));
    args.rax = TDH_PHYMEM_PAGE_RECLAIM;
    args.rcx = tdr_pa;

    status = tdx_seamcall(&args);
    ret = tdx_status_to_errno(status);
    if (ret < 0) {
        pr_err("tdx_seamcall: TDH_PHYMEM_PAGE_RECLAIM failed (0x%llx)\n",
               (unsigned long long)status);
        return ret;
    }

    pr_debug("tdx_seamcall: TDR page reclaimed (0x%llx)\n",
             (unsigned long long)tdr_pa);

    /*
     * Step 2: TDH_MNG_KEY_RECLAIMID
     * RCX = TDR physical address (identifies the TD whose KeyID to free)
     */
    memset(&args, 0, sizeof(args));
    args.rax = TDH_MNG_KEY_RECLAIMID;
    args.rcx = tdr_pa;

    status = tdx_seamcall(&args);
    ret = tdx_status_to_errno(status);
    if (ret < 0) {
        pr_err("tdx_seamcall: TDH_MNG_KEY_RECLAIMID failed (0x%llx)\n",
               (unsigned long long)status);
        return ret;
    }

    pr_info("tdx_seamcall: TD destroyed (TDR=0x%llx)\n",
            (unsigned long long)tdr_pa);
    return 0;
}
