/* ===========================================================================
 * QuantaVirt Hypervisor - ARM CCA SMC Interface Implementation
 * File: security/confidential_computing/cca_smc.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Low-level SMC (Secure Monitor Call) wrappers for the ARM CCA Realm
 * Management Interface (RMI). Issues SMC #0 instructions on AArch64 to
 * communicate with the Realm Management Monitor (RMM).
 *
 * On x86_64 builds all functions return -ENOTSUP since SMC is ARM-only.
 *
 * Reference: ARM DEN0137 - Realm Management Monitor Specification
 * Reference: ARM DEN0077A - SMC Calling Convention
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/log.h>
#include "cca_smc.h"

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define CCA_SMC_TAG             "cca_smc"

/* RMI version encoding */
#define RMI_VERSION_MAJOR_SHIFT 16
#define RMI_VERSION_MAJOR_MASK  0x7FFF0000
#define RMI_VERSION_MINOR_MASK  0x0000FFFF

/* ===========================================================================
 * Low-Level SMC Wrapper
 * ===========================================================================
 */

#ifdef __aarch64__

/**
 * cca_smc_call - Issue an SMC #0 instruction with up to 8 arguments
 *
 * ARM SMC calling convention (SMCCC v1.2+):
 *   - X0: function ID
 *   - X1-X7: arguments
 *   - X0-X3: return values
 *
 * @param fid   SMC function identifier
 * @param x1-x7 SMC arguments
 * @return      Result with X0-X3 output registers
 */
cca_smc_result_t cca_smc_call(uint64_t fid, uint64_t x1, uint64_t x2,
                               uint64_t x3, uint64_t x4, uint64_t x5,
                               uint64_t x6, uint64_t x7)
{
    cca_smc_result_t result;

    register uint64_t r0 __asm__("x0") = fid;
    register uint64_t r1 __asm__("x1") = x1;
    register uint64_t r2 __asm__("x2") = x2;
    register uint64_t r3 __asm__("x3") = x3;
    register uint64_t r4 __asm__("x4") = x4;
    register uint64_t r5 __asm__("x5") = x5;
    register uint64_t r6 __asm__("x6") = x6;
    register uint64_t r7 __asm__("x7") = x7;

    __asm__ __volatile__(
        "smc #0\n"
        : "+r"(r0), "+r"(r1), "+r"(r2), "+r"(r3)
        : "r"(r4), "r"(r5), "r"(r6), "r"(r7)
        : "memory"
    );

    result.x0 = r0;
    result.x1 = r1;
    result.x2 = r2;
    result.x3 = r3;

    return result;
}

#else /* !__aarch64__ */

/**
 * cca_smc_call - Stub for non-AArch64 builds
 *
 * SMC instructions are ARM-only. Returns an error result on x86_64.
 */
cca_smc_result_t cca_smc_call(uint64_t fid, uint64_t x1, uint64_t x2,
                               uint64_t x3, uint64_t x4, uint64_t x5,
                               uint64_t x6, uint64_t x7)
{
    cca_smc_result_t result;

    (void)fid;
    (void)x1;
    (void)x2;
    (void)x3;
    (void)x4;
    (void)x5;
    (void)x6;
    (void)x7;

    result.x0 = (uint64_t)(-ENOTSUP);
    result.x1 = 0;
    result.x2 = 0;
    result.x3 = 0;

    return result;
}

#endif /* __aarch64__ */

/* ===========================================================================
 * RMI Return Code Translation
 * ===========================================================================
 */

/**
 * cca_smc_rmi_to_errno - Convert RMI return code to errno
 *
 * @param rmi_rc    RMI return code from X0
 * @return          0 on success, negative errno on error
 */
static int cca_smc_rmi_to_errno(uint64_t rmi_rc)
{
    switch (rmi_rc) {
    case RMI_SUCCESS:
        return 0;
    case RMI_ERROR_INPUT:
        return -EINVAL;
    case RMI_ERROR_REALM:
        return -ENOENT;
    case RMI_ERROR_REC:
        return -ENOENT;
    case RMI_ERROR_RTT:
        return -EFAULT;
    case RMI_ERROR_IN_USE:
        return -EBUSY;
    default:
        return -EIO;
    }
}

/* ===========================================================================
 * RMI Version Query
 * ===========================================================================
 */

/**
 * cca_smc_rmi_version - Query RMI version from the Realm Management Monitor
 *
 * Calls RMI_VERSION (0xC4000150). On success, X0 contains the lower
 * supported version and X1 contains the higher supported version.
 *
 * @param major     Output: RMI major version
 * @param minor     Output: RMI minor version
 * @return          0 on success, -ENOTSUP if RMM is absent
 */
int cca_smc_rmi_version(uint32_t *major, uint32_t *minor)
{
    cca_smc_result_t res;

    if (!major || !minor)
        return -EINVAL;

#ifndef __aarch64__
    pr_warn("%s: SMC not available on this architecture\n", CCA_SMC_TAG);
    return -ENOTSUP;
#endif

    res = cca_smc_call(RMI_VERSION, 0, 0, 0, 0, 0, 0, 0);

    /*
     * RMI_VERSION returns the lower supported version in X0.
     * If X0 == (uint64_t)-ENOTSUP, the stub returned (non-ARM).
     * A real RMM returns version encoding in X0.
     */
    if (res.x0 == (uint64_t)(-ENOTSUP))
        return -ENOTSUP;

    *major = (uint32_t)((res.x0 & RMI_VERSION_MAJOR_MASK) >>
                         RMI_VERSION_MAJOR_SHIFT);
    *minor = (uint32_t)(res.x0 & RMI_VERSION_MINOR_MASK);

    pr_info("%s: RMI version %u.%u\n", CCA_SMC_TAG, *major, *minor);
    return 0;
}

/* ===========================================================================
 * Granule Delegation
 * ===========================================================================
 */

/**
 * cca_smc_granule_delegate - Delegate a physical granule to Realm world
 *
 * Transitions the granule from Non-Secure to Realm PAS via a GPT update.
 * The granule must be 4K-aligned and in NS state.
 *
 * @param pa    Physical address of the 4K granule
 * @return      0 on success, negative errno on error
 */
int cca_smc_granule_delegate(uint64_t pa)
{
    cca_smc_result_t res;

#ifndef __aarch64__
    (void)pa;
    return -ENOTSUP;
#endif

    res = cca_smc_call(RMI_GRANULE_DELEGATE, pa, 0, 0, 0, 0, 0, 0);
    if (res.x0 == (uint64_t)(-ENOTSUP))
        return -ENOTSUP;

    return cca_smc_rmi_to_errno(res.x0);
}

/**
 * cca_smc_granule_undelegate - Return a granule from Realm to Non-Secure
 *
 * Transitions the granule from Realm PAS back to Non-Secure. The granule
 * must not be in use by any realm.
 *
 * @param pa    Physical address of the 4K granule
 * @return      0 on success, negative errno on error
 */
int cca_smc_granule_undelegate(uint64_t pa)
{
    cca_smc_result_t res;

#ifndef __aarch64__
    (void)pa;
    return -ENOTSUP;
#endif

    res = cca_smc_call(RMI_GRANULE_UNDELEGATE, pa, 0, 0, 0, 0, 0, 0);
    if (res.x0 == (uint64_t)(-ENOTSUP))
        return -ENOTSUP;

    return cca_smc_rmi_to_errno(res.x0);
}

/* ===========================================================================
 * Realm Lifecycle
 * ===========================================================================
 */

/**
 * cca_smc_realm_create - Create a realm via RMI
 *
 * The caller must have previously delegated the realm descriptor granule
 * and the params granule.
 *
 * @param rd            Physical address of the realm descriptor granule
 * @param params_pa     Physical address of the realm creation params
 * @return              0 on success, negative errno on error
 */
int cca_smc_realm_create(uint64_t rd, uint64_t params_pa)
{
    cca_smc_result_t res;

#ifndef __aarch64__
    (void)rd;
    (void)params_pa;
    return -ENOTSUP;
#endif

    res = cca_smc_call(RMI_REALM_CREATE, rd, params_pa, 0, 0, 0, 0, 0);
    if (res.x0 == (uint64_t)(-ENOTSUP))
        return -ENOTSUP;

    return cca_smc_rmi_to_errno(res.x0);
}

/**
 * cca_smc_realm_activate - Activate a realm so its RECs can be entered
 *
 * After activation, no more data pages can be added. The realm's RIM
 * is finalized.
 *
 * @param rd    Physical address of the realm descriptor granule
 * @return      0 on success, negative errno on error
 */
int cca_smc_realm_activate(uint64_t rd)
{
    cca_smc_result_t res;

#ifndef __aarch64__
    (void)rd;
    return -ENOTSUP;
#endif

    res = cca_smc_call(RMI_REALM_ACTIVATE, rd, 0, 0, 0, 0, 0, 0);
    if (res.x0 == (uint64_t)(-ENOTSUP))
        return -ENOTSUP;

    return cca_smc_rmi_to_errno(res.x0);
}

/**
 * cca_smc_realm_destroy - Destroy a realm and release resources
 *
 * All RECs must be destroyed and all data pages removed before calling
 * this function.
 *
 * @param rd    Physical address of the realm descriptor granule
 * @return      0 on success, negative errno on error
 */
int cca_smc_realm_destroy(uint64_t rd)
{
    cca_smc_result_t res;

#ifndef __aarch64__
    (void)rd;
    return -ENOTSUP;
#endif

    res = cca_smc_call(RMI_REALM_DESTROY, rd, 0, 0, 0, 0, 0, 0);
    if (res.x0 == (uint64_t)(-ENOTSUP))
        return -ENOTSUP;

    return cca_smc_rmi_to_errno(res.x0);
}

/* ===========================================================================
 * Realm Execution Context (REC) Management
 * ===========================================================================
 */

/**
 * cca_smc_rec_create - Create a Realm Execution Context (vCPU)
 *
 * @param rec_pa        Physical address of the delegated REC granule
 * @param rd            Physical address of the realm descriptor
 * @param params_pa     Physical address of the REC creation params
 * @return              0 on success, negative errno on error
 */
int cca_smc_rec_create(uint64_t rec_pa, uint64_t rd, uint64_t params_pa)
{
    cca_smc_result_t res;

#ifndef __aarch64__
    (void)rec_pa;
    (void)rd;
    (void)params_pa;
    return -ENOTSUP;
#endif

    res = cca_smc_call(RMI_REC_CREATE, rec_pa, rd, params_pa, 0, 0, 0, 0);
    if (res.x0 == (uint64_t)(-ENOTSUP))
        return -ENOTSUP;

    return cca_smc_rmi_to_errno(res.x0);
}

/**
 * cca_smc_rec_enter - Enter a REC to execute realm code
 *
 * The call blocks until the realm exits (e.g., MMIO, interrupt, WFI).
 * The run structure is updated with exit reason and output values.
 *
 * @param rec_pa    Physical address of the REC granule
 * @param run_pa    Physical address of the REC run structure
 * @return          0 on success, negative errno on error
 */
int cca_smc_rec_enter(uint64_t rec_pa, uint64_t run_pa)
{
    cca_smc_result_t res;

#ifndef __aarch64__
    (void)rec_pa;
    (void)run_pa;
    return -ENOTSUP;
#endif

    res = cca_smc_call(RMI_REC_ENTER, rec_pa, run_pa, 0, 0, 0, 0, 0);
    if (res.x0 == (uint64_t)(-ENOTSUP))
        return -ENOTSUP;

    return cca_smc_rmi_to_errno(res.x0);
}

/* ===========================================================================
 * Data Page Management
 * ===========================================================================
 */

/**
 * cca_smc_data_create - Add a data page to a realm
 *
 * Copies content from a source granule into a realm-protected IPA.
 * The data granule and source granule must be delegated and aligned.
 * This call extends the realm's RIM measurement.
 *
 * @param data_pa   Physical address of the delegated data granule
 * @param rd        Physical address of the realm descriptor
 * @param ipa       Intermediate Physical Address within the realm
 * @param src_pa    Physical address of the source data
 * @return          0 on success, negative errno on error
 */
int cca_smc_data_create(uint64_t data_pa, uint64_t rd, uint64_t ipa,
                         uint64_t src_pa)
{
    cca_smc_result_t res;

#ifndef __aarch64__
    (void)data_pa;
    (void)rd;
    (void)ipa;
    (void)src_pa;
    return -ENOTSUP;
#endif

    res = cca_smc_call(RMI_DATA_CREATE, data_pa, rd, ipa, src_pa, 0, 0, 0);
    if (res.x0 == (uint64_t)(-ENOTSUP))
        return -ENOTSUP;

    return cca_smc_rmi_to_errno(res.x0);
}
