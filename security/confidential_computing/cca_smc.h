/* ===========================================================================
 * QuantaVirt Hypervisor - ARM CCA SMC Interface
 * File: security/confidential_computing/cca_smc.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Low-level SMC (Secure Monitor Call) wrappers for the ARM CCA Realm
 * Management Interface (RMI). These functions issue SMC #0 instructions
 * on AArch64 to communicate with the Realm Management Monitor (RMM).
 * On non-AArch64 builds, all functions return -ENOTSUP.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_SECURITY_CONFIDENTIAL_COMPUTING_CCA_SMC_H
#define QUANTAVIRT_SECURITY_CONFIDENTIAL_COMPUTING_CCA_SMC_H

#include <quantavirt/types.h>

/* ===========================================================================
 * RMI Function IDs (ARM DEN0137 RMM Specification)
 * ===========================================================================
 */

#define RMI_VERSION             0xC4000150
#define RMI_GRANULE_DELEGATE    0xC4000151
#define RMI_GRANULE_UNDELEGATE  0xC4000152
#define RMI_REALM_CREATE        0xC4000158
#define RMI_REALM_DESTROY       0xC4000159
#define RMI_REALM_ACTIVATE      0xC400015B
#define RMI_REC_CREATE          0xC400015A
#define RMI_DATA_CREATE         0xC400015D
#define RMI_REC_ENTER           0xC4000160

/* ===========================================================================
 * RMI Return Codes
 * ===========================================================================
 */

#define RMI_SUCCESS             0
#define RMI_ERROR_INPUT         1
#define RMI_ERROR_REALM         2
#define RMI_ERROR_REC           3
#define RMI_ERROR_RTT           4
#define RMI_ERROR_IN_USE        5
#define RMI_ERROR_COUNT         6   /* Number of RMI error codes */

/* ===========================================================================
 * SMC Result
 * ===========================================================================
 */

typedef struct {
    uint64_t    x0;     /* Return code / function result */
    uint64_t    x1;     /* Output register 1 */
    uint64_t    x2;     /* Output register 2 */
    uint64_t    x3;     /* Output register 3 */
} cca_smc_result_t;

/* ===========================================================================
 * Function Declarations
 * ===========================================================================
 */

/** Issue a raw SMC call with up to 8 arguments, returns 4 result registers */
cca_smc_result_t cca_smc_call(uint64_t fid, uint64_t x1, uint64_t x2,
                               uint64_t x3, uint64_t x4, uint64_t x5,
                               uint64_t x6, uint64_t x7);

/** Query RMI version from the RMM; returns version or -ENOTSUP */
int cca_smc_rmi_version(uint32_t *major, uint32_t *minor);

/** Delegate a granule (PA) from NS to Realm world */
int cca_smc_granule_delegate(uint64_t pa);

/** Undelegate a granule (PA) from Realm back to NS world */
int cca_smc_granule_undelegate(uint64_t pa);

/** Create a realm; rd = realm descriptor granule PA */
int cca_smc_realm_create(uint64_t rd, uint64_t params_pa);

/** Activate a realm so RECs can be entered */
int cca_smc_realm_activate(uint64_t rd);

/** Destroy a realm and release its descriptor granule */
int cca_smc_realm_destroy(uint64_t rd);

/** Create a REC (Realm Execution Context) for a realm */
int cca_smc_rec_create(uint64_t rec_pa, uint64_t rd, uint64_t params_pa);

/** Enter a REC to run realm code; returns on realm exit */
int cca_smc_rec_enter(uint64_t rec_pa, uint64_t run_pa);

/** Create a data page in a realm at the given IPA */
int cca_smc_data_create(uint64_t data_pa, uint64_t rd, uint64_t ipa,
                         uint64_t src_pa);

#endif /* QUANTAVIRT_SECURITY_CONFIDENTIAL_COMPUTING_CCA_SMC_H */
