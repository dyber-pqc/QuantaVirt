/*
 * SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT
 *
 * ML-DSA (FIPS 204): all three parameter sets of the vendored mldsa-native
 * (third_party/pqca/mldsa-native, see third_party/pqca/VENDOR.md), built as
 * one translation unit. Only the qv_mldsa{44,65,87}_* functions are
 * exported; pqc/algorithms/mldsa/mldsa_api.c puts QuantaVirt's API on top.
 *
 * Include path: third_party/pqca/mldsa-native/mldsa
 */

#define MLD_CONFIG_FILE "qv_mldsa_config.h"

#define MLD_CONFIG_MULTILEVEL_WITH_SHARED
#define MLD_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS
#define MLD_CONFIG_PARAMETER_SET 44
#include "mldsa_native.c"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_CONFIG_MULTILEVEL_WITH_SHARED

#define MLD_CONFIG_MULTILEVEL_NO_SHARED
#define MLD_CONFIG_PARAMETER_SET 65
#include "mldsa_native.c"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS

#define MLD_CONFIG_PARAMETER_SET 87
#include "mldsa_native.c"
#undef MLD_CONFIG_PARAMETER_SET
