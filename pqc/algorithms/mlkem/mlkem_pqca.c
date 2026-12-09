/*
 * SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT
 *
 * ML-KEM (FIPS 203): all three parameter sets of the vendored mlkem-native
 * (third_party/pqca/mlkem-native, see third_party/pqca/VENDOR.md), built as
 * one translation unit. Only the qv_mlkem{512,768,1024}_* functions are
 * exported; pqc/algorithms/mlkem/mlkem_api.c puts QuantaVirt's API on top.
 *
 * Include path: third_party/pqca/mlkem-native/mlkem
 */

#define MLK_CONFIG_FILE "qv_mlkem_config.h"

/* Level-independent code (FIPS 202, NTT, ...) is built with the first level. */
#define MLK_CONFIG_MULTILEVEL_WITH_SHARED
#define MLK_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS
#define MLK_CONFIG_PARAMETER_SET 512
#include "mlkem_native.c"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_CONFIG_MULTILEVEL_WITH_SHARED

#define MLK_CONFIG_MULTILEVEL_NO_SHARED
#define MLK_CONFIG_PARAMETER_SET 768
#include "mlkem_native.c"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS

#define MLK_CONFIG_PARAMETER_SET 1024
#include "mlkem_native.c"
#undef MLK_CONFIG_PARAMETER_SET
