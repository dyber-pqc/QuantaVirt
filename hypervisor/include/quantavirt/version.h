/* ===========================================================================
 * QuantaVirt Hypervisor - Version Information
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 */

#ifndef QUANTAVIRT_VERSION_H
#define QUANTAVIRT_VERSION_H

#define QUANTAVIRT_VERSION_MAJOR    0
#define QUANTAVIRT_VERSION_MINOR    1
#define QUANTAVIRT_VERSION_PATCH    0

#define QUANTAVIRT_VERSION          "0.1.0"
#define QUANTAVIRT_VERSION_STRING   "QuantaVirt " QUANTAVIRT_VERSION

#define QUANTAVIRT_VERSION_CODE(major, minor, patch) \
    (((major) << 16) | ((minor) << 8) | (patch))

#define QUANTAVIRT_VERSION_NUM \
    QUANTAVIRT_VERSION_CODE(QUANTAVIRT_VERSION_MAJOR, \
                            QUANTAVIRT_VERSION_MINOR, \
                            QUANTAVIRT_VERSION_PATCH)

#define QUANTAVIRT_CODENAME        "Lattice"
#define QUANTAVIRT_COPYRIGHT       "Copyright (c) 2024 Dyber, Inc."
#define QUANTAVIRT_LICENSE         "Apache-2.0 OR GPL-2.0"

/* Banner printed at boot */
#define QUANTAVIRT_BANNER \
    "QuantaVirt Hypervisor v" QUANTAVIRT_VERSION \
    " (" QUANTAVIRT_CODENAME ")\n" \
    QUANTAVIRT_COPYRIGHT "\n"

#endif /* QUANTAVIRT_VERSION_H */
