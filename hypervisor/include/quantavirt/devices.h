/* ===========================================================================
 * QuantaVirt Hypervisor - Device Subsystem Interface
 * File: hypervisor/include/quantavirt/devices.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Top-level initialization interface for the emulated device subsystem
 * including PCI, VirtIO, and platform device support.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_DEVICES_H
#define QUANTAVIRT_DEVICES_H

#include <quantavirt/types.h>

/* ===========================================================================
 * Function Declarations
 * ===========================================================================
 */

/**
 * device_subsystem_init - Initialize the device emulation subsystem
 *
 * Brings up PCI bus emulation, VirtIO backends, and platform devices.
 * Returns 0 on success, negative errno on failure.
 */
int device_subsystem_init(void);

#endif /* QUANTAVIRT_DEVICES_H */
