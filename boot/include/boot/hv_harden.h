/* ===========================================================================
 * QuantaVirt - Hypervisor memory hardening (NX, W^X, WP, SMEP, SMAP)
 * File: boot/include/boot/hv_harden.h
 * Copyright (c) 2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 */

#ifndef QUANTAVIRT_BOOT_HV_HARDEN_H
#define QUANTAVIRT_BOOT_HV_HARDEN_H

#include <boot/types.h>

/* Rewrites the boot identity map (entry.asm) so that only kernel code is
 * executable and kernel code/read-only data are not writable, sets
 * EFER.NXE and CR0.WP, and turns on CR4.SMEP/SMAP when the CPU has them.
 * Call on the BSP once, after the early IDT and before VMX/SVM setup (the
 * host CR0/CR4/EFER captured for VM exits must include these bits).
 * Returns 0 on success, -1 if the layout check failed and nothing was
 * changed. */
int hv_harden_memory(void);

/* Per-CPU part (EFER.NXE, CR0.WP, CR4.SMEP/SMAP) for APs, which share the
 * BSP's page tables. Does nothing before hv_harden_memory() succeeded. */
void hv_harden_cpu(void);

#endif /* QUANTAVIRT_BOOT_HV_HARDEN_H */
