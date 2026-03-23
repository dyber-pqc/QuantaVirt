/* ===========================================================================
 * QuantaVirt Hypervisor - UEFI Firmware Loader (OVMF)
 * File: devices/firmware/uefi_loader.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Loads OVMF (Open Virtual Machine Firmware) for UEFI guest boot.
 *
 * Memory layout after loading:
 *   0xFFC00000 - 0xFFC3FFFF  OVMF variable store (256KB pflash unit 0)
 *   0xFFE00000 - 0xFFFFFFFF  OVMF firmware code  (2MB   pflash unit 1)
 *
 * The OVMF code image is mapped read-only as pflash unit 1.
 * The variable store is read-write pflash unit 0 and persists across reboots.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_UEFI_LOADER_H
#define QUANTAVIRT_UEFI_LOADER_H

#include <stddef.h>
#include <stdint.h>

/* ---------------------------------------------------------------------------
 * OVMF Memory Map Constants
 * ---------------------------------------------------------------------------
 */
#define OVMF_CODE_ADDR      0xFFE00000ULL  /* 2MB below 4GB boundary  */
#define OVMF_CODE_SIZE      0x00200000ULL  /* 2MB firmware code image */
#define OVMF_VARS_ADDR      0xFFC00000ULL  /* Below code region       */
#define OVMF_VARS_SIZE      0x00040000ULL  /* 256KB variable store    */

/* UEFI variable store header magic (EFI_FIRMWARE_VOLUME_HEADER) */
#define EFI_FVH_SIGNATURE   0x4856465FULL  /* "_FVH" */

/* x86 reset vector — UEFI SEC entry point */
#define UEFI_RESET_VECTOR   0xFFFFFFF0ULL

/* Forward declarations */
struct vm;

/**
 * uefi_load_ovmf - Load OVMF firmware code image into guest memory
 * @vm:            Pointer to the VM instance
 * @firmware_path: Path to the OVMF_CODE.fd file
 *
 * Reads the OVMF code image, validates its size (~2MB), and copies it
 * into guest physical memory at OVMF_CODE_ADDR.  Sets guest RIP to the
 * reset vector (0xFFFFFFF0).
 *
 * Returns: 0 on success, negative errno on failure
 */
int uefi_load_ovmf(struct vm *vm, const char *firmware_path);

/**
 * uefi_create_varstore - Create a blank UEFI variable store file
 * @path: Filesystem path for the new varstore file
 * @size: Size in bytes (use OVMF_VARS_SIZE for default)
 *
 * Creates a file filled with 0xFF (erased flash state) and writes
 * a minimal EFI_FIRMWARE_VOLUME_HEADER at offset 0.
 *
 * Returns: 0 on success, negative errno on failure
 */
int uefi_create_varstore(const char *path, size_t size);

/**
 * uefi_load_varstore - Map an existing variable store into guest memory
 * @vm:   Pointer to the VM instance
 * @path: Path to the OVMF_VARS.fd file
 *
 * Opens and memory-maps the varstore file, then maps it into the guest
 * physical address space at OVMF_VARS_ADDR.
 *
 * Returns: 0 on success, negative errno on failure
 */
int uefi_load_varstore(struct vm *vm, const char *path);

/**
 * uefi_save_varstore - Flush dirty variable store pages back to file
 * @vm:   Pointer to the VM instance
 * @path: Path to the varstore file to write
 *
 * Called on VM shutdown to persist UEFI variable changes.
 *
 * Returns: 0 on success, negative errno on failure
 */
int uefi_save_varstore(struct vm *vm, const char *path);

#endif /* QUANTAVIRT_UEFI_LOADER_H */
