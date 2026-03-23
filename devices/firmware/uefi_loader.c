/* ===========================================================================
 * QuantaVirt Hypervisor - UEFI Firmware Loader (OVMF)
 * File: devices/firmware/uefi_loader.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Loads OVMF (Open Virtual Machine Firmware) into guest physical memory
 * for UEFI boot.  Supports both the firmware code image (read-only) and
 * the persistent variable store (read-write).
 *
 * Typical OVMF layout:
 *   pflash unit 1 — OVMF_CODE.fd  (2 MB at 0xFFE00000)
 *   pflash unit 0 — OVMF_VARS.fd  (256 KB at 0xFFC00000)
 *
 * The variable store is backed by a host file so that UEFI variables
 * (boot order, Secure Boot keys, etc.) persist across VM reboots.
 * ===========================================================================
 */

#include "uefi_loader.h"
#include "pflash.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

#include <quantavirt/vm.h>
#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/debug.h>

/* ---------------------------------------------------------------------------
 * Internal: EFI Firmware Volume Header (minimal, for varstore creation)
 * ---------------------------------------------------------------------------
 */
#define EFI_FV_HEADER_SIZE      56
#define EFI_FV_BLOCK_MAP_ENTRY  8   /* uint32_t num_blocks + uint32_t length */

/* GUID: EFI_FIRMWARE_FILE_SYSTEM2_GUID */
static const uint8_t uefi_ffs2_guid[16] = {
    0x78, 0xE5, 0x8C, 0x8C, 0x3D, 0x8A, 0x1C, 0x4F,
    0x99, 0x35, 0x89, 0x61, 0x85, 0xC3, 0x2D, 0xD3
};

/* GUID: EFI_SYSTEM_NV_DATA_FV_GUID */
static const uint8_t uefi_nvdata_guid[16] = {
    0x8D, 0x2B, 0xF1, 0xFF, 0x96, 0x76, 0x8B, 0x4C,
    0xA9, 0x85, 0x27, 0x47, 0x07, 0x5B, 0x4F, 0x50
};

/* ---------------------------------------------------------------------------
 * uefi_checksum16 — Compute 16-bit checksum over a buffer
 * ---------------------------------------------------------------------------
 */
static uint16_t uefi_checksum16(const void *buf, size_t len)
{
    const uint16_t *p = (const uint16_t *)buf;
    uint16_t sum = 0;
    size_t i;

    for (i = 0; i < len / 2; i++) {
        sum = (uint16_t)(sum + p[i]);
    }
    return (uint16_t)(0x10000 - sum);
}

/* ===========================================================================
 * uefi_load_ovmf — Load OVMF code image into guest memory
 * ===========================================================================
 */
int uefi_load_ovmf(struct vm *vm, const char *firmware_path)
{
    FILE *fp;
    long file_size;
    uint8_t *code_buf = NULL;
    void *guest_ptr;
    int ret;

    if (!vm || !firmware_path) {
        return -EINVAL;
    }

    /* Open OVMF code image */
    fp = fopen(firmware_path, "rb");
    if (!fp) {
        printf("[UEFI] Failed to open firmware: %s\n", firmware_path);
        return -ENOENT;
    }

    /* Determine file size */
    fseek(fp, 0, SEEK_END);
    file_size = ftell(fp);
    fseek(fp, 0, SEEK_SET);

    if (file_size <= 0) {
        printf("[UEFI] Invalid firmware file (empty)\n");
        fclose(fp);
        return -EINVAL;
    }

    /* OVMF code image should be approximately 2MB */
    if ((size_t)file_size > OVMF_CODE_SIZE) {
        printf("[UEFI] Firmware too large: %ld bytes (max %llu)\n",
               file_size, (unsigned long long)OVMF_CODE_SIZE);
        fclose(fp);
        return -EFBIG;
    }

    /* Allocate temporary buffer */
    code_buf = (uint8_t *)malloc((size_t)file_size);
    if (!code_buf) {
        fclose(fp);
        return -ENOMEM;
    }

    /* Read firmware image */
    if (fread(code_buf, 1, (size_t)file_size, fp) != (size_t)file_size) {
        printf("[UEFI] Failed to read firmware image\n");
        free(code_buf);
        fclose(fp);
        return -EIO;
    }
    fclose(fp);

    /* Add memory region for OVMF code (read + execute) */
    ret = vm_add_memory_region(vm, OVMF_CODE_ADDR, OVMF_CODE_SIZE,
                               MEM_PERM_READ | MEM_PERM_EXEC);
    if (ret < 0) {
        printf("[UEFI] Failed to add code memory region: %d\n", ret);
        free(code_buf);
        return ret;
    }

    /* Translate GPA to HVA and copy firmware */
    guest_ptr = vm_gpa_to_hva(vm, OVMF_CODE_ADDR);
    if (!guest_ptr) {
        printf("[UEFI] Cannot translate OVMF code GPA\n");
        free(code_buf);
        return -EFAULT;
    }

    /*
     * Image may be smaller than the full 2MB region.  Zero-fill the
     * region first, then copy the image aligned to the top so that the
     * reset vector at 0xFFFFFFF0 is in the right place.
     */
    memset(guest_ptr, 0, OVMF_CODE_SIZE);
    memcpy((uint8_t *)guest_ptr + (OVMF_CODE_SIZE - (size_t)file_size),
           code_buf, (size_t)file_size);

    printf("[UEFI] OVMF code loaded: %s (%ld bytes) at 0x%08llX\n",
           firmware_path, file_size, (unsigned long long)OVMF_CODE_ADDR);
    printf("[UEFI] Reset vector at 0x%08llX\n",
           (unsigned long long)UEFI_RESET_VECTOR);

    free(code_buf);
    return 0;
}

/* ===========================================================================
 * uefi_create_varstore — Create a blank UEFI variable store file
 * ===========================================================================
 */
int uefi_create_varstore(const char *path, size_t size)
{
    FILE *fp;
    uint8_t *buf;
    uint8_t fv_header[EFI_FV_HEADER_SIZE + EFI_FV_BLOCK_MAP_ENTRY + EFI_FV_BLOCK_MAP_ENTRY];
    uint32_t num_blocks;
    uint32_t block_size = 0x10000; /* 64KB erase blocks */

    if (!path || size == 0) {
        return -EINVAL;
    }

    /* Size must be a multiple of the block size */
    if (size % block_size != 0) {
        printf("[UEFI] Varstore size must be multiple of 64KB\n");
        return -EINVAL;
    }

    num_blocks = (uint32_t)(size / block_size);

    /* Allocate and fill with 0xFF (erased flash state) */
    buf = (uint8_t *)malloc(size);
    if (!buf) {
        return -ENOMEM;
    }
    memset(buf, 0xFF, size);

    /* Build EFI_FIRMWARE_VOLUME_HEADER at offset 0 */
    memset(fv_header, 0, sizeof(fv_header));

    /* Zero vector (16 bytes of 0) — already zeroed */

    /* FileSystemGuid: EFI_SYSTEM_NV_DATA_FV_GUID */
    memcpy(fv_header + 16, uefi_nvdata_guid, 16);

    /* FvLength (uint64_t at offset 32) */
    {
        uint64_t fv_len = (uint64_t)size;
        memcpy(fv_header + 32, &fv_len, sizeof(fv_len));
    }

    /* Signature "_FVH" (uint32_t at offset 40) */
    {
        uint32_t sig = (uint32_t)EFI_FVH_SIGNATURE;
        memcpy(fv_header + 40, &sig, sizeof(sig));
    }

    /* Attributes (uint32_t at offset 44): EFI_FVB2_READ|WRITE|ERASE_POLARITY */
    {
        uint32_t attrs = 0x0004FEFF;
        memcpy(fv_header + 44, &attrs, sizeof(attrs));
    }

    /* HeaderLength (uint16_t at offset 48) */
    {
        uint16_t hdr_len = (uint16_t)(EFI_FV_HEADER_SIZE +
                                       EFI_FV_BLOCK_MAP_ENTRY +
                                       EFI_FV_BLOCK_MAP_ENTRY);
        memcpy(fv_header + 48, &hdr_len, sizeof(hdr_len));
    }

    /* Checksum placeholder (offset 50) — filled below */

    /* Revision (offset 54) */
    fv_header[54] = 0x02;

    /* Block map entry: { num_blocks, block_size } */
    memcpy(fv_header + EFI_FV_HEADER_SIZE, &num_blocks, 4);
    memcpy(fv_header + EFI_FV_HEADER_SIZE + 4, &block_size, 4);

    /* Terminator block map entry: { 0, 0 } — already zeroed */

    /* Compute header checksum */
    {
        uint16_t cksum;
        uint16_t hdr_len;
        memcpy(&hdr_len, fv_header + 48, sizeof(hdr_len));
        cksum = uefi_checksum16(fv_header, hdr_len);
        memcpy(fv_header + 50, &cksum, sizeof(cksum));
    }

    /* Write header into buffer */
    memcpy(buf, fv_header, sizeof(fv_header));

    /* Write to file */
    fp = fopen(path, "wb");
    if (!fp) {
        printf("[UEFI] Failed to create varstore: %s\n", path);
        free(buf);
        return -EIO;
    }

    if (fwrite(buf, 1, size, fp) != size) {
        printf("[UEFI] Failed to write varstore data\n");
        fclose(fp);
        free(buf);
        return -EIO;
    }

    fclose(fp);
    free(buf);

    printf("[UEFI] Created varstore: %s (%zu bytes, %u blocks)\n",
           path, size, num_blocks);
    return 0;
}

/* ===========================================================================
 * uefi_load_varstore — Map existing varstore into guest memory
 * ===========================================================================
 */
int uefi_load_varstore(struct vm *vm, const char *path)
{
    FILE *fp;
    long file_size;
    void *guest_ptr;
    int ret;

    if (!vm || !path) {
        return -EINVAL;
    }

    fp = fopen(path, "rb");
    if (!fp) {
        printf("[UEFI] Varstore not found: %s\n", path);
        return -ENOENT;
    }

    fseek(fp, 0, SEEK_END);
    file_size = ftell(fp);
    fseek(fp, 0, SEEK_SET);

    if (file_size <= 0 || (size_t)file_size > OVMF_VARS_SIZE) {
        printf("[UEFI] Invalid varstore size: %ld (expected <= %llu)\n",
               file_size, (unsigned long long)OVMF_VARS_SIZE);
        fclose(fp);
        return -EINVAL;
    }

    /* Add memory region for variable store (read + write) */
    ret = vm_add_memory_region(vm, OVMF_VARS_ADDR, OVMF_VARS_SIZE,
                               MEM_PERM_RW);
    if (ret < 0) {
        printf("[UEFI] Failed to add varstore memory region: %d\n", ret);
        fclose(fp);
        return ret;
    }

    guest_ptr = vm_gpa_to_hva(vm, OVMF_VARS_ADDR);
    if (!guest_ptr) {
        printf("[UEFI] Cannot translate varstore GPA\n");
        fclose(fp);
        return -EFAULT;
    }

    /* Fill region with 0xFF first, then read file contents */
    memset(guest_ptr, 0xFF, OVMF_VARS_SIZE);

    if (fread(guest_ptr, 1, (size_t)file_size, fp) != (size_t)file_size) {
        printf("[UEFI] Failed to read varstore file\n");
        fclose(fp);
        return -EIO;
    }

    fclose(fp);

    printf("[UEFI] Varstore loaded: %s (%ld bytes) at 0x%08llX\n",
           path, file_size, (unsigned long long)OVMF_VARS_ADDR);
    return 0;
}

/* ===========================================================================
 * uefi_save_varstore — Persist variable store to file on VM shutdown
 * ===========================================================================
 */
int uefi_save_varstore(struct vm *vm, const char *path)
{
    FILE *fp;
    void *guest_ptr;

    if (!vm || !path) {
        return -EINVAL;
    }

    guest_ptr = vm_gpa_to_hva(vm, OVMF_VARS_ADDR);
    if (!guest_ptr) {
        printf("[UEFI] Cannot translate varstore GPA for save\n");
        return -EFAULT;
    }

    fp = fopen(path, "wb");
    if (!fp) {
        printf("[UEFI] Failed to open varstore for writing: %s\n", path);
        return -EIO;
    }

    if (fwrite(guest_ptr, 1, OVMF_VARS_SIZE, fp) != OVMF_VARS_SIZE) {
        printf("[UEFI] Failed to write varstore\n");
        fclose(fp);
        return -EIO;
    }

    fclose(fp);
    printf("[UEFI] Varstore saved: %s (%llu bytes)\n",
           path, (unsigned long long)OVMF_VARS_SIZE);
    return 0;
}
