/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - MSR Bitmap Management
 * 
 * Copyright (c) 2024 Dyber, Inc.
 * 
 * MSR bitmaps control which MSR accesses cause VM exits.
 * Bitmap is 4KB: 2KB for low MSRs (0-0x1FFF), 2KB for high MSRs (0xC0000000-0xC0001FFF)
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/vcpu_types.h>
#include "vmcs_fields.h"

#define MSR_BITMAP_SIZE         4096
#define MSR_BITMAP_LOW_START    0
#define MSR_BITMAP_LOW_END      0x1FFF
#define MSR_BITMAP_HIGH_START   0xC0000000
#define MSR_BITMAP_HIGH_END     0xC0001FFF

/* MSR bitmap layout (4KB total):
 * Byte 0-1023:    Read bitmap for MSRs 0x00000000-0x00001FFF
 * Byte 1024-2047: Write bitmap for MSRs 0x00000000-0x00001FFF  
 * Byte 2048-3071: Read bitmap for MSRs 0xC0000000-0xC0001FFF
 * Byte 3072-4095: Write bitmap for MSRs 0xC0000000-0xC0001FFF
 */

/* Get bit position in bitmap */
static int msr_to_bitmap_offset(uint32_t msr, bool write, uint32_t *byte_offset, 
                                uint8_t *bit_offset)
{
    uint32_t base_offset;
    
    if (msr <= MSR_BITMAP_LOW_END) {
        /* Low MSR range */
        base_offset = write ? 1024 : 0;
        *byte_offset = base_offset + (msr / 8);
        *bit_offset = msr % 8;
        return 0;
    } else if (msr >= MSR_BITMAP_HIGH_START && msr <= MSR_BITMAP_HIGH_END) {
        /* High MSR range */
        uint32_t msr_offset = msr - MSR_BITMAP_HIGH_START;
        base_offset = write ? 3072 : 2048;
        *byte_offset = base_offset + (msr_offset / 8);
        *bit_offset = msr_offset % 8;
        return 0;
    }
    
    return -EINVAL;
}

/* Allocate MSR bitmap */
void *msr_bitmap_alloc(void)
{
    void *bitmap;

    bitmap = page_alloc();
    if (!bitmap)
        return NULL;
    
    /* Default: intercept all MSR accesses */
    memset(bitmap, 0xFF, MSR_BITMAP_SIZE);
    
    return bitmap;
}

/* Free MSR bitmap */
void msr_bitmap_free(void *bitmap)
{
    if (bitmap)
        page_free(bitmap);
}

/* Set MSR intercept (1 = exit on access) */
int msr_bitmap_set_intercept(void *bitmap, uint32_t msr, bool read, bool write)
{
    uint32_t byte_offset;
    uint8_t bit_offset;
    uint8_t *ptr = (uint8_t *)bitmap;
    int ret;
    
    if (read) {
        ret = msr_to_bitmap_offset(msr, false, &byte_offset, &bit_offset);
        if (ret < 0)
            return ret;
        ptr[byte_offset] |= (1 << bit_offset);
    }
    
    if (write) {
        ret = msr_to_bitmap_offset(msr, true, &byte_offset, &bit_offset);
        if (ret < 0)
            return ret;
        ptr[byte_offset] |= (1 << bit_offset);
    }
    
    return 0;
}

/* Clear MSR intercept (0 = no exit, pass through to hardware) */
int msr_bitmap_clear_intercept(void *bitmap, uint32_t msr, bool read, bool write)
{
    uint32_t byte_offset;
    uint8_t bit_offset;
    uint8_t *ptr = (uint8_t *)bitmap;
    int ret;
    
    if (read) {
        ret = msr_to_bitmap_offset(msr, false, &byte_offset, &bit_offset);
        if (ret < 0)
            return ret;
        ptr[byte_offset] &= ~(1 << bit_offset);
    }
    
    if (write) {
        ret = msr_to_bitmap_offset(msr, true, &byte_offset, &bit_offset);
        if (ret < 0)
            return ret;
        ptr[byte_offset] &= ~(1 << bit_offset);
    }
    
    return 0;
}

/* Setup default MSR intercepts for a vCPU */
int msr_bitmap_setup_default(void *bitmap)
{
    /* Pass through common MSRs to reduce exits */
    
    /* TSC - pass through */
    msr_bitmap_clear_intercept(bitmap, MSR_IA32_TSC, true, false);
    
    /* APIC MSRs - intercept for virtualization */
    msr_bitmap_set_intercept(bitmap, MSR_IA32_APIC_BASE, true, true);
    
    /* EFER - intercept for mode changes */
    msr_bitmap_set_intercept(bitmap, MSR_IA32_EFER, true, true);
    
    /* PAT - intercept for memory type control */
    msr_bitmap_set_intercept(bitmap, MSR_IA32_PAT, true, true);
    
    /* Feature control - intercept to hide VMX */
    msr_bitmap_set_intercept(bitmap, MSR_IA32_FEATURE_CONTROL, true, true);
    
    /* SYSENTER MSRs - pass through */
    msr_bitmap_clear_intercept(bitmap, MSR_IA32_SYSENTER_CS, true, true);
    msr_bitmap_clear_intercept(bitmap, MSR_IA32_SYSENTER_ESP, true, true);
    msr_bitmap_clear_intercept(bitmap, MSR_IA32_SYSENTER_EIP, true, true);
    
    /* STAR/LSTAR/CSTAR - pass through for syscalls */
    msr_bitmap_clear_intercept(bitmap, MSR_IA32_STAR, true, true);
    msr_bitmap_clear_intercept(bitmap, MSR_IA32_LSTAR, true, true);
    msr_bitmap_clear_intercept(bitmap, MSR_IA32_CSTAR, true, true);
    msr_bitmap_clear_intercept(bitmap, MSR_IA32_FMASK, true, true);
    
    /* FS/GS base - pass through */
    msr_bitmap_clear_intercept(bitmap, MSR_IA32_FS_BASE, true, true);
    msr_bitmap_clear_intercept(bitmap, MSR_IA32_GS_BASE, true, true);
    msr_bitmap_clear_intercept(bitmap, MSR_IA32_KERNEL_GS_BASE, true, true);
    
    return 0;
}
