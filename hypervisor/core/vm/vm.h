/* ===========================================================================
 * QuantaVirt Hypervisor - VM Definitions
 * File: hypervisor/core/vm.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 */

#ifndef QUANTAVIRT_VM_H
#define QUANTAVIRT_VM_H

#include "arch_ops.h"
#include <boot/types.h>

/* Forward declarations */
struct vm;
struct vcpu;

/* ===========================================================================
 * VM Lifecycle
 * ===========================================================================
 */

/**
 * Create a new virtual machine
 *
 * @param name          VM name (can be NULL)
 * @param max_vcpus     Maximum vCPUs for this VM
 * @param ram_size      RAM size in bytes
 * @return              VM pointer, or NULL on error
 */
struct vm *vm_create(const char *name, uint32_t max_vcpus, uint64_t ram_size);

/**
 * Destroy a virtual machine
 *
 * @param vm    VM to destroy
 */
void vm_destroy(struct vm *vm);

/* ===========================================================================
 * vCPU Management
 * ===========================================================================
 */

/**
 * Add a vCPU to a VM
 *
 * @param vm            VM to add vCPU to
 * @param vcpu_id       vCPU ID within the VM
 * @return              vCPU pointer, or NULL on error
 */
struct vcpu *vm_add_vcpu(struct vm *vm, uint32_t vcpu_id);

/**
 * Get a vCPU by ID
 *
 * @param vm        VM
 * @param vcpu_id   vCPU ID
 * @return          vCPU pointer, or NULL if not found
 */
struct vcpu *vm_get_vcpu(struct vm *vm, uint32_t vcpu_id);

/* ===========================================================================
 * Memory Management
 * ===========================================================================
 */

/**
 * Add a memory region to a VM
 *
 * @param vm        VM
 * @param gpa       Guest physical address
 * @param size      Region size
 * @param flags     Memory flags (MEM_PERM_*)
 * @return          0 on success
 */
int vm_add_memory_region(struct vm *vm, uint64_t gpa, uint64_t size,
                         uint32_t flags);

/**
 * Remove a memory region from a VM
 *
 * @param vm        VM
 * @param gpa       Guest physical address
 * @return          0 on success
 */
int vm_remove_memory_region(struct vm *vm, uint64_t gpa);

/**
 * Translate guest physical address to host virtual address
 *
 * @param vm        VM
 * @param gpa       Guest physical address
 * @return          Host virtual address, or NULL if not mapped
 */
void *vm_gpa_to_hva(struct vm *vm, uint64_t gpa);

/**
 * Write to guest memory
 *
 * @param vm        VM
 * @param gpa       Guest physical address
 * @param data      Data to write
 * @param size      Number of bytes
 * @return          0 on success
 */
int vm_write_memory(struct vm *vm, uint64_t gpa, const void *data, size_t size);

/**
 * Read from guest memory
 *
 * @param vm        VM
 * @param gpa       Guest physical address
 * @param data      Buffer to read into
 * @param size      Number of bytes
 * @return          0 on success
 */
int vm_read_memory(struct vm *vm, uint64_t gpa, void *data, size_t size);

/* ===========================================================================
 * VM Control
 * ===========================================================================
 */

/**
 * Start a VM
 *
 * @param vm    VM to start
 * @return      0 on success
 */
int vm_start(struct vm *vm);

/**
 * Stop a VM
 *
 * @param vm    VM to stop
 */
void vm_stop(struct vm *vm);

/**
 * Pause a VM
 *
 * @param vm    VM to pause
 * @return      0 on success
 */
int vm_pause(struct vm *vm);

/**
 * Resume a paused VM
 *
 * @param vm    VM to resume
 * @return      0 on success
 */
int vm_resume(struct vm *vm);

/**
 * Reset a VM
 *
 * @param vm    VM to reset
 * @return      0 on success
 */
int vm_reset(struct vm *vm);

/* ===========================================================================
 * Query Functions
 * ===========================================================================
 */

/**
 * Get VM ID
 */
uint32_t vm_get_id(struct vm *vm);

/**
 * Get VM name
 */
const char *vm_get_name(struct vm *vm);

/**
 * Get VM state
 */
int vm_get_state(struct vm *vm);

/**
 * Get number of vCPUs
 */
uint32_t vm_get_vcpu_count(struct vm *vm);

/**
 * Get VM RAM size
 */
uint64_t vm_get_ram_size(struct vm *vm);

/* ===========================================================================
 * Test
 * ===========================================================================
 */

/**
 * Run VM self-test
 *
 * @return  0 on success
 */
int vm_test(void);

#endif /* QUANTAVIRT_VM_H */