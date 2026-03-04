/* ===========================================================================
 * QuantaVirt Hypervisor - Virtual Machine API
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Public API for VM lifecycle management, memory regions, and vCPU control.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_VM_H
#define QUANTAVIRT_VM_H

#include <quantavirt/types.h>

/* ===========================================================================
 * Forward Declarations
 * ===========================================================================
 */

struct vcpu;

/* ===========================================================================
 * VM State
 * ===========================================================================
 */

typedef enum {
    VM_STATE_NONE = 0,
    VM_STATE_CREATED,
    VM_STATE_RUNNING,
    VM_STATE_PAUSED,
    VM_STATE_SHUTDOWN,
    VM_STATE_ERROR
} vm_state_t;

/* ===========================================================================
 * VM Memory Sub-structures
 * ===========================================================================
 */

/* Forward declarations for arch-specific types */
struct ept_context;

#define VM_MAX_MEMORY_SLOTS 128
#define VM_MAX_VCPUS        256

typedef struct memory_slot {
    uint64_t gpa_base;  /* Guest physical address */
    uint64_t hpa_base;  /* Host physical address */
    uint64_t size;      /* Region size */
    uint32_t flags;     /* Permissions */
    bool in_use;
} memory_slot_t;

/**
 * VM memory management state
 */
typedef struct vm_memory {
    memory_slot_t slots[VM_MAX_MEMORY_SLOTS];
    uint64_t      ram_size;
    void         *mmu_root;     /* EPT/NPT root (generic) */
    struct ept_context *ept_root; /* EPT root context (VMX-specific) */
} vm_memory_t;

/* ===========================================================================
 * VM Structure
 * ===========================================================================
 */

struct vm {
    /* Identification */
    uint32_t vmid;
    char name[64];

    /* State */
    vm_state_t state;
    bool in_use;

    /* vCPUs */
    struct vcpu *vcpus[VM_MAX_VCPUS];
    uint32_t num_vcpus;
    uint32_t max_vcpus;

    /* Memory */
    vm_memory_t memory;

    /* Statistics */
    uint64_t create_time;
    uint64_t total_exits;
};

/* ===========================================================================
 * Memory Permission Flags (used with vm_add_memory_region)
 * ===========================================================================
 */

#ifndef MEM_PERM_RWX
#define MEM_PERM_READ       (1 << 0)
#define MEM_PERM_WRITE      (1 << 1)
#define MEM_PERM_EXEC       (1 << 2)
#define MEM_PERM_RW         (MEM_PERM_READ | MEM_PERM_WRITE)
#define MEM_PERM_RWX        (MEM_PERM_READ | MEM_PERM_WRITE | MEM_PERM_EXEC)
#endif

/* Memory cacheability type */
#ifndef MEM_TYPE_WB
#define MEM_TYPE_UC         0
#define MEM_TYPE_WB         6
#endif

/* ===========================================================================
 * VM Lifecycle
 * ===========================================================================
 */

/**
 * Create a new virtual machine.
 * @param name       Human-readable VM name (may be NULL)
 * @param max_vcpus  Maximum number of vCPUs
 * @param ram_size   RAM size in bytes
 * @return           VM handle, or NULL on error
 */
struct vm *vm_create(const char *name, uint32_t max_vcpus, uint64_t ram_size);

/**
 * Destroy a virtual machine and release all resources.
 * Stops all vCPUs before destruction.
 */
void vm_destroy(struct vm *vm);

/**
 * Start execution of a VM (runs all vCPUs).
 * @return  0 on success, negative on error
 */
int vm_start(struct vm *vm);

/**
 * Stop execution of a VM (halts all vCPUs).
 */
void vm_stop(struct vm *vm);

/**
 * Pause a running VM.
 * @return  0 on success, negative on error
 */
int vm_pause(struct vm *vm);

/**
 * Resume a paused VM.
 * @return  0 on success, negative on error
 */
int vm_resume(struct vm *vm);

/* ===========================================================================
 * vCPU Management
 * ===========================================================================
 */

/**
 * Add a vCPU to a VM.
 * @param vm       Target VM
 * @param vcpu_id  vCPU identifier within the VM
 * @return         vCPU handle, or NULL on error
 */
struct vcpu *vm_add_vcpu(struct vm *vm, uint32_t vcpu_id);

/**
 * Get a vCPU by its ID.
 */
struct vcpu *vm_get_vcpu(struct vm *vm, uint32_t vcpu_id);

/* ===========================================================================
 * Memory Regions
 * ===========================================================================
 */

/**
 * Add a guest memory region.
 * @param vm     Target VM
 * @param gpa    Guest physical address (base)
 * @param size   Region size in bytes
 * @param flags  MEM_PERM_* permission flags
 * @return       0 on success, negative on error
 */
int vm_add_memory_region(struct vm *vm, uint64_t gpa, uint64_t size,
                         uint32_t flags);

/**
 * Translate guest physical address to host virtual address.
 * @return  HVA pointer, or NULL if unmapped
 */
void *vm_gpa_to_hva(struct vm *vm, uint64_t gpa);

/* ===========================================================================
 * Query Functions
 * ===========================================================================
 */

uint32_t    vm_get_id(struct vm *vm);
const char *vm_get_name(struct vm *vm);
vm_state_t  vm_get_state(struct vm *vm);
uint32_t    vm_get_vcpu_count(struct vm *vm);

/* ===========================================================================
 * Test
 * ===========================================================================
 */

int vm_test(void);

#endif /* QUANTAVIRT_VM_H */
