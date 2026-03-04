/* ===========================================================================
 * QuantaVirt Hypervisor - VM Management
 * File: hypervisor/core/vm.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Virtual Machine lifecycle management.
 *
 * This module provides:
 *   - VM creation and destruction
 *   - Memory management for VMs
 *   - VM state management
 *   - vCPU coordination
 *
 * VMs are architecture-agnostic; all hardware-specific operations go through
 * the arch_ops abstraction layer.
 * ===========================================================================
 */

#include "vm.h"
#include "arch_ops.h"
#include "vcpu.h"
#include <boot/page_alloc.h>
#include <boot/print.h>
#include <boot/string.h>
#include <boot/types.h>

/* Forward declaration for snprintf (not in boot/print.h) */
extern int snprintf(char *buf, size_t size, const char *fmt, ...);

/* ===========================================================================
 * VM Structure
 * ===========================================================================
 */

/* Maximum VMs and vCPUs */
#define MAX_VMS 64
#define MAX_VCPUS_PER_VM 256

/* VM state */
typedef enum {
    VM_STATE_NONE = 0,
    VM_STATE_CREATED,
    VM_STATE_RUNNING,
    VM_STATE_PAUSED,
    VM_STATE_SHUTDOWN,
    VM_STATE_ERROR,
} vm_state_t;

/* Memory region tracking */
typedef struct memory_slot {
    uint64_t gpa_base; /* Guest physical address */
    uint64_t hpa_base; /* Host physical address */
    uint64_t size;     /* Region size */
    uint32_t flags;    /* Permissions */
    bool in_use;
} memory_slot_t;

#define MAX_MEMORY_SLOTS 128

/* VM structure */
struct vm {
    /* Identification */
    uint32_t vmid;
    char name[64];

    /* State */
    vm_state_t state;
    bool in_use;

    /* vCPUs */
    struct vcpu *vcpus[MAX_VCPUS_PER_VM];
    uint32_t num_vcpus;
    uint32_t max_vcpus;

    /* Memory */
    memory_slot_t memory_slots[MAX_MEMORY_SLOTS];
    uint64_t ram_size;
    void *mmu_root; /* EPT/NPT root (arch-specific) */

    /* Statistics */
    uint64_t create_time;
    uint64_t total_exits;
};

/* ===========================================================================
 * Global State
 * ===========================================================================
 */

static struct vm g_vms[MAX_VMS];
static uint32_t g_next_vmid = 1;
static uint32_t g_vm_count = 0;

/* ===========================================================================
 * Internal Helpers
 * ===========================================================================
 */

static struct vm *find_free_vm_slot(void) {
    for (int i = 0; i < MAX_VMS; i++) {
        if (!g_vms[i].in_use) {
            return &g_vms[i];
        }
    }
    return NULL;
}

static struct vm *find_vm_by_id(uint32_t vmid) {
    for (int i = 0; i < MAX_VMS; i++) {
        if (g_vms[i].in_use && g_vms[i].vmid == vmid) {
            return &g_vms[i];
        }
    }
    return NULL;
}

/* ===========================================================================
 * VM Creation
 * ===========================================================================
 */

/**
 * Create a new virtual machine
 *
 * @param name          VM name
 * @param max_vcpus     Maximum vCPUs for this VM
 * @param ram_size      RAM size in bytes
 * @return              VM pointer, or NULL on error
 */
struct vm *vm_create(const char *name, uint32_t max_vcpus, uint64_t ram_size) {
    struct vm *vm;
    int ret;

    serial_print("[VM] Creating VM: ");
    serial_print(name ? name : "unnamed");
    serial_print("\n");

    /* Validate parameters */
    if (max_vcpus == 0 || max_vcpus > MAX_VCPUS_PER_VM) {
        serial_print("[VM] ERROR: Invalid vCPU count\n");
        return NULL;
    }

    if (ram_size == 0) {
        serial_print("[VM] ERROR: Invalid RAM size\n");
        return NULL;
    }

    /* Check architecture is initialized */
    if (!g_arch_ops) {
        serial_print("[VM] ERROR: Hypervisor not initialized\n");
        return NULL;
    }

    /* Find free slot */
    vm = find_free_vm_slot();
    if (!vm) {
        serial_print("[VM] ERROR: No free VM slots\n");
        return NULL;
    }

    /* Initialize VM structure */
    memset(vm, 0, sizeof(*vm));
    vm->vmid = g_next_vmid++;
    vm->max_vcpus = max_vcpus;
    vm->ram_size = ram_size;
    vm->state = VM_STATE_CREATED;
    vm->in_use = true;

    if (name) {
        strncpy(vm->name, name, sizeof(vm->name) - 1);
    } else {
        snprintf(vm->name, sizeof(vm->name), "vm%u", vm->vmid);
    }

    /* Initialize MMU (EPT/NPT) */
    if (g_arch_ops->mmu_init) {
        ret = g_arch_ops->mmu_init(vm);
        if (ret < 0) {
            serial_print("[VM] ERROR: MMU initialization failed\n");
            vm->in_use = false;
            return NULL;
        }
    }

    g_vm_count++;

    serial_print("[VM] Created VM ");
    serial_print(vm->name);
    serial_print(" (ID=");
    serial_print_hex(vm->vmid);
    serial_print(", max_vcpus=");
    serial_print_hex(max_vcpus);
    serial_print(", ram=");
    serial_print_hex(ram_size >> 20);
    serial_print(" MB)\n");

    return vm;
}

/**
 * Destroy a virtual machine
 *
 * Stops all vCPUs and releases all resources.
 *
 * @param vm    VM to destroy
 */
void vm_destroy(struct vm *vm) {
    if (!vm || !vm->in_use) {
        return;
    }

    serial_print("[VM] Destroying VM ");
    serial_print(vm->name);
    serial_print("\n");

    /* Stop all vCPUs */
    vm_stop(vm);

    /* Destroy all vCPUs */
    for (uint32_t i = 0; i < vm->num_vcpus; i++) {
        if (vm->vcpus[i]) {
            vcpu_destroy(vm->vcpus[i]);
            vm->vcpus[i] = NULL;
        }
    }

    /* Destroy MMU */
    if (g_arch_ops && g_arch_ops->mmu_destroy) {
        g_arch_ops->mmu_destroy(vm);
    }

    /* Clear the slot */
    vm->in_use = false;
    vm->state = VM_STATE_NONE;
    g_vm_count--;

    serial_print("[VM] VM destroyed\n");
}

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
struct vcpu *vm_add_vcpu(struct vm *vm, uint32_t vcpu_id) {
    struct vcpu *vcpu;

    if (!vm || !vm->in_use) {
        serial_print("[VM] ERROR: Invalid VM\n");
        return NULL;
    }

    if (vm->num_vcpus >= vm->max_vcpus) {
        serial_print("[VM] ERROR: Maximum vCPUs reached\n");
        return NULL;
    }

    if (vcpu_id >= MAX_VCPUS_PER_VM) {
        serial_print("[VM] ERROR: Invalid vCPU ID\n");
        return NULL;
    }

    if (vm->vcpus[vcpu_id]) {
        serial_print("[VM] ERROR: vCPU ID already in use\n");
        return NULL;
    }

    /* Create the vCPU */
    vcpu = vcpu_create(vm, vcpu_id);
    if (!vcpu) {
        serial_print("[VM] ERROR: Failed to create vCPU\n");
        return NULL;
    }

    vm->vcpus[vcpu_id] = vcpu;
    vm->num_vcpus++;

    serial_print("[VM] Added vCPU ");
    serial_print_hex(vcpu_id);
    serial_print(" to VM ");
    serial_print(vm->name);
    serial_print("\n");

    return vcpu;
}

/**
 * Get a vCPU by ID
 */
struct vcpu *vm_get_vcpu(struct vm *vm, uint32_t vcpu_id) {
    if (!vm || vcpu_id >= MAX_VCPUS_PER_VM) {
        return NULL;
    }
    return vm->vcpus[vcpu_id];
}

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
                         uint32_t flags) {
    memory_slot_t *slot = NULL;
    void *hva;
    uint64_t hpa;
    int ret;

    if (!vm || !vm->in_use) {
        return -1;
    }

    /* Find free slot */
    for (int i = 0; i < MAX_MEMORY_SLOTS; i++) {
        if (!vm->memory_slots[i].in_use) {
            slot = &vm->memory_slots[i];
            break;
        }
    }

    if (!slot) {
        serial_print("[VM] ERROR: No free memory slots\n");
        return -1;
    }

    /* Allocate host pages */
    /* For now, assume identity mapping - HPA = HVA */
    hva = (void *)(uintptr_t)page_alloc_contiguous(size / 4096);
    if (!hva) {
        serial_print("[VM] ERROR: Failed to allocate host memory\n");
        return -1;
    }

    hpa = (uint64_t)hva; /* Identity mapping */

    /* Zero the memory */
    memset(hva, 0, size);

    /* Map in EPT/NPT */
    if (g_arch_ops && g_arch_ops->mmu_map) {
        ret = g_arch_ops->mmu_map(vm, gpa, hpa, size, flags, MEM_TYPE_WB);
        if (ret < 0) {
            page_free_contiguous(hva, size / 4096);
            serial_print("[VM] ERROR: Failed to map memory in EPT/NPT\n");
            return ret;
        }
    }

    /* Record the slot */
    slot->gpa_base = gpa;
    slot->hpa_base = hpa;
    slot->size = size;
    slot->flags = flags;
    slot->in_use = true;

    serial_print("[VM] Added memory region: GPA=");
    serial_print_hex(gpa);
    serial_print(" size=");
    serial_print_hex(size);
    serial_print("\n");

    return 0;
}

/**
 * Translate guest physical address to host virtual address
 *
 * @param vm        VM
 * @param gpa       Guest physical address
 * @return          Host virtual address, or NULL if not mapped
 */
void *vm_gpa_to_hva(struct vm *vm, uint64_t gpa) {
    if (!vm) {
        return NULL;
    }

    for (int i = 0; i < MAX_MEMORY_SLOTS; i++) {
        memory_slot_t *slot = &vm->memory_slots[i];
        if (slot->in_use && gpa >= slot->gpa_base &&
            gpa < slot->gpa_base + slot->size) {
            /* Identity mapping: HPA = HVA */
            return (void *)(slot->hpa_base + (gpa - slot->gpa_base));
        }
    }

    return NULL;
}

/* ===========================================================================
 * VM Control
 * ===========================================================================
 */

/**
 * Start a VM (run all vCPUs)
 */
int vm_start(struct vm *vm) {
    if (!vm || !vm->in_use) {
        return -1;
    }

    if (vm->num_vcpus == 0) {
        serial_print("[VM] ERROR: No vCPUs to start\n");
        return -1;
    }

    serial_print("[VM] Starting VM ");
    serial_print(vm->name);
    serial_print("\n");

    vm->state = VM_STATE_RUNNING;

    /* For now, just run the BSP (vCPU 0) */
    /* In a full implementation, this would schedule all vCPUs */
    if (vm->vcpus[0]) {
        return vcpu_run(vm->vcpus[0]);
    }

    return 0;
}

/**
 * Stop a VM (halt all vCPUs)
 */
void vm_stop(struct vm *vm) {
    if (!vm || !vm->in_use) {
        return;
    }

    serial_print("[VM] Stopping VM ");
    serial_print(vm->name);
    serial_print("\n");

    /* Kick all vCPUs to exit */
    for (uint32_t i = 0; i < vm->num_vcpus; i++) {
        if (vm->vcpus[i]) {
            vcpu_kick(vm->vcpus[i]);
        }
    }

    vm->state = VM_STATE_SHUTDOWN;
}

/**
 * Pause a VM
 */
int vm_pause(struct vm *vm) {
    if (!vm || !vm->in_use) {
        return -1;
    }

    serial_print("[VM] Pausing VM ");
    serial_print(vm->name);
    serial_print("\n");

    vm->state = VM_STATE_PAUSED;

    /* Kick all vCPUs */
    for (uint32_t i = 0; i < vm->num_vcpus; i++) {
        if (vm->vcpus[i]) {
            vcpu_kick(vm->vcpus[i]);
        }
    }

    return 0;
}

/**
 * Resume a paused VM
 */
int vm_resume(struct vm *vm) {
    if (!vm || !vm->in_use || vm->state != VM_STATE_PAUSED) {
        return -1;
    }

    serial_print("[VM] Resuming VM ");
    serial_print(vm->name);
    serial_print("\n");

    vm->state = VM_STATE_RUNNING;
    return 0;
}

/* ===========================================================================
 * Query Functions
 * ===========================================================================
 */

uint32_t vm_get_id(struct vm *vm) { return vm ? vm->vmid : 0; }

const char *vm_get_name(struct vm *vm) { return vm ? vm->name : NULL; }

int vm_get_state(struct vm *vm) {
    return vm ? (int)vm->state : (int)VM_STATE_NONE;
}

uint32_t vm_get_vcpu_count(struct vm *vm) { return vm ? vm->num_vcpus : 0; }

/* ===========================================================================
 * Test Function
 * ===========================================================================
 */

/**
 * Run a minimal VM test
 *
 * Creates a VM with one vCPU that executes HLT.
 *
 * @return  0 on success
 */
int vm_test(void) {
    struct vm *vm;
    struct vcpu *vcpu;
    void *code_page;
    int ret;

    serial_print("\n");
    serial_print("============================================\n");
    serial_print("  VM Test - Minimal Guest\n");
    serial_print("============================================\n");

    /* Create VM */
    vm = vm_create("test-vm", 1, 4 * 1024 * 1024); /* 4MB RAM */
    if (!vm) {
        serial_print("[TEST] Failed to create VM\n");
        return -1;
    }

    /* Add memory region at address 0 */
    ret = vm_add_memory_region(vm, 0, 4 * 1024 * 1024, MEM_PERM_RWX);
    if (ret < 0) {
        serial_print("[TEST] Failed to add memory region\n");
        vm_destroy(vm);
        return -1;
    }

    /* Get host pointer to guest code area */
    code_page = vm_gpa_to_hva(vm, 0x1000);
    if (!code_page) {
        serial_print("[TEST] Failed to get code page\n");
        vm_destroy(vm);
        return -1;
    }

    /* Write minimal test code:
     * 0x1000: B8 42 00 00 00    mov eax, 0x42
     * 0x1005: F4                hlt
     * 0x1006: EB FD             jmp $-1 (infinite loop)
     */
    uint8_t *code = (uint8_t *)code_page;
    code[0] = 0xB8; /* mov eax, imm32 */
    code[1] = 0x42;
    code[2] = 0x00;
    code[3] = 0x00;
    code[4] = 0x00;
    code[5] = 0xF4; /* hlt */
    code[6] = 0xEB; /* jmp rel8 */
    code[7] = 0xFD; /* -3 (back to hlt) */

    serial_print("[TEST] Test code written at GPA 0x1000\n");

    /* Add vCPU */
    vcpu = vm_add_vcpu(vm, 0);
    if (!vcpu) {
        serial_print("[TEST] Failed to add vCPU\n");
        vm_destroy(vm);
        return -1;
    }

    /* Reset vCPU with IP at 0x1000 */
    ret = vcpu_reset(vcpu, 0x1000);
    if (ret < 0) {
        serial_print("[TEST] Failed to reset vCPU\n");
        vm_destroy(vm);
        return -1;
    }

    /* Run the VM */
    serial_print("[TEST] Starting test VM...\n");
    ret = vm_start(vm);

    if (ret == 0) {
        serial_print("[TEST] VM test PASSED!\n");
    } else {
        serial_print("[TEST] VM test FAILED!\n");
    }

    /* Cleanup */
    vm_destroy(vm);

    serial_print("============================================\n\n");

    return ret;
}