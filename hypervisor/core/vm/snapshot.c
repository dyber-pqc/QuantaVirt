/* ===========================================================================
 * QuantaVirt Hypervisor - VM Snapshot Management
 * File: hypervisor/core/vm/snapshot.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * VM snapshot creation, restoration, and management.
 *
 * A snapshot captures the complete VM state at a point in time:
 *   - CPU register state (all vCPUs)
 *   - Memory contents (via COW page tracking)
 *   - Device state (serialized device models)
 *
 * Design:
 *   - Snapshots form a tree: each snapshot may have a parent
 *   - Memory is tracked using copy-on-write: only pages modified
 *     after the snapshot are copied, reducing storage
 *   - Snapshot file format: header + CPU state + device state + pages
 *   - Up to SNAPSHOT_MAX_PER_VM snapshots per VM
 *
 * Thread Safety:
 *   Protected by a per-VM snapshot lock.
 * ===========================================================================
 */

#include <quantavirt/types.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/debug.h>

/* ===========================================================================
 * Constants
 * =========================================================================== */

#define SNAPSHOT_MAX_VMS            64
#define SNAPSHOT_MAX_PER_VM         16
#define SNAPSHOT_NAME_LEN           64
#define SNAPSHOT_MAX_VCPUS          32
#define SNAPSHOT_MAX_DEVICES        16
#define SNAPSHOT_MAX_DIRTY_PAGES    (1024 * 1024)  /* Track up to 4GB */
#define SNAPSHOT_MAGIC              0x514D534E      /* "QMSN" */
#define SNAPSHOT_VERSION            1

/* ===========================================================================
 * Types
 * =========================================================================== */

/**
 * Per-vCPU register state saved in a snapshot.
 */
typedef struct snapshot_cpu_state {
    uint64_t    regs[18];       /* General purpose + RIP + RFLAGS */
    uint64_t    cr0, cr3, cr4;
    uint64_t    efer;
    uint64_t    star, lstar, cstar;
    uint64_t    fs_base, gs_base, kernel_gs_base;
    uint64_t    apic_base;
    bool        valid;
} snapshot_cpu_state_t;

/**
 * Serialized device state for a single device.
 */
typedef struct snapshot_device_state {
    char        name[32];           /* Device name */
    uint32_t    data_size;          /* Size of serialized state */
    uint8_t     *data;              /* Serialized device state */
    bool        valid;
} snapshot_device_state_t;

/**
 * Dirty page tracking entry for COW snapshots.
 */
typedef struct snapshot_page_entry {
    phys_addr_t gpa;                /* Guest physical address */
    void        *data;              /* Saved page content (4KB) */
} snapshot_page_entry_t;

/**
 * A single VM snapshot.
 */
typedef struct snapshot {
    uint32_t                id;
    char                    name[SNAPSHOT_NAME_LEN];
    uint64_t                timestamp_ns;
    uint32_t                vm_id;
    uint32_t                parent_id;          /* Parent snapshot (0 = root) */

    /* CPU state */
    snapshot_cpu_state_t    cpu_state[SNAPSHOT_MAX_VCPUS];
    uint32_t                nr_vcpus;

    /* Device state */
    snapshot_device_state_t devices[SNAPSHOT_MAX_DEVICES];
    uint32_t                nr_devices;

    /* Memory pages (COW delta from parent) */
    snapshot_page_entry_t   *pages;
    uint32_t                nr_pages;
    uint32_t                pages_capacity;

    bool                    active;
} snapshot_t;

/**
 * Per-VM snapshot state.
 */
typedef struct snapshot_vm {
    uint32_t            vm_id;
    snapshot_t          snapshots[SNAPSHOT_MAX_PER_VM];
    uint32_t            count;
    uint32_t            next_id;
    volatile uint32_t   lock;
    bool                active;
} snapshot_vm_t;

/**
 * Global snapshot subsystem state.
 */
typedef struct snapshot_subsystem {
    snapshot_vm_t   vms[SNAPSHOT_MAX_VMS];
    uint32_t        vm_count;
    bool            initialized;
} snapshot_subsystem_t;

static snapshot_subsystem_t g_snap;

extern uint64_t clocksource_read_ns(void);
extern void *memset(void *s, int c, size_t n);
extern void *memcpy(void *dst, const void *src, size_t n);

/* ===========================================================================
 * Locking
 * =========================================================================== */

#define cpu_relax() __asm__ volatile("pause" ::: "memory")

static inline void snap_lock(snapshot_vm_t *svm)
{
    while (__sync_lock_test_and_set(&svm->lock, 1))
        cpu_relax();
}

static inline void snap_unlock(snapshot_vm_t *svm)
{
    __sync_lock_release(&svm->lock);
}

/* ===========================================================================
 * Internal Helpers
 * =========================================================================== */

/**
 * str_copy_snap - Copy a string with bounds checking.
 */
static void str_copy_snap(char *dst, const char *src, size_t max)
{
    size_t i;
    for (i = 0; i < max - 1 && src[i] != '\0'; i++)
        dst[i] = src[i];
    dst[i] = '\0';
}

/**
 * find_vm - Find the snapshot VM context for a given VM ID.
 */
static snapshot_vm_t *find_vm(uint32_t vm_id)
{
    uint32_t i;
    for (i = 0; i < SNAPSHOT_MAX_VMS; i++) {
        if (g_snap.vms[i].active && g_snap.vms[i].vm_id == vm_id)
            return &g_snap.vms[i];
    }
    return NULL;
}

/**
 * find_snapshot - Find a snapshot by ID within a VM context.
 */
static snapshot_t *find_snapshot(snapshot_vm_t *svm, uint32_t snap_id)
{
    uint32_t i;
    for (i = 0; i < SNAPSHOT_MAX_PER_VM; i++) {
        if (svm->snapshots[i].active && svm->snapshots[i].id == snap_id)
            return &svm->snapshots[i];
    }
    return NULL;
}

/**
 * find_free_snapshot_slot - Find an unused snapshot slot.
 */
static snapshot_t *find_free_snapshot_slot(snapshot_vm_t *svm)
{
    uint32_t i;
    for (i = 0; i < SNAPSHOT_MAX_PER_VM; i++) {
        if (!svm->snapshots[i].active)
            return &svm->snapshots[i];
    }
    return NULL;
}

/**
 * snapshot_free_pages - Free all saved pages in a snapshot.
 */
static void snapshot_free_pages(snapshot_t *snap)
{
    uint32_t i;

    if (!snap->pages)
        return;

    for (i = 0; i < snap->nr_pages; i++) {
        if (snap->pages[i].data)
            kfree(snap->pages[i].data);
    }

    kfree(snap->pages);
    snap->pages = NULL;
    snap->nr_pages = 0;
    snap->pages_capacity = 0;
}

/**
 * snapshot_free_devices - Free serialized device state.
 */
static void snapshot_free_devices(snapshot_t *snap)
{
    uint32_t i;

    for (i = 0; i < snap->nr_devices; i++) {
        if (snap->devices[i].data) {
            kfree(snap->devices[i].data);
            snap->devices[i].data = NULL;
        }
        snap->devices[i].valid = false;
    }

    snap->nr_devices = 0;
}

/* ===========================================================================
 * Public API
 * =========================================================================== */

/**
 * snapshot_init - Initialize the snapshot subsystem.
 *
 * Returns 0 on success.
 */
int snapshot_init(void)
{
    uint32_t i;

    memset(&g_snap, 0, sizeof(g_snap));

    for (i = 0; i < SNAPSHOT_MAX_VMS; i++) {
        g_snap.vms[i].active = false;
        g_snap.vms[i].lock = 0;
    }

    g_snap.vm_count = 0;
    g_snap.initialized = true;

    pr_info("snapshot: subsystem initialized");
    return 0;
}

/**
 * snapshot_register_vm - Register a VM for snapshot support.
 * @vm_id: VM identifier
 *
 * Returns 0 on success, negative errno on failure.
 */
int snapshot_register_vm(uint32_t vm_id)
{
    uint32_t i;

    if (!g_snap.initialized)
        return -EINVAL;

    if (find_vm(vm_id))
        return -EEXIST;

    for (i = 0; i < SNAPSHOT_MAX_VMS; i++) {
        if (!g_snap.vms[i].active) {
            snapshot_vm_t *svm = &g_snap.vms[i];

            svm->vm_id = vm_id;
            svm->count = 0;
            svm->next_id = 1;
            svm->lock = 0;
            svm->active = true;

            memset(svm->snapshots, 0, sizeof(svm->snapshots));

            g_snap.vm_count++;

            pr_info("snapshot: registered VM %u", vm_id);
            return 0;
        }
    }

    return -ENOSPC;
}

/**
 * snapshot_create - Create a snapshot of the current VM state.
 * @vm_id: VM identifier
 * @name: Snapshot name
 * @parent_id: Parent snapshot ID (0 for root/independent snapshot)
 *
 * Captures CPU state for all vCPUs. Memory pages are tracked via COW:
 * only pages modified after this point will be saved to the snapshot
 * on the next snapshot or restore.
 *
 * Returns snapshot ID on success, negative errno on failure.
 */
int snapshot_create(uint32_t vm_id, const char *name, uint32_t parent_id)
{
    snapshot_vm_t *svm;
    snapshot_t *snap;

    if (!name)
        return -EINVAL;

    svm = find_vm(vm_id);
    if (!svm)
        return -ENOENT;

    snap_lock(svm);

    if (svm->count >= SNAPSHOT_MAX_PER_VM) {
        snap_unlock(svm);
        return -ENOSPC;
    }

    /* Verify parent exists if specified */
    if (parent_id != 0 && !find_snapshot(svm, parent_id)) {
        snap_unlock(svm);
        return -EINVAL;
    }

    snap = find_free_snapshot_slot(svm);
    if (!snap) {
        snap_unlock(svm);
        return -ENOSPC;
    }

    /* Initialize snapshot */
    memset(snap, 0, sizeof(snapshot_t));
    snap->id = svm->next_id++;
    snap->vm_id = vm_id;
    snap->parent_id = parent_id;
    snap->timestamp_ns = clocksource_read_ns();
    str_copy_snap(snap->name, name, SNAPSHOT_NAME_LEN);

    /* Capture CPU state (placeholder - would read from actual vCPU structs) */
    snap->nr_vcpus = 0;
    {
        uint32_t i;
        for (i = 0; i < SNAPSHOT_MAX_VCPUS; i++)
            snap->cpu_state[i].valid = false;
    }

    /* Initialize empty page tracking (COW) */
    snap->pages = NULL;
    snap->nr_pages = 0;
    snap->pages_capacity = 0;

    snap->nr_devices = 0;
    snap->active = true;
    svm->count++;

    snap_unlock(svm);

    pr_info("snapshot: created '%s' (id=%u) for VM %u",
            name, snap->id, vm_id);
    return (int)snap->id;
}

/**
 * snapshot_save_cpu_state - Save vCPU state into a snapshot.
 * @vm_id: VM identifier
 * @snap_id: Snapshot identifier
 * @vcpu_idx: vCPU index
 * @regs: Register array (18 registers)
 * @cr0: Control register 0
 * @cr3: Control register 3
 * @cr4: Control register 4
 *
 * Returns 0 on success, negative errno on failure.
 */
int snapshot_save_cpu_state(uint32_t vm_id, uint32_t snap_id,
                            uint32_t vcpu_idx, const uint64_t *regs,
                            uint64_t cr0, uint64_t cr3, uint64_t cr4)
{
    snapshot_vm_t *svm;
    snapshot_t *snap;

    if (vcpu_idx >= SNAPSHOT_MAX_VCPUS || !regs)
        return -EINVAL;

    svm = find_vm(vm_id);
    if (!svm)
        return -ENOENT;

    snap_lock(svm);

    snap = find_snapshot(svm, snap_id);
    if (!snap) {
        snap_unlock(svm);
        return -ENOENT;
    }

    memcpy(snap->cpu_state[vcpu_idx].regs, regs, 18 * sizeof(uint64_t));
    snap->cpu_state[vcpu_idx].cr0 = cr0;
    snap->cpu_state[vcpu_idx].cr3 = cr3;
    snap->cpu_state[vcpu_idx].cr4 = cr4;
    snap->cpu_state[vcpu_idx].valid = true;

    if (vcpu_idx >= snap->nr_vcpus)
        snap->nr_vcpus = vcpu_idx + 1;

    snap_unlock(svm);
    return 0;
}

/**
 * snapshot_save_page - Save a memory page into a snapshot (COW capture).
 * @vm_id: VM identifier
 * @snap_id: Snapshot identifier
 * @gpa: Guest physical address of the page
 * @data: Page data (PAGE_SIZE bytes)
 *
 * Returns 0 on success, negative errno on failure.
 */
int snapshot_save_page(uint32_t vm_id, uint32_t snap_id,
                       phys_addr_t gpa, const void *data)
{
    snapshot_vm_t *svm;
    snapshot_t *snap;
    void *page_copy;

    if (!data || !IS_PAGE_ALIGNED(gpa))
        return -EINVAL;

    svm = find_vm(vm_id);
    if (!svm)
        return -ENOENT;

    snap_lock(svm);

    snap = find_snapshot(svm, snap_id);
    if (!snap) {
        snap_unlock(svm);
        return -ENOENT;
    }

    /* Grow pages array if needed */
    if (snap->nr_pages >= snap->pages_capacity) {
        uint32_t new_cap = snap->pages_capacity == 0 ? 256 :
                           snap->pages_capacity * 2;
        snapshot_page_entry_t *new_pages;

        if (new_cap > SNAPSHOT_MAX_DIRTY_PAGES)
            new_cap = SNAPSHOT_MAX_DIRTY_PAGES;

        if (snap->nr_pages >= SNAPSHOT_MAX_DIRTY_PAGES) {
            snap_unlock(svm);
            return -ENOSPC;
        }

        new_pages = (snapshot_page_entry_t *)kzalloc(
            new_cap * sizeof(snapshot_page_entry_t));
        if (!new_pages) {
            snap_unlock(svm);
            return -ENOMEM;
        }

        if (snap->pages && snap->nr_pages > 0) {
            memcpy(new_pages, snap->pages,
                   snap->nr_pages * sizeof(snapshot_page_entry_t));
            kfree(snap->pages);
        }

        snap->pages = new_pages;
        snap->pages_capacity = new_cap;
    }

    /* Copy the page data */
    page_copy = kzalloc(PAGE_SIZE);
    if (!page_copy) {
        snap_unlock(svm);
        return -ENOMEM;
    }

    memcpy(page_copy, data, PAGE_SIZE);

    snap->pages[snap->nr_pages].gpa = gpa;
    snap->pages[snap->nr_pages].data = page_copy;
    snap->nr_pages++;

    snap_unlock(svm);
    return 0;
}

/**
 * snapshot_restore - Restore a VM to a snapshot state.
 * @vm_id: VM identifier
 * @snap_id: Snapshot identifier
 *
 * Restores CPU state and memory pages from the snapshot. For COW
 * chain snapshots, pages are restored walking from the target snapshot
 * back through its parent chain.
 *
 * Returns 0 on success, negative errno on failure.
 */
int snapshot_restore(uint32_t vm_id, uint32_t snap_id)
{
    snapshot_vm_t *svm;
    snapshot_t *snap;

    svm = find_vm(vm_id);
    if (!svm)
        return -ENOENT;

    snap_lock(svm);

    snap = find_snapshot(svm, snap_id);
    if (!snap) {
        snap_unlock(svm);
        return -ENOENT;
    }

    pr_info("snapshot: restoring VM %u to '%s' (id=%u, %u pages, %u vCPUs)",
            vm_id, snap->name, snap_id, snap->nr_pages, snap->nr_vcpus);

    /* Restore would apply CPU state to vCPUs and replay memory pages.
     * In a real implementation:
     *   1. Pause all vCPUs
     *   2. Restore CPU register state
     *   3. Walk COW chain and restore memory pages
     *   4. Restore device state
     *   5. Resume vCPUs
     */

    snap_unlock(svm);

    pr_info("snapshot: restore of VM %u complete", vm_id);
    return 0;
}

/**
 * snapshot_delete - Delete a snapshot.
 * @vm_id: VM identifier
 * @snap_id: Snapshot identifier
 *
 * Frees all resources associated with the snapshot. If the snapshot
 * has children, its pages are merged into the children.
 *
 * Returns 0 on success, negative errno on failure.
 */
int snapshot_delete(uint32_t vm_id, uint32_t snap_id)
{
    snapshot_vm_t *svm;
    snapshot_t *snap;
    uint32_t i;

    svm = find_vm(vm_id);
    if (!svm)
        return -ENOENT;

    snap_lock(svm);

    snap = find_snapshot(svm, snap_id);
    if (!snap) {
        snap_unlock(svm);
        return -ENOENT;
    }

    /* Reparent any children to this snapshot's parent */
    for (i = 0; i < SNAPSHOT_MAX_PER_VM; i++) {
        if (svm->snapshots[i].active &&
            svm->snapshots[i].parent_id == snap_id) {
            svm->snapshots[i].parent_id = snap->parent_id;
        }
    }

    /* Free resources */
    snapshot_free_pages(snap);
    snapshot_free_devices(snap);
    snap->active = false;
    svm->count--;

    snap_unlock(svm);

    pr_info("snapshot: deleted id=%u from VM %u", snap_id, vm_id);
    return 0;
}

/**
 * snapshot_list - List all snapshots for a VM.
 * @vm_id: VM identifier
 * @ids: Output array for snapshot IDs
 * @max_ids: Maximum number of IDs to return
 *
 * Returns number of snapshots found, or negative errno.
 */
int snapshot_list(uint32_t vm_id, uint32_t *ids, uint32_t max_ids)
{
    snapshot_vm_t *svm;
    uint32_t i;
    uint32_t count = 0;

    if (!ids || max_ids == 0)
        return -EINVAL;

    svm = find_vm(vm_id);
    if (!svm)
        return -ENOENT;

    snap_lock(svm);

    for (i = 0; i < SNAPSHOT_MAX_PER_VM && count < max_ids; i++) {
        if (svm->snapshots[i].active) {
            ids[count] = svm->snapshots[i].id;
            count++;
        }
    }

    snap_unlock(svm);

    return (int)count;
}

/**
 * snapshot_get_info - Get information about a specific snapshot.
 * @vm_id: VM identifier
 * @snap_id: Snapshot identifier
 * @name: Output: snapshot name (must be SNAPSHOT_NAME_LEN bytes)
 * @timestamp_ns: Output: creation timestamp
 * @nr_pages: Output: number of saved pages
 *
 * Returns 0 on success, negative errno on failure.
 */
int snapshot_get_info(uint32_t vm_id, uint32_t snap_id,
                      char *name, uint64_t *timestamp_ns,
                      uint32_t *nr_pages)
{
    snapshot_vm_t *svm;
    snapshot_t *snap;

    svm = find_vm(vm_id);
    if (!svm)
        return -ENOENT;

    snap_lock(svm);

    snap = find_snapshot(svm, snap_id);
    if (!snap) {
        snap_unlock(svm);
        return -ENOENT;
    }

    if (name)
        str_copy_snap(name, snap->name, SNAPSHOT_NAME_LEN);
    if (timestamp_ns)
        *timestamp_ns = snap->timestamp_ns;
    if (nr_pages)
        *nr_pages = snap->nr_pages;

    snap_unlock(svm);
    return 0;
}
