/* ===========================================================================
 * QuantaVirt Hypervisor - Guest Physical Memory Management
 * File: hypervisor/core/mm/guest_memory.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Guest physical address (GPA) to host physical address (HPA) mapping
 * and memory region management.
 *
 * This module provides:
 *   - Memory slot management (add/remove/modify guest memory regions)
 *   - GPA -> HPA address translation through memory slot lookup
 *   - Dirty page tracking for live migration
 *   - Memory protection enforcement (read/write/execute)
 *   - MMIO region registration for device emulation
 *
 * Memory Layout:
 *   Each VM has a set of "memory slots" that define the guest physical
 *   address space. Each slot maps a contiguous range of guest physical
 *   addresses to a contiguous range of host physical memory.
 *
 *   Guest Physical Address Space:
 *   +-------------------+
 *   | Slot 0: RAM       |  GPA 0x0000_0000 -> HPA 0x1000_0000
 *   +-------------------+
 *   | Slot 1: ROM       |  GPA 0xF000_0000 -> HPA 0x2000_0000
 *   +-------------------+
 *   | MMIO region 0     |  GPA 0xFEE0_0000 -> (emulated)
 *   +-------------------+
 *
 * Thread Safety:
 *   All operations are protected by a per-context spinlock.
 *   Hot-path translations use read-optimized access patterns.
 * ===========================================================================
 */

#include <boot/types.h>
#include <boot/print.h>
#include <boot/string.h>
#include <boot/page_alloc.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define GUEST_MEM_MAX_SLOTS         128
#define GUEST_MEM_MAX_MMIO_REGIONS  64
#define GUEST_MEM_MAX_CONTEXTS      64

/* Memory slot flags */
#define GUEST_MEM_FLAG_READONLY     (1 << 0)
#define GUEST_MEM_FLAG_LOG_DIRTY    (1 << 1)
#define GUEST_MEM_FLAG_MMIO         (1 << 2)
#define GUEST_MEM_FLAG_ROM          (1 << 3)

/* ===========================================================================
 * Memory Slot
 * ===========================================================================
 */

typedef struct guest_mem_slot {
    /* Addressing */
    uint64_t    gpa_base;           /* Guest physical address start */
    uint64_t    hpa_base;           /* Host physical address start */
    uint64_t    size;               /* Region size in bytes */
    uint64_t    num_pages;          /* Number of 4KB pages */

    /* Permissions and flags */
    uint32_t    perms;              /* MEM_PERM_READ | WRITE | EXEC */
    uint32_t    flags;              /* GUEST_MEM_FLAG_* */

    /* Dirty page tracking */
    uint8_t     *dirty_bitmap;      /* One bit per page, NULL if not tracking */
    uint64_t    dirty_bitmap_size;  /* Size of dirty bitmap in bytes */
    uint64_t    dirty_count;        /* Number of dirty pages */

    /* Identification */
    uint32_t    slot_id;
    bool        active;
} guest_mem_slot_t;

/* ===========================================================================
 * MMIO Region
 * ===========================================================================
 */

/* MMIO handler callback types */
typedef int (*mmio_read_fn)(void *opaque, uint64_t addr,
                            void *data, uint32_t size);
typedef int (*mmio_write_fn)(void *opaque, uint64_t addr,
                             const void *data, uint32_t size);

typedef struct guest_mmio_region {
    uint64_t        gpa_base;       /* MMIO region start */
    uint64_t        size;           /* Region size in bytes */
    mmio_read_fn    read;           /* Read handler */
    mmio_write_fn   write;          /* Write handler */
    void            *opaque;        /* Device-private context */
    const char      *name;          /* Region name for debugging */
    bool            active;
} guest_mmio_region_t;

/* ===========================================================================
 * Guest Memory Context (per-VM)
 * ===========================================================================
 */

typedef struct guest_mem_context {
    /* Identity */
    uint32_t            vmid;
    bool                in_use;
    volatile uint32_t   lock;

    /* Memory slots */
    guest_mem_slot_t    slots[GUEST_MEM_MAX_SLOTS];
    uint32_t            num_slots;
    uint32_t            next_slot_id;

    /* MMIO regions */
    guest_mmio_region_t mmio[GUEST_MEM_MAX_MMIO_REGIONS];
    uint32_t            num_mmio;

    /* Aggregate statistics */
    uint64_t            total_ram_pages;    /* Total RAM pages mapped */
    uint64_t            total_ram_bytes;    /* Total RAM bytes mapped */
    uint64_t            total_mmio_bytes;   /* Total MMIO bytes registered */
    uint64_t            translation_count;  /* Number of GPA->HPA lookups */
    uint64_t            translation_misses; /* Lookups that failed */

    /* Global dirty tracking control */
    bool                dirty_logging_enabled;
} guest_mem_context_t;

/* ===========================================================================
 * Global State
 * ===========================================================================
 */

static guest_mem_context_t  g_guest_mem[GUEST_MEM_MAX_CONTEXTS];
static volatile uint32_t    g_guest_mem_lock = 0;

/* ===========================================================================
 * Spinlock Helpers
 * ===========================================================================
 */

static inline void gmem_spin_lock(volatile uint32_t *lock)
{
    while (__sync_lock_test_and_set(lock, 1)) {
        __asm__ __volatile__("pause" ::: "memory");
    }
}

static inline void gmem_spin_unlock(volatile uint32_t *lock)
{
    __sync_lock_release(lock);
}

/* ===========================================================================
 * Internal Helpers
 * ===========================================================================
 */

/**
 * Find guest memory context by VM ID
 */
static guest_mem_context_t *find_context(uint32_t vmid)
{
    uint32_t i;

    for (i = 0; i < GUEST_MEM_MAX_CONTEXTS; i++) {
        if (g_guest_mem[i].in_use && g_guest_mem[i].vmid == vmid) {
            return &g_guest_mem[i];
        }
    }
    return NULL;
}

/**
 * Find a free context slot
 */
static guest_mem_context_t *find_free_context(void)
{
    uint32_t i;

    for (i = 0; i < GUEST_MEM_MAX_CONTEXTS; i++) {
        if (!g_guest_mem[i].in_use) {
            return &g_guest_mem[i];
        }
    }
    return NULL;
}

/**
 * Find a memory slot containing the given GPA
 */
static guest_mem_slot_t *find_slot_for_gpa(guest_mem_context_t *ctx,
                                           uint64_t gpa)
{
    uint32_t i;

    for (i = 0; i < GUEST_MEM_MAX_SLOTS; i++) {
        guest_mem_slot_t *slot = &ctx->slots[i];

        if (slot->active &&
            gpa >= slot->gpa_base &&
            gpa < slot->gpa_base + slot->size) {
            return slot;
        }
    }
    return NULL;
}

/**
 * Find an MMIO region containing the given GPA
 */
static guest_mmio_region_t *find_mmio_for_gpa(guest_mem_context_t *ctx,
                                              uint64_t gpa)
{
    uint32_t i;

    for (i = 0; i < GUEST_MEM_MAX_MMIO_REGIONS; i++) {
        guest_mmio_region_t *mmio = &ctx->mmio[i];

        if (mmio->active &&
            gpa >= mmio->gpa_base &&
            gpa < mmio->gpa_base + mmio->size) {
            return mmio;
        }
    }
    return NULL;
}

/**
 * Check if a GPA range overlaps with any existing slot
 */
static bool check_overlap_slots(guest_mem_context_t *ctx,
                                uint64_t gpa_base, uint64_t size,
                                int exclude_slot)
{
    uint32_t i;
    uint64_t gpa_end = gpa_base + size;

    for (i = 0; i < GUEST_MEM_MAX_SLOTS; i++) {
        guest_mem_slot_t *slot = &ctx->slots[i];

        if (!slot->active || (int)i == exclude_slot) {
            continue;
        }

        uint64_t slot_end = slot->gpa_base + slot->size;

        /* Check for overlap */
        if (gpa_base < slot_end && gpa_end > slot->gpa_base) {
            return true;
        }
    }
    return false;
}

/**
 * Check if a GPA range overlaps with any MMIO region
 */
static bool check_overlap_mmio(guest_mem_context_t *ctx,
                               uint64_t gpa_base, uint64_t size)
{
    uint32_t i;
    uint64_t gpa_end = gpa_base + size;

    for (i = 0; i < GUEST_MEM_MAX_MMIO_REGIONS; i++) {
        guest_mmio_region_t *mmio = &ctx->mmio[i];

        if (!mmio->active) {
            continue;
        }

        uint64_t mmio_end = mmio->gpa_base + mmio->size;

        if (gpa_base < mmio_end && gpa_end > mmio->gpa_base) {
            return true;
        }
    }
    return false;
}

/**
 * Allocate dirty bitmap for a memory slot
 */
static int alloc_dirty_bitmap(guest_mem_slot_t *slot)
{
    uint64_t bitmap_size;
    uint64_t bitmap_pages;
    uint64_t bitmap_phys;

    if (slot->dirty_bitmap) {
        /* Already allocated */
        return 0;
    }

    bitmap_size = (slot->num_pages + 7) / 8;
    bitmap_pages = (bitmap_size + PAGE_SIZE - 1) / PAGE_SIZE;

    bitmap_phys = page_alloc_contiguous(bitmap_pages);
    if (!bitmap_phys) {
        serial_print("[guest_mem] ERROR: Failed to allocate dirty bitmap\n");
        return -ENOMEM;
    }

    slot->dirty_bitmap = (uint8_t *)(uintptr_t)bitmap_phys;
    slot->dirty_bitmap_size = bitmap_size;
    slot->dirty_count = 0;

    /* Start clean */
    memset(slot->dirty_bitmap, 0, bitmap_size);

    return 0;
}

/**
 * Free dirty bitmap for a memory slot
 */
static void free_dirty_bitmap(guest_mem_slot_t *slot)
{
    if (!slot->dirty_bitmap) {
        return;
    }

    uint64_t bitmap_pages = (slot->dirty_bitmap_size + PAGE_SIZE - 1) /
                             PAGE_SIZE;
    page_free_contiguous((uint64_t)(uintptr_t)slot->dirty_bitmap,
                         bitmap_pages);

    slot->dirty_bitmap = NULL;
    slot->dirty_bitmap_size = 0;
    slot->dirty_count = 0;
}

/**
 * Recalculate aggregate statistics
 */
static void recalculate_stats(guest_mem_context_t *ctx)
{
    uint32_t i;
    uint64_t total_pages = 0;
    uint64_t total_bytes = 0;
    uint64_t total_mmio = 0;

    for (i = 0; i < GUEST_MEM_MAX_SLOTS; i++) {
        if (ctx->slots[i].active) {
            total_pages += ctx->slots[i].num_pages;
            total_bytes += ctx->slots[i].size;
        }
    }

    for (i = 0; i < GUEST_MEM_MAX_MMIO_REGIONS; i++) {
        if (ctx->mmio[i].active) {
            total_mmio += ctx->mmio[i].size;
        }
    }

    ctx->total_ram_pages = total_pages;
    ctx->total_ram_bytes = total_bytes;
    ctx->total_mmio_bytes = total_mmio;
}

/* ===========================================================================
 * Context Lifecycle
 * ===========================================================================
 */

/**
 * guest_mem_init - Initialize guest memory management for a VM
 * @vmid:   Virtual machine identifier
 *
 * Creates a guest memory context that tracks all memory slots and
 * MMIO regions for the VM.
 *
 * Returns 0 on success, negative errno on error.
 */
int guest_mem_init(uint32_t vmid)
{
    guest_mem_context_t *ctx;

    serial_print("[guest_mem] Initializing guest memory for VM ");
    serial_print_hex(vmid);
    serial_print("\n");

    gmem_spin_lock(&g_guest_mem_lock);

    /* Check for duplicate */
    if (find_context(vmid) != NULL) {
        gmem_spin_unlock(&g_guest_mem_lock);
        serial_print("[guest_mem] ERROR: Context already exists for VM ");
        serial_print_hex(vmid);
        serial_print("\n");
        return -EEXIST;
    }

    /* Find free slot */
    ctx = find_free_context();
    if (!ctx) {
        gmem_spin_unlock(&g_guest_mem_lock);
        serial_print("[guest_mem] ERROR: No free context slots\n");
        return -ENOMEM;
    }

    /* Initialize */
    memset(ctx, 0, sizeof(*ctx));
    ctx->vmid = vmid;
    ctx->in_use = true;
    ctx->lock = 0;
    ctx->num_slots = 0;
    ctx->next_slot_id = 1;
    ctx->num_mmio = 0;
    ctx->dirty_logging_enabled = false;

    gmem_spin_unlock(&g_guest_mem_lock);

    serial_print("[guest_mem] Guest memory initialized for VM ");
    serial_print_hex(vmid);
    serial_print("\n");

    return 0;
}

/**
 * guest_mem_destroy - Destroy guest memory management for a VM
 * @vmid:   Virtual machine identifier
 *
 * Releases all memory slots, MMIO regions, and dirty bitmaps.
 * Does NOT free the actual host memory backing the slots -- that
 * is the responsibility of the VM destruction code.
 *
 * Returns 0 on success, negative errno on error.
 */
int guest_mem_destroy(uint32_t vmid)
{
    guest_mem_context_t *ctx;
    uint32_t i;

    serial_print("[guest_mem] Destroying guest memory for VM ");
    serial_print_hex(vmid);
    serial_print("\n");

    gmem_spin_lock(&g_guest_mem_lock);

    ctx = find_context(vmid);
    if (!ctx) {
        gmem_spin_unlock(&g_guest_mem_lock);
        return -ENOENT;
    }

    gmem_spin_lock(&ctx->lock);

    /* Free all dirty bitmaps */
    for (i = 0; i < GUEST_MEM_MAX_SLOTS; i++) {
        if (ctx->slots[i].active) {
            free_dirty_bitmap(&ctx->slots[i]);
        }
    }

    ctx->in_use = false;

    gmem_spin_unlock(&ctx->lock);
    gmem_spin_unlock(&g_guest_mem_lock);

    serial_print("[guest_mem] Guest memory destroyed for VM ");
    serial_print_hex(vmid);
    serial_print(" (");
    serial_print_hex(ctx->translation_count);
    serial_print(" translations, ");
    serial_print_hex(ctx->translation_misses);
    serial_print(" misses)\n");

    return 0;
}

/* ===========================================================================
 * Memory Slot Management
 * ===========================================================================
 */

/**
 * guest_mem_add_slot - Add a guest memory region
 * @vmid:       Virtual machine identifier
 * @gpa_base:   Guest physical address start (must be page-aligned)
 * @hpa_base:   Host physical address start (must be page-aligned)
 * @size:       Region size in bytes (must be page-aligned)
 * @perms:      Permission flags (MEM_PERM_READ | WRITE | EXEC)
 * @flags:      Slot flags (GUEST_MEM_FLAG_*)
 *
 * Maps a contiguous range of guest physical addresses to host physical
 * addresses. The GPA range must not overlap with existing slots or
 * MMIO regions.
 *
 * Returns slot ID (>= 0) on success, negative errno on error.
 */
int guest_mem_add_slot(uint32_t vmid, uint64_t gpa_base, uint64_t hpa_base,
                       uint64_t size, uint32_t perms, uint32_t flags)
{
    guest_mem_context_t *ctx;
    guest_mem_slot_t *slot = NULL;
    uint32_t i;
    int slot_id;
    int ret;

    /* Validate alignment */
    if (!IS_PAGE_ALIGNED(gpa_base) || !IS_PAGE_ALIGNED(hpa_base) ||
        !IS_PAGE_ALIGNED(size) || size == 0) {
        serial_print("[guest_mem] ERROR: Misaligned slot parameters\n");
        return -EINVAL;
    }

    gmem_spin_lock(&g_guest_mem_lock);

    ctx = find_context(vmid);
    if (!ctx) {
        gmem_spin_unlock(&g_guest_mem_lock);
        return -ENOENT;
    }

    gmem_spin_lock(&ctx->lock);
    gmem_spin_unlock(&g_guest_mem_lock);

    /* Check for overlaps */
    if (check_overlap_slots(ctx, gpa_base, size, -1)) {
        gmem_spin_unlock(&ctx->lock);
        serial_print("[guest_mem] ERROR: Slot overlaps existing slot\n");
        return -EEXIST;
    }

    if (check_overlap_mmio(ctx, gpa_base, size)) {
        gmem_spin_unlock(&ctx->lock);
        serial_print("[guest_mem] ERROR: Slot overlaps MMIO region\n");
        return -EEXIST;
    }

    /* Find free slot entry */
    for (i = 0; i < GUEST_MEM_MAX_SLOTS; i++) {
        if (!ctx->slots[i].active) {
            slot = &ctx->slots[i];
            break;
        }
    }

    if (!slot) {
        gmem_spin_unlock(&ctx->lock);
        serial_print("[guest_mem] ERROR: No free memory slots\n");
        return -ENOMEM;
    }

    /* Initialize the slot */
    slot->gpa_base = gpa_base;
    slot->hpa_base = hpa_base;
    slot->size = size;
    slot->num_pages = size / PAGE_SIZE;
    slot->perms = perms;
    slot->flags = flags;
    slot->dirty_bitmap = NULL;
    slot->dirty_bitmap_size = 0;
    slot->dirty_count = 0;
    slot->slot_id = ctx->next_slot_id++;
    slot->active = true;

    ctx->num_slots++;

    /* If dirty logging is globally enabled, allocate bitmap */
    if (ctx->dirty_logging_enabled && !(flags & GUEST_MEM_FLAG_MMIO)) {
        ret = alloc_dirty_bitmap(slot);
        if (ret < 0) {
            slot->active = false;
            ctx->num_slots--;
            gmem_spin_unlock(&ctx->lock);
            return ret;
        }
        slot->flags |= GUEST_MEM_FLAG_LOG_DIRTY;
    }

    /* Update statistics */
    recalculate_stats(ctx);

    slot_id = (int)slot->slot_id;

    gmem_spin_unlock(&ctx->lock);

    serial_print("[guest_mem] Added slot ");
    serial_print_hex(slot_id);
    serial_print(": GPA=");
    serial_print_hex(gpa_base);
    serial_print(" -> HPA=");
    serial_print_hex(hpa_base);
    serial_print(" size=");
    serial_print_hex(size);
    serial_print(" (");
    serial_print_hex(size >> 20);
    serial_print(" MB)\n");

    return slot_id;
}

/**
 * guest_mem_remove_slot - Remove a guest memory region
 * @vmid:       Virtual machine identifier
 * @gpa_base:   Guest physical address of the slot to remove
 *
 * Removes the slot containing the given GPA. Frees the dirty bitmap
 * if allocated.
 *
 * Returns 0 on success, negative errno on error.
 */
int guest_mem_remove_slot(uint32_t vmid, uint64_t gpa_base)
{
    guest_mem_context_t *ctx;
    guest_mem_slot_t *slot;

    gmem_spin_lock(&g_guest_mem_lock);

    ctx = find_context(vmid);
    if (!ctx) {
        gmem_spin_unlock(&g_guest_mem_lock);
        return -ENOENT;
    }

    gmem_spin_lock(&ctx->lock);
    gmem_spin_unlock(&g_guest_mem_lock);

    /* Find the slot by its base GPA */
    slot = NULL;
    for (uint32_t i = 0; i < GUEST_MEM_MAX_SLOTS; i++) {
        if (ctx->slots[i].active && ctx->slots[i].gpa_base == gpa_base) {
            slot = &ctx->slots[i];
            break;
        }
    }

    if (!slot) {
        gmem_spin_unlock(&ctx->lock);
        serial_print("[guest_mem] ERROR: Slot not found at GPA ");
        serial_print_hex(gpa_base);
        serial_print("\n");
        return -ENOENT;
    }

    serial_print("[guest_mem] Removing slot ");
    serial_print_hex(slot->slot_id);
    serial_print(" at GPA ");
    serial_print_hex(gpa_base);
    serial_print("\n");

    /* Free dirty bitmap */
    free_dirty_bitmap(slot);

    /* Deactivate */
    slot->active = false;
    ctx->num_slots--;

    recalculate_stats(ctx);

    gmem_spin_unlock(&ctx->lock);

    return 0;
}

/**
 * guest_mem_modify_slot - Modify permissions/flags of an existing slot
 * @vmid:       Virtual machine identifier
 * @gpa_base:   Guest physical address of the slot
 * @perms:      New permission flags
 * @flags:      New slot flags
 *
 * Returns 0 on success, negative errno on error.
 */
int guest_mem_modify_slot(uint32_t vmid, uint64_t gpa_base,
                          uint32_t perms, uint32_t flags)
{
    guest_mem_context_t *ctx;
    guest_mem_slot_t *slot;
    int ret;

    gmem_spin_lock(&g_guest_mem_lock);

    ctx = find_context(vmid);
    if (!ctx) {
        gmem_spin_unlock(&g_guest_mem_lock);
        return -ENOENT;
    }

    gmem_spin_lock(&ctx->lock);
    gmem_spin_unlock(&g_guest_mem_lock);

    slot = NULL;
    for (uint32_t i = 0; i < GUEST_MEM_MAX_SLOTS; i++) {
        if (ctx->slots[i].active && ctx->slots[i].gpa_base == gpa_base) {
            slot = &ctx->slots[i];
            break;
        }
    }

    if (!slot) {
        gmem_spin_unlock(&ctx->lock);
        return -ENOENT;
    }

    slot->perms = perms;

    /* Handle dirty logging flag changes */
    bool new_dirty = (flags & GUEST_MEM_FLAG_LOG_DIRTY) != 0;
    bool old_dirty = (slot->flags & GUEST_MEM_FLAG_LOG_DIRTY) != 0;

    if (new_dirty && !old_dirty) {
        /* Enable dirty tracking */
        ret = alloc_dirty_bitmap(slot);
        if (ret < 0) {
            gmem_spin_unlock(&ctx->lock);
            return ret;
        }
    } else if (!new_dirty && old_dirty) {
        /* Disable dirty tracking */
        free_dirty_bitmap(slot);
    }

    slot->flags = flags;

    gmem_spin_unlock(&ctx->lock);

    serial_print("[guest_mem] Modified slot at GPA ");
    serial_print_hex(gpa_base);
    serial_print(" perms=");
    serial_print_hex(perms);
    serial_print(" flags=");
    serial_print_hex(flags);
    serial_print("\n");

    return 0;
}

/* ===========================================================================
 * Address Translation
 * ===========================================================================
 */

/**
 * guest_mem_gpa_to_hpa - Translate guest physical to host physical address
 * @vmid:   Virtual machine identifier
 * @gpa:    Guest physical address
 * @hpa:    Output: host physical address
 *
 * Performs a linear search through memory slots to find the mapping.
 * In a production implementation, this would use a radix tree or
 * hash table for O(1) lookup.
 *
 * Returns 0 on success, -EFAULT if not mapped.
 */
int guest_mem_gpa_to_hpa(uint32_t vmid, uint64_t gpa, uint64_t *hpa)
{
    guest_mem_context_t *ctx;
    guest_mem_slot_t *slot;

    if (!hpa) {
        return -EINVAL;
    }

    gmem_spin_lock(&g_guest_mem_lock);

    ctx = find_context(vmid);
    if (!ctx) {
        gmem_spin_unlock(&g_guest_mem_lock);
        return -ENOENT;
    }

    gmem_spin_lock(&ctx->lock);
    gmem_spin_unlock(&g_guest_mem_lock);

    ctx->translation_count++;

    slot = find_slot_for_gpa(ctx, gpa);
    if (!slot) {
        ctx->translation_misses++;
        gmem_spin_unlock(&ctx->lock);
        return -EFAULT;
    }

    /* Calculate offset within the slot */
    uint64_t offset = gpa - slot->gpa_base;
    *hpa = slot->hpa_base + offset;

    gmem_spin_unlock(&ctx->lock);

    return 0;
}

/**
 * guest_mem_gpa_to_hva - Translate guest physical address to host virtual
 * @vmid:   Virtual machine identifier
 * @gpa:    Guest physical address
 *
 * Convenience wrapper that returns a host virtual address pointer.
 * Assumes identity mapping (HPA == HVA) which is typical for
 * Type 1 hypervisors with direct-mapped physical memory.
 *
 * Returns host virtual address, or NULL if not mapped.
 */
void *guest_mem_gpa_to_hva(uint32_t vmid, uint64_t gpa)
{
    uint64_t hpa;
    int ret;

    ret = guest_mem_gpa_to_hpa(vmid, gpa, &hpa);
    if (ret < 0) {
        return NULL;
    }

    /* Identity mapping: HPA == HVA */
    return (void *)(uintptr_t)hpa;
}

/**
 * guest_mem_check_access - Verify access permissions for a GPA
 * @vmid:   Virtual machine identifier
 * @gpa:    Guest physical address
 * @size:   Access size in bytes
 * @perms:  Required permissions (MEM_PERM_READ, WRITE, EXEC)
 *
 * Checks that the entire range [gpa, gpa+size) is mapped and has
 * the required permissions.
 *
 * Returns 0 if access is permitted, -EFAULT if not mapped,
 * -EPERM if insufficient permissions.
 */
int guest_mem_check_access(uint32_t vmid, uint64_t gpa,
                           uint64_t size, uint32_t perms)
{
    guest_mem_context_t *ctx;
    guest_mem_slot_t *slot;
    uint64_t remaining = size;
    uint64_t current_gpa = gpa;

    gmem_spin_lock(&g_guest_mem_lock);

    ctx = find_context(vmid);
    if (!ctx) {
        gmem_spin_unlock(&g_guest_mem_lock);
        return -ENOENT;
    }

    gmem_spin_lock(&ctx->lock);
    gmem_spin_unlock(&g_guest_mem_lock);

    while (remaining > 0) {
        slot = find_slot_for_gpa(ctx, current_gpa);
        if (!slot) {
            gmem_spin_unlock(&ctx->lock);
            return -EFAULT;
        }

        /* Check permissions */
        if ((slot->perms & perms) != perms) {
            gmem_spin_unlock(&ctx->lock);
            return -EPERM;
        }

        /* Check read-only flag for write access */
        if ((perms & 0x2) && (slot->flags & GUEST_MEM_FLAG_READONLY)) {
            gmem_spin_unlock(&ctx->lock);
            return -EPERM;
        }

        /* How much of the access falls in this slot? */
        uint64_t slot_end = slot->gpa_base + slot->size;
        uint64_t accessible = slot_end - current_gpa;

        if (accessible >= remaining) {
            remaining = 0;
        } else {
            remaining -= accessible;
            current_gpa += accessible;
        }
    }

    gmem_spin_unlock(&ctx->lock);
    return 0;
}

/* ===========================================================================
 * Guest Memory Read/Write
 * ===========================================================================
 */

/**
 * guest_mem_read - Read from guest physical memory
 * @vmid:   Virtual machine identifier
 * @gpa:    Guest physical address to read from
 * @buf:    Buffer to read into
 * @size:   Number of bytes to read
 *
 * Copies data from guest physical memory to the provided buffer.
 * Handles reads that span multiple slots.
 *
 * Returns 0 on success, negative errno on error.
 */
int guest_mem_read(uint32_t vmid, uint64_t gpa, void *buf, size_t size)
{
    uint8_t *dst = (uint8_t *)buf;
    size_t remaining = size;
    uint64_t current_gpa = gpa;

    if (!buf || size == 0) {
        return -EINVAL;
    }

    while (remaining > 0) {
        void *hva = guest_mem_gpa_to_hva(vmid, current_gpa);
        if (!hva) {
            /* Check if it's an MMIO region */
            guest_mem_context_t *ctx;
            gmem_spin_lock(&g_guest_mem_lock);
            ctx = find_context(vmid);
            if (ctx) {
                gmem_spin_lock(&ctx->lock);
                gmem_spin_unlock(&g_guest_mem_lock);

                guest_mmio_region_t *mmio =
                    find_mmio_for_gpa(ctx, current_gpa);
                if (mmio && mmio->read) {
                    uint32_t chunk = (remaining < 8) ?
                                     (uint32_t)remaining : 8;
                    int ret = mmio->read(mmio->opaque, current_gpa,
                                         dst, chunk);
                    gmem_spin_unlock(&ctx->lock);
                    if (ret < 0) {
                        return ret;
                    }
                    dst += chunk;
                    current_gpa += chunk;
                    remaining -= chunk;
                    continue;
                }
                gmem_spin_unlock(&ctx->lock);
            } else {
                gmem_spin_unlock(&g_guest_mem_lock);
            }
            return -EFAULT;
        }

        /* Calculate how much we can copy from this slot */
        guest_mem_context_t *ctx2;
        gmem_spin_lock(&g_guest_mem_lock);
        ctx2 = find_context(vmid);
        uint64_t chunk = remaining;

        if (ctx2) {
            gmem_spin_lock(&ctx2->lock);
            gmem_spin_unlock(&g_guest_mem_lock);

            guest_mem_slot_t *slot = find_slot_for_gpa(ctx2, current_gpa);
            if (slot) {
                uint64_t slot_remaining =
                    (slot->gpa_base + slot->size) - current_gpa;
                if (chunk > slot_remaining) {
                    chunk = slot_remaining;
                }
            }
            gmem_spin_unlock(&ctx2->lock);
        } else {
            gmem_spin_unlock(&g_guest_mem_lock);
        }

        memcpy(dst, hva, chunk);
        dst += chunk;
        current_gpa += chunk;
        remaining -= chunk;
    }

    return 0;
}

/**
 * guest_mem_write - Write to guest physical memory
 * @vmid:   Virtual machine identifier
 * @gpa:    Guest physical address to write to
 * @buf:    Buffer containing data to write
 * @size:   Number of bytes to write
 *
 * Copies data from the provided buffer to guest physical memory.
 * Handles writes that span multiple slots and marks dirty pages.
 *
 * Returns 0 on success, negative errno on error.
 */
int guest_mem_write(uint32_t vmid, uint64_t gpa, const void *buf, size_t size)
{
    const uint8_t *src = (const uint8_t *)buf;
    size_t remaining = size;
    uint64_t current_gpa = gpa;

    if (!buf || size == 0) {
        return -EINVAL;
    }

    while (remaining > 0) {
        void *hva = guest_mem_gpa_to_hva(vmid, current_gpa);
        if (!hva) {
            /* Check if it's an MMIO region */
            guest_mem_context_t *ctx;
            gmem_spin_lock(&g_guest_mem_lock);
            ctx = find_context(vmid);
            if (ctx) {
                gmem_spin_lock(&ctx->lock);
                gmem_spin_unlock(&g_guest_mem_lock);

                guest_mmio_region_t *mmio =
                    find_mmio_for_gpa(ctx, current_gpa);
                if (mmio && mmio->write) {
                    uint32_t chunk = (remaining < 8) ?
                                     (uint32_t)remaining : 8;
                    int ret = mmio->write(mmio->opaque, current_gpa,
                                          src, chunk);
                    gmem_spin_unlock(&ctx->lock);
                    if (ret < 0) {
                        return ret;
                    }
                    src += chunk;
                    current_gpa += chunk;
                    remaining -= chunk;
                    continue;
                }
                gmem_spin_unlock(&ctx->lock);
            } else {
                gmem_spin_unlock(&g_guest_mem_lock);
            }
            return -EFAULT;
        }

        /* Calculate chunk size and perform the write */
        guest_mem_context_t *ctx2;
        gmem_spin_lock(&g_guest_mem_lock);
        ctx2 = find_context(vmid);
        uint64_t chunk = remaining;

        if (ctx2) {
            gmem_spin_lock(&ctx2->lock);
            gmem_spin_unlock(&g_guest_mem_lock);

            guest_mem_slot_t *slot = find_slot_for_gpa(ctx2, current_gpa);
            if (slot) {
                /* Check write permission */
                if (slot->flags & GUEST_MEM_FLAG_READONLY) {
                    gmem_spin_unlock(&ctx2->lock);
                    return -EPERM;
                }

                uint64_t slot_remaining =
                    (slot->gpa_base + slot->size) - current_gpa;
                if (chunk > slot_remaining) {
                    chunk = slot_remaining;
                }

                /* Mark pages as dirty */
                if (slot->dirty_bitmap &&
                    (slot->flags & GUEST_MEM_FLAG_LOG_DIRTY)) {
                    uint64_t page_start =
                        (current_gpa - slot->gpa_base) / PAGE_SIZE;
                    uint64_t page_end =
                        (current_gpa + chunk - 1 - slot->gpa_base) /
                        PAGE_SIZE;

                    for (uint64_t p = page_start; p <= page_end; p++) {
                        uint64_t byte_idx = p / 8;
                        uint8_t bit_mask = (uint8_t)(1 << (p % 8));
                        if (!(slot->dirty_bitmap[byte_idx] & bit_mask)) {
                            slot->dirty_bitmap[byte_idx] |= bit_mask;
                            slot->dirty_count++;
                        }
                    }
                }
            }
            gmem_spin_unlock(&ctx2->lock);
        } else {
            gmem_spin_unlock(&g_guest_mem_lock);
        }

        memcpy(hva, src, chunk);
        src += chunk;
        current_gpa += chunk;
        remaining -= chunk;
    }

    return 0;
}

/* ===========================================================================
 * Dirty Page Tracking
 * ===========================================================================
 */

/**
 * guest_mem_set_dirty_logging - Enable/disable dirty page logging
 * @vmid:   Virtual machine identifier
 * @enable: true to enable, false to disable
 *
 * When enabled, all memory slots will track which pages have been
 * written to. Used for live migration precopy iterations.
 *
 * Returns 0 on success, negative errno on error.
 */
int guest_mem_set_dirty_logging(uint32_t vmid, bool enable)
{
    guest_mem_context_t *ctx;
    uint32_t i;
    int ret;

    serial_print("[guest_mem] ");
    serial_print(enable ? "Enabling" : "Disabling");
    serial_print(" dirty logging for VM ");
    serial_print_hex(vmid);
    serial_print("\n");

    gmem_spin_lock(&g_guest_mem_lock);

    ctx = find_context(vmid);
    if (!ctx) {
        gmem_spin_unlock(&g_guest_mem_lock);
        return -ENOENT;
    }

    gmem_spin_lock(&ctx->lock);
    gmem_spin_unlock(&g_guest_mem_lock);

    ctx->dirty_logging_enabled = enable;

    for (i = 0; i < GUEST_MEM_MAX_SLOTS; i++) {
        guest_mem_slot_t *slot = &ctx->slots[i];

        if (!slot->active || (slot->flags & GUEST_MEM_FLAG_MMIO)) {
            continue;
        }

        if (enable) {
            ret = alloc_dirty_bitmap(slot);
            if (ret < 0) {
                /* Rollback: free all bitmaps we just allocated */
                for (uint32_t j = 0; j < i; j++) {
                    if (ctx->slots[j].active) {
                        free_dirty_bitmap(&ctx->slots[j]);
                        ctx->slots[j].flags &= ~GUEST_MEM_FLAG_LOG_DIRTY;
                    }
                }
                ctx->dirty_logging_enabled = false;
                gmem_spin_unlock(&ctx->lock);
                return ret;
            }
            slot->flags |= GUEST_MEM_FLAG_LOG_DIRTY;
        } else {
            free_dirty_bitmap(slot);
            slot->flags &= ~GUEST_MEM_FLAG_LOG_DIRTY;
        }
    }

    gmem_spin_unlock(&ctx->lock);

    serial_print("[guest_mem] Dirty logging ");
    serial_print(enable ? "enabled" : "disabled");
    serial_print("\n");

    return 0;
}

/**
 * guest_mem_get_dirty_bitmap - Get and clear the dirty bitmap for a slot
 * @vmid:       Virtual machine identifier
 * @gpa_base:   Slot base GPA
 * @bitmap:     Output buffer for dirty bitmap
 * @bitmap_size: Size of output buffer in bytes
 * @dirty_count: Output: number of dirty pages (can be NULL)
 *
 * Copies the dirty bitmap to the provided buffer and clears the
 * internal bitmap. This is the atomic "collect" operation used
 * in each precopy iteration.
 *
 * Returns 0 on success, negative errno on error.
 */
int guest_mem_get_dirty_bitmap(uint32_t vmid, uint64_t gpa_base,
                               uint8_t *bitmap, uint64_t bitmap_size,
                               uint64_t *dirty_count)
{
    guest_mem_context_t *ctx;
    guest_mem_slot_t *slot;

    if (!bitmap) {
        return -EINVAL;
    }

    gmem_spin_lock(&g_guest_mem_lock);

    ctx = find_context(vmid);
    if (!ctx) {
        gmem_spin_unlock(&g_guest_mem_lock);
        return -ENOENT;
    }

    gmem_spin_lock(&ctx->lock);
    gmem_spin_unlock(&g_guest_mem_lock);

    /* Find the slot */
    slot = NULL;
    for (uint32_t i = 0; i < GUEST_MEM_MAX_SLOTS; i++) {
        if (ctx->slots[i].active && ctx->slots[i].gpa_base == gpa_base) {
            slot = &ctx->slots[i];
            break;
        }
    }

    if (!slot || !slot->dirty_bitmap) {
        gmem_spin_unlock(&ctx->lock);
        return -ENOENT;
    }

    /* Copy the bitmap */
    uint64_t copy_size = (bitmap_size < slot->dirty_bitmap_size) ?
                          bitmap_size : slot->dirty_bitmap_size;
    memcpy(bitmap, slot->dirty_bitmap, copy_size);

    if (dirty_count) {
        *dirty_count = slot->dirty_count;
    }

    /* Clear the bitmap for the next iteration */
    memset(slot->dirty_bitmap, 0, slot->dirty_bitmap_size);
    slot->dirty_count = 0;

    gmem_spin_unlock(&ctx->lock);

    return 0;
}

/**
 * guest_mem_mark_page_dirty - Mark a single page as dirty
 * @vmid:   Virtual machine identifier
 * @gpa:    Guest physical address of the dirty page
 *
 * Called from EPT/NPT fault handlers when a guest write is detected.
 */
void guest_mem_mark_page_dirty(uint32_t vmid, uint64_t gpa)
{
    guest_mem_context_t *ctx;
    guest_mem_slot_t *slot;

    /* Quick bail if no context (avoid lock overhead on hot path) */
    ctx = find_context(vmid);
    if (!ctx || !ctx->dirty_logging_enabled) {
        return;
    }

    gmem_spin_lock(&ctx->lock);

    slot = find_slot_for_gpa(ctx, gpa);
    if (!slot || !slot->dirty_bitmap) {
        gmem_spin_unlock(&ctx->lock);
        return;
    }

    uint64_t page_offset = (gpa - slot->gpa_base) / PAGE_SIZE;
    uint64_t byte_idx = page_offset / 8;
    uint8_t bit_mask = (uint8_t)(1 << (page_offset % 8));

    if (!(slot->dirty_bitmap[byte_idx] & bit_mask)) {
        slot->dirty_bitmap[byte_idx] |= bit_mask;
        slot->dirty_count++;
    }

    gmem_spin_unlock(&ctx->lock);
}

/* ===========================================================================
 * MMIO Region Management
 * ===========================================================================
 */

/**
 * guest_mem_register_mmio - Register an MMIO region
 * @vmid:       Virtual machine identifier
 * @gpa_base:   MMIO region start (must be page-aligned)
 * @size:       Region size in bytes
 * @read:       Read handler callback
 * @write:      Write handler callback
 * @opaque:     Device-private context
 * @name:       Region name for debugging
 *
 * MMIO regions intercept guest accesses and route them to device
 * emulation handlers instead of physical memory.
 *
 * Returns 0 on success, negative errno on error.
 */
int guest_mem_register_mmio(uint32_t vmid, uint64_t gpa_base,
                            uint64_t size, mmio_read_fn read,
                            mmio_write_fn write, void *opaque,
                            const char *name)
{
    guest_mem_context_t *ctx;
    uint32_t i;

    if (!read && !write) {
        return -EINVAL;
    }

    if (!IS_PAGE_ALIGNED(gpa_base)) {
        serial_print("[guest_mem] ERROR: MMIO base not page-aligned\n");
        return -EINVAL;
    }

    gmem_spin_lock(&g_guest_mem_lock);

    ctx = find_context(vmid);
    if (!ctx) {
        gmem_spin_unlock(&g_guest_mem_lock);
        return -ENOENT;
    }

    gmem_spin_lock(&ctx->lock);
    gmem_spin_unlock(&g_guest_mem_lock);

    /* Check for overlaps with memory slots */
    if (check_overlap_slots(ctx, gpa_base, size, -1)) {
        gmem_spin_unlock(&ctx->lock);
        serial_print("[guest_mem] ERROR: MMIO overlaps memory slot\n");
        return -EEXIST;
    }

    /* Find free MMIO slot */
    for (i = 0; i < GUEST_MEM_MAX_MMIO_REGIONS; i++) {
        if (!ctx->mmio[i].active) {
            ctx->mmio[i].gpa_base = gpa_base;
            ctx->mmio[i].size = size;
            ctx->mmio[i].read = read;
            ctx->mmio[i].write = write;
            ctx->mmio[i].opaque = opaque;
            ctx->mmio[i].name = name ? name : "unknown";
            ctx->mmio[i].active = true;
            ctx->num_mmio++;

            recalculate_stats(ctx);
            gmem_spin_unlock(&ctx->lock);

            serial_print("[guest_mem] Registered MMIO '");
            serial_print(ctx->mmio[i].name);
            serial_print("' at GPA ");
            serial_print_hex(gpa_base);
            serial_print(" size=");
            serial_print_hex(size);
            serial_print("\n");

            return 0;
        }
    }

    gmem_spin_unlock(&ctx->lock);
    serial_print("[guest_mem] ERROR: No free MMIO slots\n");
    return -ENOMEM;
}

/**
 * guest_mem_unregister_mmio - Remove an MMIO region
 * @vmid:       Virtual machine identifier
 * @gpa_base:   MMIO region start address
 *
 * Returns 0 on success, negative errno on error.
 */
int guest_mem_unregister_mmio(uint32_t vmid, uint64_t gpa_base)
{
    guest_mem_context_t *ctx;
    uint32_t i;

    gmem_spin_lock(&g_guest_mem_lock);

    ctx = find_context(vmid);
    if (!ctx) {
        gmem_spin_unlock(&g_guest_mem_lock);
        return -ENOENT;
    }

    gmem_spin_lock(&ctx->lock);
    gmem_spin_unlock(&g_guest_mem_lock);

    for (i = 0; i < GUEST_MEM_MAX_MMIO_REGIONS; i++) {
        if (ctx->mmio[i].active && ctx->mmio[i].gpa_base == gpa_base) {
            serial_print("[guest_mem] Unregistered MMIO '");
            serial_print(ctx->mmio[i].name);
            serial_print("'\n");

            ctx->mmio[i].active = false;
            ctx->num_mmio--;
            recalculate_stats(ctx);

            gmem_spin_unlock(&ctx->lock);
            return 0;
        }
    }

    gmem_spin_unlock(&ctx->lock);
    return -ENOENT;
}

/**
 * guest_mem_is_mmio - Check if a GPA falls in an MMIO region
 * @vmid:   Virtual machine identifier
 * @gpa:    Guest physical address to check
 *
 * Returns true if the address is in an MMIO region.
 */
bool guest_mem_is_mmio(uint32_t vmid, uint64_t gpa)
{
    guest_mem_context_t *ctx;
    bool is_mmio;

    gmem_spin_lock(&g_guest_mem_lock);

    ctx = find_context(vmid);
    if (!ctx) {
        gmem_spin_unlock(&g_guest_mem_lock);
        return false;
    }

    gmem_spin_lock(&ctx->lock);
    gmem_spin_unlock(&g_guest_mem_lock);

    is_mmio = (find_mmio_for_gpa(ctx, gpa) != NULL);

    gmem_spin_unlock(&ctx->lock);

    return is_mmio;
}

/* ===========================================================================
 * Debug and Diagnostics
 * ===========================================================================
 */

/**
 * guest_mem_dump - Dump guest memory layout for debugging
 * @vmid:   Virtual machine identifier
 */
void guest_mem_dump(uint32_t vmid)
{
    guest_mem_context_t *ctx;
    uint32_t i;

    gmem_spin_lock(&g_guest_mem_lock);

    ctx = find_context(vmid);
    if (!ctx) {
        gmem_spin_unlock(&g_guest_mem_lock);
        serial_print("[guest_mem] No context for VM ");
        serial_print_hex(vmid);
        serial_print("\n");
        return;
    }

    gmem_spin_lock(&ctx->lock);
    gmem_spin_unlock(&g_guest_mem_lock);

    serial_print("\n[guest_mem] Memory layout for VM ");
    serial_print_hex(vmid);
    serial_print(":\n");
    serial_print("  Total RAM: ");
    serial_print_hex(ctx->total_ram_bytes);
    serial_print(" bytes (");
    serial_print_hex(ctx->total_ram_pages);
    serial_print(" pages)\n");
    serial_print("  Dirty logging: ");
    serial_print(ctx->dirty_logging_enabled ? "enabled" : "disabled");
    serial_print("\n  Translations: ");
    serial_print_hex(ctx->translation_count);
    serial_print(" (misses: ");
    serial_print_hex(ctx->translation_misses);
    serial_print(")\n\n");

    /* Dump memory slots */
    serial_print("  Memory Slots (");
    serial_print_hex(ctx->num_slots);
    serial_print("):\n");

    for (i = 0; i < GUEST_MEM_MAX_SLOTS; i++) {
        guest_mem_slot_t *slot = &ctx->slots[i];
        if (!slot->active) {
            continue;
        }

        serial_print("    [");
        serial_print_hex(slot->slot_id);
        serial_print("] GPA=");
        serial_print_hex(slot->gpa_base);
        serial_print(" -> HPA=");
        serial_print_hex(slot->hpa_base);
        serial_print(" size=");
        serial_print_hex(slot->size);
        serial_print(" perms=");
        serial_print_hex(slot->perms);

        if (slot->flags & GUEST_MEM_FLAG_READONLY) {
            serial_print(" [RO]");
        }
        if (slot->flags & GUEST_MEM_FLAG_LOG_DIRTY) {
            serial_print(" [DIRTY:");
            serial_print_hex(slot->dirty_count);
            serial_print("]");
        }
        if (slot->flags & GUEST_MEM_FLAG_ROM) {
            serial_print(" [ROM]");
        }
        serial_print("\n");
    }

    /* Dump MMIO regions */
    serial_print("\n  MMIO Regions (");
    serial_print_hex(ctx->num_mmio);
    serial_print("):\n");

    for (i = 0; i < GUEST_MEM_MAX_MMIO_REGIONS; i++) {
        guest_mmio_region_t *mmio = &ctx->mmio[i];
        if (!mmio->active) {
            continue;
        }

        serial_print("    '");
        serial_print(mmio->name);
        serial_print("' GPA=");
        serial_print_hex(mmio->gpa_base);
        serial_print(" size=");
        serial_print_hex(mmio->size);
        serial_print("\n");
    }

    serial_print("\n");

    gmem_spin_unlock(&ctx->lock);
}

/* ===========================================================================
 * Subsystem Init/Shutdown
 * ===========================================================================
 */

/**
 * guest_mem_subsystem_init - Initialize the guest memory subsystem
 *
 * Returns 0 on success.
 */
int guest_mem_subsystem_init(void)
{
    serial_print("[guest_mem] Initializing guest memory subsystem...\n");

    memset(g_guest_mem, 0, sizeof(g_guest_mem));
    g_guest_mem_lock = 0;

    serial_print("[guest_mem] Guest memory subsystem initialized (max VMs: ");
    serial_print_hex(GUEST_MEM_MAX_CONTEXTS);
    serial_print(", max slots/VM: ");
    serial_print_hex(GUEST_MEM_MAX_SLOTS);
    serial_print(")\n");

    return 0;
}

/**
 * guest_mem_subsystem_shutdown - Shutdown the guest memory subsystem
 */
void guest_mem_subsystem_shutdown(void)
{
    uint32_t i;

    serial_print("[guest_mem] Shutting down guest memory subsystem...\n");

    for (i = 0; i < GUEST_MEM_MAX_CONTEXTS; i++) {
        if (g_guest_mem[i].in_use) {
            guest_mem_destroy(g_guest_mem[i].vmid);
        }
    }

    serial_print("[guest_mem] Guest memory subsystem shutdown complete\n");
}
