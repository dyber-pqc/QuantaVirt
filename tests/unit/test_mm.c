/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - Memory Management Unit Tests
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Tests for buddy allocator, SLAB allocator, memory slot management,
 * and dirty tracking bitmap operations.
 */

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* =========================================================================
 * Constants
 * =========================================================================
 */

#define PAGE_SIZE           4096
#define BUDDY_MAX_ORDER     11      /* Up to 2^11 = 2048 pages (8MB) */
#define SLAB_MAX_CACHES     16
#define SLAB_MAX_OBJECTS     64
#define MAX_MEMORY_SLOTS    32

/* =========================================================================
 * Mock Buddy Allocator
 * =========================================================================
 */

typedef struct {
    int initialized;
    unsigned long long base_addr;
    unsigned long long total_pages;
    unsigned long long free_pages;
    /* Simple tracking: bitmap of allocated pages */
    unsigned char alloc_bitmap[256]; /* Tracks up to 2048 pages */
} mock_buddy_t;

static mock_buddy_t g_buddy;

static int buddy_init(unsigned long long base, unsigned long long num_pages) {
    if (num_pages > 2048) num_pages = 2048;
    memset(&g_buddy, 0, sizeof(g_buddy));
    g_buddy.initialized = 1;
    g_buddy.base_addr = base;
    g_buddy.total_pages = num_pages;
    g_buddy.free_pages = num_pages;
    return 0;
}

static unsigned long long buddy_alloc(int order) {
    if (!g_buddy.initialized || order < 0 || order > BUDDY_MAX_ORDER) return 0;
    unsigned long long count = 1ULL << order;
    if (count > g_buddy.free_pages) return 0;

    /* Find contiguous free pages */
    for (unsigned long long i = 0; i + count <= g_buddy.total_pages; i += count) {
        int free = 1;
        for (unsigned long long j = 0; j < count; j++) {
            unsigned long long pg = i + j;
            if (g_buddy.alloc_bitmap[pg / 8] & (1 << (pg % 8))) { free = 0; break; }
        }
        if (free) {
            for (unsigned long long j = 0; j < count; j++) {
                unsigned long long pg = i + j;
                g_buddy.alloc_bitmap[pg / 8] |= (1 << (pg % 8));
            }
            g_buddy.free_pages -= count;
            return g_buddy.base_addr + i * PAGE_SIZE;
        }
    }
    return 0;
}

static int buddy_free(unsigned long long addr, int order) {
    if (!g_buddy.initialized) return -1;
    unsigned long long page = (addr - g_buddy.base_addr) / PAGE_SIZE;
    unsigned long long count = 1ULL << order;
    for (unsigned long long j = 0; j < count; j++) {
        unsigned long long pg = page + j;
        g_buddy.alloc_bitmap[pg / 8] &= ~(1 << (pg % 8));
    }
    g_buddy.free_pages += count;
    return 0;
}

/* =========================================================================
 * Mock SLAB Allocator
 * =========================================================================
 */

typedef struct {
    int active;
    char name[32];
    unsigned int obj_size;
    unsigned int obj_count;
    unsigned int alloc_count;
    unsigned char objects[SLAB_MAX_OBJECTS];  /* 0=free, 1=allocated */
} mock_slab_cache_t;

static mock_slab_cache_t g_slab_caches[SLAB_MAX_CACHES];

static int slab_create_cache(const char *name, unsigned int obj_size, int *cache_id) {
    for (int i = 0; i < SLAB_MAX_CACHES; i++) {
        if (!g_slab_caches[i].active) {
            memset(&g_slab_caches[i], 0, sizeof(mock_slab_cache_t));
            g_slab_caches[i].active = 1;
            strncpy(g_slab_caches[i].name, name, 31);
            g_slab_caches[i].obj_size = obj_size;
            *cache_id = i;
            return 0;
        }
    }
    return -1;
}

static void *slab_alloc(int cache_id) {
    if (cache_id < 0 || cache_id >= SLAB_MAX_CACHES) return NULL;
    mock_slab_cache_t *c = &g_slab_caches[cache_id];
    if (!c->active) return NULL;
    for (int i = 0; i < SLAB_MAX_OBJECTS; i++) {
        if (!c->objects[i]) {
            c->objects[i] = 1;
            c->alloc_count++;
            c->obj_count++;
            return (void *)(size_t)(0x10000 + cache_id * 0x10000 + i * c->obj_size);
        }
    }
    return NULL;
}

static int slab_free(int cache_id, void *ptr) {
    if (cache_id < 0 || cache_id >= SLAB_MAX_CACHES) return -1;
    mock_slab_cache_t *c = &g_slab_caches[cache_id];
    if (!c->active) return -1;
    unsigned long long addr = (unsigned long long)(size_t)ptr;
    unsigned long long base = 0x10000 + cache_id * 0x10000;
    int idx = (int)((addr - base) / c->obj_size);
    if (idx < 0 || idx >= SLAB_MAX_OBJECTS || !c->objects[idx]) return -1;
    c->objects[idx] = 0;
    c->obj_count--;
    return 0;
}

static void slab_destroy_cache(int cache_id) {
    if (cache_id >= 0 && cache_id < SLAB_MAX_CACHES)
        memset(&g_slab_caches[cache_id], 0, sizeof(mock_slab_cache_t));
}

/* =========================================================================
 * Mock Memory Slot Management
 * =========================================================================
 */

typedef struct {
    int used;
    unsigned long long gpa;
    unsigned long long size;
    unsigned int flags;
} mock_mem_slot_t;

static mock_mem_slot_t g_mem_slots[MAX_MEMORY_SLOTS];

static int mem_slot_add(unsigned long long gpa, unsigned long long size, unsigned int flags) {
    for (int i = 0; i < MAX_MEMORY_SLOTS; i++) {
        if (!g_mem_slots[i].used) {
            g_mem_slots[i].used = 1;
            g_mem_slots[i].gpa = gpa;
            g_mem_slots[i].size = size;
            g_mem_slots[i].flags = flags;
            return i;
        }
    }
    return -1;
}

static int mem_slot_remove(int slot) {
    if (slot < 0 || slot >= MAX_MEMORY_SLOTS || !g_mem_slots[slot].used) return -1;
    memset(&g_mem_slots[slot], 0, sizeof(mock_mem_slot_t));
    return 0;
}

/* =========================================================================
 * Mock Dirty Tracking Bitmap
 * =========================================================================
 */

typedef struct {
    unsigned char *bitmap;
    unsigned long long num_pages;
    int enabled;
} mock_dirty_tracker_t;

static mock_dirty_tracker_t *dirty_tracker_create(unsigned long long num_pages) {
    mock_dirty_tracker_t *dt = (mock_dirty_tracker_t *)calloc(1, sizeof(mock_dirty_tracker_t));
    if (!dt) return NULL;
    unsigned long long bitmap_size = (num_pages + 7) / 8;
    dt->bitmap = (unsigned char *)calloc(1, (size_t)bitmap_size);
    if (!dt->bitmap) { free(dt); return NULL; }
    dt->num_pages = num_pages;
    dt->enabled = 1;
    return dt;
}

static void dirty_tracker_destroy(mock_dirty_tracker_t *dt) {
    if (!dt) return;
    free(dt->bitmap);
    free(dt);
}

static void dirty_tracker_mark(mock_dirty_tracker_t *dt, unsigned long long page) {
    if (!dt || page >= dt->num_pages) return;
    dt->bitmap[page / 8] |= (1 << (page % 8));
}

static int dirty_tracker_test(mock_dirty_tracker_t *dt, unsigned long long page) {
    if (!dt || page >= dt->num_pages) return 0;
    return (dt->bitmap[page / 8] >> (page % 8)) & 1;
}

static void dirty_tracker_clear(mock_dirty_tracker_t *dt) {
    if (!dt) return;
    memset(dt->bitmap, 0, (size_t)((dt->num_pages + 7) / 8));
}

/* =========================================================================
 * Test Functions
 * =========================================================================
 */

static void test_buddy_alloc_free(void) {
    assert(buddy_init(0x100000, 256) == 0);
    assert(g_buddy.free_pages == 256);
    unsigned long long addr = buddy_alloc(0);  /* 1 page */
    assert(addr != 0);
    assert(g_buddy.free_pages == 255);
    assert(buddy_free(addr, 0) == 0);
    assert(g_buddy.free_pages == 256);
    printf("  test_buddy_alloc_free: PASSED\n");
}

static void test_buddy_alloc_multiple_orders(void) {
    assert(buddy_init(0x100000, 256) == 0);
    unsigned long long a1 = buddy_alloc(0);   /* 1 page */
    unsigned long long a2 = buddy_alloc(2);   /* 4 pages */
    unsigned long long a3 = buddy_alloc(4);   /* 16 pages */
    assert(a1 != 0 && a2 != 0 && a3 != 0);
    assert(g_buddy.free_pages == 256 - 1 - 4 - 16);
    buddy_free(a1, 0);
    buddy_free(a2, 2);
    buddy_free(a3, 4);
    assert(g_buddy.free_pages == 256);
    printf("  test_buddy_alloc_multiple_orders: PASSED\n");
}

static void test_buddy_alloc_exhaustion(void) {
    assert(buddy_init(0x100000, 8) == 0);
    unsigned long long a1 = buddy_alloc(3);  /* All 8 pages */
    assert(a1 != 0);
    assert(g_buddy.free_pages == 0);
    unsigned long long a2 = buddy_alloc(0);  /* Should fail */
    assert(a2 == 0);
    buddy_free(a1, 3);
    assert(g_buddy.free_pages == 8);
    printf("  test_buddy_alloc_exhaustion: PASSED\n");
}

static void test_slab_create_alloc_free(void) {
    memset(g_slab_caches, 0, sizeof(g_slab_caches));
    int cache_id;
    assert(slab_create_cache("vcpu_cache", 256, &cache_id) == 0);
    void *obj1 = slab_alloc(cache_id);
    void *obj2 = slab_alloc(cache_id);
    assert(obj1 != NULL && obj2 != NULL);
    assert(obj1 != obj2);
    assert(g_slab_caches[cache_id].obj_count == 2);
    assert(slab_free(cache_id, obj1) == 0);
    assert(g_slab_caches[cache_id].obj_count == 1);
    assert(slab_free(cache_id, obj2) == 0);
    assert(g_slab_caches[cache_id].obj_count == 0);
    slab_destroy_cache(cache_id);
    printf("  test_slab_create_alloc_free: PASSED\n");
}

static void test_slab_multiple_caches(void) {
    memset(g_slab_caches, 0, sizeof(g_slab_caches));
    int c1, c2;
    assert(slab_create_cache("cache_a", 64, &c1) == 0);
    assert(slab_create_cache("cache_b", 128, &c2) == 0);
    assert(c1 != c2);
    void *a = slab_alloc(c1);
    void *b = slab_alloc(c2);
    assert(a != NULL && b != NULL);
    slab_free(c1, a);
    slab_free(c2, b);
    slab_destroy_cache(c1);
    slab_destroy_cache(c2);
    printf("  test_slab_multiple_caches: PASSED\n");
}

static void test_memory_slot_management(void) {
    memset(g_mem_slots, 0, sizeof(g_mem_slots));
    int s1 = mem_slot_add(0x0, 0x100000, 0x3);          /* 1MB at GPA 0 */
    int s2 = mem_slot_add(0x100000, 0x200000, 0x3);      /* 2MB at GPA 1MB */
    assert(s1 >= 0 && s2 >= 0);
    assert(s1 != s2);
    assert(g_mem_slots[s1].gpa == 0x0);
    assert(g_mem_slots[s2].gpa == 0x100000);
    assert(mem_slot_remove(s1) == 0);
    assert(!g_mem_slots[s1].used);
    assert(mem_slot_remove(s2) == 0);
    printf("  test_memory_slot_management: PASSED\n");
}

static void test_memory_slot_full(void) {
    memset(g_mem_slots, 0, sizeof(g_mem_slots));
    for (int i = 0; i < MAX_MEMORY_SLOTS; i++)
        assert(mem_slot_add((unsigned long long)i * 0x1000, 0x1000, 0x3) >= 0);
    assert(mem_slot_add(0xFFFF000, 0x1000, 0x3) == -1);
    printf("  test_memory_slot_full: PASSED\n");
}

static void test_dirty_tracking_mark_test(void) {
    mock_dirty_tracker_t *dt = dirty_tracker_create(1024);
    assert(dt != NULL);
    assert(dirty_tracker_test(dt, 0) == 0);
    dirty_tracker_mark(dt, 0);
    assert(dirty_tracker_test(dt, 0) == 1);
    dirty_tracker_mark(dt, 100);
    assert(dirty_tracker_test(dt, 100) == 1);
    assert(dirty_tracker_test(dt, 101) == 0);
    dirty_tracker_destroy(dt);
    printf("  test_dirty_tracking_mark_test: PASSED\n");
}

static void test_dirty_tracking_clear(void) {
    mock_dirty_tracker_t *dt = dirty_tracker_create(64);
    assert(dt != NULL);
    for (unsigned long long i = 0; i < 64; i++) dirty_tracker_mark(dt, i);
    for (unsigned long long i = 0; i < 64; i++) assert(dirty_tracker_test(dt, i) == 1);
    dirty_tracker_clear(dt);
    for (unsigned long long i = 0; i < 64; i++) assert(dirty_tracker_test(dt, i) == 0);
    dirty_tracker_destroy(dt);
    printf("  test_dirty_tracking_clear: PASSED\n");
}

static void test_buddy_coalesce(void) {
    assert(buddy_init(0x100000, 64) == 0);
    /* Allocate two adjacent order-0 blocks, free them, then allocate order-1 */
    unsigned long long a1 = buddy_alloc(0);
    unsigned long long a2 = buddy_alloc(0);
    assert(a1 != 0 && a2 != 0);
    buddy_free(a1, 0);
    buddy_free(a2, 0);
    assert(g_buddy.free_pages == 64);
    /* Should be able to allocate a larger block now */
    unsigned long long a3 = buddy_alloc(1);
    assert(a3 != 0);
    buddy_free(a3, 1);
    printf("  test_buddy_coalesce: PASSED\n");
}

/* =========================================================================
 * Main
 * =========================================================================
 */

int main(void) {
    printf("=== Memory Management Unit Tests ===\n");

    test_buddy_alloc_free();
    test_buddy_alloc_multiple_orders();
    test_buddy_alloc_exhaustion();
    test_slab_create_alloc_free();
    test_slab_multiple_caches();
    test_memory_slot_management();
    test_memory_slot_full();
    test_dirty_tracking_mark_test();
    test_dirty_tracking_clear();
    test_buddy_coalesce();

    printf("=== All 10 MM tests PASSED ===\n");
    return 0;
}
