/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * Copyright (c) 2024 Dyber, Inc.
 *
 * QuantaVirt Hypervisor - Hash Table Implementation
 *
 * Open-addressing hash table with linear probing for fast key-value
 * lookups. Used for VM ID -> VM mapping, device registration, and
 * other associative data structures in the hypervisor.
 */

#include <quantavirt/types.h>

/* ===========================================================================
 * Hash Table Types
 * =========================================================================== */

#define HT_INITIAL_CAPACITY   64
#define HT_LOAD_FACTOR_NUM    3    /* Resize when load > 75% */
#define HT_LOAD_FACTOR_DEN    4
#define HT_DELETED_KEY        UINT64_MAX
#define HT_EMPTY_KEY          (UINT64_MAX - 1)

typedef struct ht_entry {
    uint64_t key;
    void *value;
} ht_entry_t;

typedef struct hashtable {
    ht_entry_t *entries;
    uint32_t capacity;
    uint32_t count;
    uint32_t deleted_count;
    uint32_t mask;    /* capacity - 1 for fast modulo */
} hashtable_t;

/* Forward declarations for external memory functions */
extern void *_kzalloc(size_t size);
#define kzalloc(size, ...) _kzalloc(size)
extern void kfree(void *ptr);

#define GFP_KERNEL 0

/* ===========================================================================
 * Hash Function (FNV-1a variant for uint64 keys)
 * =========================================================================== */

static inline uint32_t ht_hash(uint64_t key, uint32_t mask)
{
    /* FNV-1a hash adapted for 64-bit keys */
    uint64_t hash = 0xcbf29ce484222325ULL;

    hash ^= key;
    hash *= 0x100000001b3ULL;
    hash ^= key >> 32;
    hash *= 0x100000001b3ULL;

    /* Finalizer: mix the bits */
    hash ^= hash >> 33;
    hash *= 0xff51afd7ed558ccdULL;
    hash ^= hash >> 33;

    return (uint32_t)(hash & mask);
}

/* ===========================================================================
 * Internal Operations
 * =========================================================================== */

/**
 * ht_find_slot - Find the slot for a key
 * @ht: Hash table
 * @key: Key to find
 * @for_insert: If true, return first available slot (empty or deleted)
 *
 * Returns index of the slot, or capacity if not found (lookup only).
 */
static uint32_t ht_find_slot(hashtable_t *ht, uint64_t key, bool for_insert)
{
    uint32_t idx = ht_hash(key, ht->mask);
    uint32_t first_deleted = ht->capacity;
    uint32_t i;

    for (i = 0; i < ht->capacity; i++) {
        uint32_t probe = (idx + i) & ht->mask;
        ht_entry_t *entry = &ht->entries[probe];

        if (entry->key == HT_EMPTY_KEY) {
            /* Empty slot: key not in table */
            if (for_insert) {
                return (first_deleted < ht->capacity) ?
                       first_deleted : probe;
            }
            return ht->capacity;
        }

        if (entry->key == HT_DELETED_KEY) {
            if (for_insert && first_deleted == ht->capacity)
                first_deleted = probe;
            continue;
        }

        if (entry->key == key)
            return probe;
    }

    /* Table is full (should not happen with proper load factor) */
    if (for_insert && first_deleted < ht->capacity)
        return first_deleted;

    return ht->capacity;
}

/**
 * ht_resize - Grow the hash table
 * @ht: Hash table to resize
 * @new_capacity: New capacity (must be power of 2)
 *
 * Returns 0 on success, -ENOMEM on allocation failure.
 */
static int ht_resize(hashtable_t *ht, uint32_t new_capacity)
{
    ht_entry_t *old_entries = ht->entries;
    uint32_t old_capacity = ht->capacity;
    ht_entry_t *new_entries;
    uint32_t i;

    new_entries = kzalloc(new_capacity * sizeof(ht_entry_t), GFP_KERNEL);
    if (!new_entries)
        return -12; /* -ENOMEM */

    /* Initialize all entries as empty */
    for (i = 0; i < new_capacity; i++)
        new_entries[i].key = HT_EMPTY_KEY;

    /* Update table metadata */
    ht->entries = new_entries;
    ht->capacity = new_capacity;
    ht->mask = new_capacity - 1;
    ht->count = 0;
    ht->deleted_count = 0;

    /* Rehash all existing entries */
    for (i = 0; i < old_capacity; i++) {
        if (old_entries[i].key != HT_EMPTY_KEY &&
            old_entries[i].key != HT_DELETED_KEY) {
            uint32_t slot = ht_find_slot(ht, old_entries[i].key, true);
            ht->entries[slot].key = old_entries[i].key;
            ht->entries[slot].value = old_entries[i].value;
            ht->count++;
        }
    }

    kfree(old_entries);
    return 0;
}

/**
 * ht_needs_resize - Check if table needs to grow
 */
static inline bool ht_needs_resize(hashtable_t *ht)
{
    uint32_t used = ht->count + ht->deleted_count;
    return used * HT_LOAD_FACTOR_DEN >= ht->capacity * HT_LOAD_FACTOR_NUM;
}

/* ===========================================================================
 * Public API
 * =========================================================================== */

/**
 * hashtable_init - Initialize a hash table
 * @ht: Hash table to initialize
 * @initial_capacity: Initial capacity (rounded up to power of 2, 0 for default)
 *
 * Returns 0 on success, -ENOMEM on allocation failure.
 */
int hashtable_init(hashtable_t *ht, uint32_t initial_capacity)
{
    uint32_t capacity = HT_INITIAL_CAPACITY;
    uint32_t i;

    /* Round up to next power of 2 */
    if (initial_capacity > 0) {
        capacity = 1;
        while (capacity < initial_capacity)
            capacity <<= 1;
    }

    ht->entries = kzalloc(capacity * sizeof(ht_entry_t), GFP_KERNEL);
    if (!ht->entries)
        return -12; /* -ENOMEM */

    for (i = 0; i < capacity; i++)
        ht->entries[i].key = HT_EMPTY_KEY;

    ht->capacity = capacity;
    ht->count = 0;
    ht->deleted_count = 0;
    ht->mask = capacity - 1;

    return 0;
}

/**
 * hashtable_destroy - Free hash table resources
 * @ht: Hash table to destroy
 *
 * Does NOT free the values stored in the table.
 */
void hashtable_destroy(hashtable_t *ht)
{
    if (ht->entries) {
        kfree(ht->entries);
        ht->entries = NULL;
    }
    ht->capacity = 0;
    ht->count = 0;
    ht->deleted_count = 0;
}

/**
 * hashtable_insert - Insert a key-value pair
 * @ht: Hash table
 * @key: Key (must not be HT_EMPTY_KEY or HT_DELETED_KEY)
 * @value: Value pointer
 *
 * Returns 0 on success, -EEXIST if key already exists, -ENOMEM on failure.
 */
int hashtable_insert(hashtable_t *ht, uint64_t key, void *value)
{
    uint32_t slot;

    if (key == HT_EMPTY_KEY || key == HT_DELETED_KEY)
        return -22; /* -EINVAL */

    /* Check if we need to resize */
    if (ht_needs_resize(ht)) {
        int ret = ht_resize(ht, ht->capacity * 2);
        if (ret < 0)
            return ret;
    }

    slot = ht_find_slot(ht, key, true);
    if (slot >= ht->capacity)
        return -12; /* -ENOMEM (should not happen) */

    /* Check for duplicate */
    if (ht->entries[slot].key == key)
        return -17; /* -EEXIST */

    if (ht->entries[slot].key == HT_DELETED_KEY)
        ht->deleted_count--;

    ht->entries[slot].key = key;
    ht->entries[slot].value = value;
    ht->count++;

    return 0;
}

/**
 * hashtable_lookup - Look up a value by key
 * @ht: Hash table
 * @key: Key to find
 *
 * Returns the value pointer, or NULL if key not found.
 */
void *hashtable_lookup(hashtable_t *ht, uint64_t key)
{
    uint32_t slot;

    if (key == HT_EMPTY_KEY || key == HT_DELETED_KEY)
        return NULL;

    slot = ht_find_slot(ht, key, false);
    if (slot >= ht->capacity)
        return NULL;

    return ht->entries[slot].value;
}

/**
 * hashtable_remove - Remove a key-value pair
 * @ht: Hash table
 * @key: Key to remove
 *
 * Returns the removed value, or NULL if key not found.
 */
void *hashtable_remove(hashtable_t *ht, uint64_t key)
{
    uint32_t slot;
    void *value;

    if (key == HT_EMPTY_KEY || key == HT_DELETED_KEY)
        return NULL;

    slot = ht_find_slot(ht, key, false);
    if (slot >= ht->capacity)
        return NULL;

    value = ht->entries[slot].value;
    ht->entries[slot].key = HT_DELETED_KEY;
    ht->entries[slot].value = NULL;
    ht->count--;
    ht->deleted_count++;

    return value;
}

/**
 * hashtable_update - Update value for existing key, or insert if new
 * @ht: Hash table
 * @key: Key
 * @value: New value
 *
 * Returns the old value if key existed, or NULL if newly inserted.
 */
void *hashtable_update(hashtable_t *ht, uint64_t key, void *value)
{
    uint32_t slot;
    void *old_value;

    if (key == HT_EMPTY_KEY || key == HT_DELETED_KEY)
        return NULL;

    slot = ht_find_slot(ht, key, false);
    if (slot < ht->capacity) {
        /* Key exists: update */
        old_value = ht->entries[slot].value;
        ht->entries[slot].value = value;
        return old_value;
    }

    /* Key does not exist: insert */
    hashtable_insert(ht, key, value);
    return NULL;
}

/**
 * hashtable_contains - Check if a key exists
 * @ht: Hash table
 * @key: Key to check
 */
bool hashtable_contains(hashtable_t *ht, uint64_t key)
{
    uint32_t slot;

    if (key == HT_EMPTY_KEY || key == HT_DELETED_KEY)
        return false;

    slot = ht_find_slot(ht, key, false);
    return slot < ht->capacity;
}

/**
 * hashtable_count - Get the number of entries
 */
uint32_t hashtable_count(hashtable_t *ht)
{
    return ht->count;
}

/**
 * hashtable_empty - Check if table is empty
 */
bool hashtable_empty(hashtable_t *ht)
{
    return ht->count == 0;
}

/**
 * hashtable_clear - Remove all entries
 * @ht: Hash table to clear
 *
 * Does NOT free the values stored in the table.
 */
void hashtable_clear(hashtable_t *ht)
{
    uint32_t i;

    for (i = 0; i < ht->capacity; i++)
        ht->entries[i].key = HT_EMPTY_KEY;

    ht->count = 0;
    ht->deleted_count = 0;
}

/**
 * hashtable_iterate - Iterate over all entries
 * @ht: Hash table
 * @callback: Function called for each entry
 * @ctx: User context passed to callback
 *
 * The callback receives (key, value, ctx). Return non-zero to stop.
 * Do not modify the hash table during iteration.
 */
int hashtable_iterate(hashtable_t *ht,
                      int (*callback)(uint64_t key, void *value, void *ctx),
                      void *ctx)
{
    uint32_t i;
    int ret;

    for (i = 0; i < ht->capacity; i++) {
        if (ht->entries[i].key != HT_EMPTY_KEY &&
            ht->entries[i].key != HT_DELETED_KEY) {
            ret = callback(ht->entries[i].key,
                          ht->entries[i].value, ctx);
            if (ret != 0)
                return ret;
        }
    }

    return 0;
}
