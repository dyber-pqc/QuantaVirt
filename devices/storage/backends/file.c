/* ===========================================================================
 * QuantaVirt Hypervisor - Cached File Backend
 * File: devices/storage/backends/file.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Cached file backend with write-back and write-through modes.
 *
 * Features:
 *   - Block-level caching
 *   - Write-back and write-through modes
 *   - LRU cache eviction
 *   - Dirty block tracking
 *   - Background flush
 *   - Read-ahead
 * ===========================================================================
 */

#include "backend.h"
#include <quantavirt/debug.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/types.h>

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Forward declaration */
extern char *kstrdup(const char *s, int flags);

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

/* Cache block size */
#define CACHE_BLOCK_SIZE 65536 /* 64 KB */
#define CACHE_BLOCK_BITS 16

/* Default cache size */
#define DEFAULT_CACHE_SIZE (64 * 1024 * 1024) /* 64 MB */

/* Cache entry flags */
#define CACHE_ENTRY_VALID (1 << 0)
#define CACHE_ENTRY_DIRTY (1 << 1)
#define CACHE_ENTRY_LOCKED (1 << 2)
#define CACHE_ENTRY_READAHEAD (1 << 3)

/* Read-ahead settings */
#define READAHEAD_BLOCKS 4
#define READAHEAD_THRESHOLD 2 /* Sequential reads to trigger */

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* Cache entry */
typedef struct cache_entry {
    uint64_t block_num;    /* Block number */
    uint32_t flags;        /* Entry flags */
    uint32_t access_count; /* Access count */
    uint64_t last_access;  /* Last access time */
    uint8_t *data;         /* Block data */

    /* LRU list */
    struct cache_entry *lru_prev;
    struct cache_entry *lru_next;

    /* Hash chain */
    struct cache_entry *hash_next;
} cache_entry_t;

/* Cache statistics */
typedef struct cache_stats {
    uint64_t hits;
    uint64_t misses;
    uint64_t evictions;
    uint64_t writebacks;
    uint64_t readaheads;
} cache_stats_t;

/* File backend state */
typedef struct file_backend {
    int fd;               /* File descriptor */
    uint64_t size;        /* File size */
    uint32_t sector_size; /* Sector size */
    bool writeback;       /* Write-back mode */

    /* Cache */
    size_t cache_size;          /* Total cache size */
    size_t cache_blocks;        /* Number of cache blocks */
    cache_entry_t *entries;     /* Cache entries array */
    cache_entry_t **hash_table; /* Hash table */
    size_t hash_size;           /* Hash table size */

    /* LRU list */
    cache_entry_t *lru_head; /* Most recently used */
    cache_entry_t *lru_tail; /* Least recently used */

    /* Free list */
    cache_entry_t *free_list;

    /* Read-ahead tracking */
    uint64_t last_block;
    int seq_count;

    /* Statistics */
    cache_stats_t cache_stats;

    /* Access counter for LRU */
    uint64_t access_time;

} file_backend_t;

/* ===========================================================================
 * Hash Table Operations
 * ===========================================================================
 */

static inline size_t cache_hash(uint64_t block_num, size_t hash_size) {
    return (block_num * 2654435761ULL) % hash_size;
}

static cache_entry_t *cache_lookup(file_backend_t *fb, uint64_t block_num) {
    size_t idx = cache_hash(block_num, fb->hash_size);
    cache_entry_t *entry = fb->hash_table[idx];

    while (entry) {
        if (entry->block_num == block_num &&
            (entry->flags & CACHE_ENTRY_VALID)) {
            return entry;
        }
        entry = entry->hash_next;
    }
    return NULL;
}

static void cache_hash_insert(file_backend_t *fb, cache_entry_t *entry) {
    size_t idx = cache_hash(entry->block_num, fb->hash_size);
    entry->hash_next = fb->hash_table[idx];
    fb->hash_table[idx] = entry;
}

static void cache_hash_remove(file_backend_t *fb, cache_entry_t *entry) {
    size_t idx = cache_hash(entry->block_num, fb->hash_size);
    cache_entry_t **pp = &fb->hash_table[idx];

    while (*pp) {
        if (*pp == entry) {
            *pp = entry->hash_next;
            entry->hash_next = NULL;
            return;
        }
        pp = &(*pp)->hash_next;
    }
}

/* ===========================================================================
 * LRU List Operations
 * ===========================================================================
 */

static void lru_remove(file_backend_t *fb, cache_entry_t *entry) {
    if (entry->lru_prev) {
        entry->lru_prev->lru_next = entry->lru_next;
    } else {
        fb->lru_head = entry->lru_next;
    }

    if (entry->lru_next) {
        entry->lru_next->lru_prev = entry->lru_prev;
    } else {
        fb->lru_tail = entry->lru_prev;
    }

    entry->lru_prev = entry->lru_next = NULL;
}

static void lru_insert_head(file_backend_t *fb, cache_entry_t *entry) {
    entry->lru_prev = NULL;
    entry->lru_next = fb->lru_head;

    if (fb->lru_head) {
        fb->lru_head->lru_prev = entry;
    }
    fb->lru_head = entry;

    if (!fb->lru_tail) {
        fb->lru_tail = entry;
    }
}

static void lru_touch(file_backend_t *fb, cache_entry_t *entry) {
    lru_remove(fb, entry);
    lru_insert_head(fb, entry);
    entry->last_access = ++fb->access_time;
}

/* ===========================================================================
 * Cache Entry Management
 * ===========================================================================
 */

static int cache_flush_entry(file_backend_t *fb, cache_entry_t *entry) {
    if (!(entry->flags & CACHE_ENTRY_DIRTY))
        return 0;

    uint64_t offset = entry->block_num * CACHE_BLOCK_SIZE;
    size_t len = CACHE_BLOCK_SIZE;

    /* Adjust for last block */
    if (offset + len > fb->size) {
        len = fb->size - offset;
    }

    ssize_t ret = pwrite(fb->fd, entry->data, len, offset);
    if (ret < 0)
        return -errno;

    entry->flags &= ~CACHE_ENTRY_DIRTY;
    fb->cache_stats.writebacks++;
    return 0;
}

static cache_entry_t *cache_get_free_entry(file_backend_t *fb) {
    cache_entry_t *entry;

    /* Try free list */
    if (fb->free_list) {
        entry = fb->free_list;
        fb->free_list = entry->lru_next;
        entry->lru_next = NULL;
        return entry;
    }

    /* Evict LRU entry */
    entry = fb->lru_tail;
    while (entry) {
        if (!(entry->flags & CACHE_ENTRY_LOCKED)) {
            /* Flush if dirty */
            if (entry->flags & CACHE_ENTRY_DIRTY) {
                cache_flush_entry(fb, entry);
            }

            /* Remove from hash and LRU */
            cache_hash_remove(fb, entry);
            lru_remove(fb, entry);

            entry->flags = 0;
            fb->cache_stats.evictions++;
            return entry;
        }
        entry = entry->lru_prev;
    }

    return NULL; /* All entries locked */
}

static cache_entry_t *cache_get_entry(file_backend_t *fb, uint64_t block_num,
                                      bool load) {
    cache_entry_t *entry;

    /* Check cache */
    entry = cache_lookup(fb, block_num);
    if (entry) {
        lru_touch(fb, entry);
        entry->access_count++;
        fb->cache_stats.hits++;
        return entry;
    }

    fb->cache_stats.misses++;

    if (!load)
        return NULL;

    /* Get free entry */
    entry = cache_get_free_entry(fb);
    if (!entry)
        return NULL;

    /* Load from disk */
    uint64_t offset = block_num * CACHE_BLOCK_SIZE;
    size_t len = CACHE_BLOCK_SIZE;

    if (offset >= fb->size) {
        /* Beyond EOF - zero fill */
        memset(entry->data, 0, CACHE_BLOCK_SIZE);
    } else {
        if (offset + len > fb->size) {
            len = fb->size - offset;
            memset(entry->data + len, 0, CACHE_BLOCK_SIZE - len);
        }

        ssize_t ret = pread(fb->fd, entry->data, len, offset);
        if (ret < 0) {
            /* Put back on free list */
            entry->lru_next = fb->free_list;
            fb->free_list = entry;
            return NULL;
        }
    }

    entry->block_num = block_num;
    entry->flags = CACHE_ENTRY_VALID;
    entry->access_count = 1;
    entry->last_access = ++fb->access_time;

    cache_hash_insert(fb, entry);
    lru_insert_head(fb, entry);

    return entry;
}

/* ===========================================================================
 * Read-ahead
 * ===========================================================================
 */

static void cache_readahead(file_backend_t *fb, uint64_t block_num) {
    /* Check for sequential access */
    if (block_num == fb->last_block + 1) {
        fb->seq_count++;
    } else {
        fb->seq_count = 0;
    }
    fb->last_block = block_num;

    /* Trigger read-ahead after sequential threshold */
    if (fb->seq_count >= READAHEAD_THRESHOLD) {
        for (int i = 1; i <= READAHEAD_BLOCKS; i++) {
            uint64_t ra_block = block_num + i;
            if (ra_block * CACHE_BLOCK_SIZE >= fb->size)
                break;

            if (!cache_lookup(fb, ra_block)) {
                cache_entry_t *entry = cache_get_entry(fb, ra_block, true);
                if (entry) {
                    entry->flags |= CACHE_ENTRY_READAHEAD;
                    fb->cache_stats.readaheads++;
                }
            }
        }
    }
}

/* ===========================================================================
 * Backend Operations
 * ===========================================================================
 */

static int file_open(blk_backend_t *backend) {
    file_backend_t *fb;
    struct stat st;
    int flags = O_RDWR;
    size_t i;

    fb = kzalloc(sizeof(file_backend_t), GFP_KERNEL);
    if (!fb)
        return -ENOMEM;

    if (backend->flags & BLK_FLAG_READ_ONLY) {
        flags = O_RDONLY;
    }

    fb->fd = open(backend->path, flags);
    if (fb->fd < 0) {
        int err = -errno;
        kfree(fb);
        return err;
    }

    if (fstat(fb->fd, &st) < 0) {
        close(fb->fd);
        kfree(fb);
        return -errno;
    }

    fb->size = st.st_size;
    fb->sector_size = BLK_SECTOR_SIZE;
    fb->writeback = !(backend->flags & BLK_FLAG_SYNC);

    /* Initialize cache */
    fb->cache_size = DEFAULT_CACHE_SIZE;
    fb->cache_blocks = fb->cache_size / CACHE_BLOCK_SIZE;
    fb->hash_size = fb->cache_blocks * 2;

    fb->entries = kzalloc(fb->cache_blocks * sizeof(cache_entry_t), GFP_KERNEL);
    fb->hash_table =
        kzalloc(fb->hash_size * sizeof(cache_entry_t *), GFP_KERNEL);

    if (!fb->entries || !fb->hash_table) {
        if (fb->entries)
            kfree(fb->entries);
        if (fb->hash_table)
            kfree(fb->hash_table);
        close(fb->fd);
        kfree(fb);
        return -ENOMEM;
    }

    /* Allocate cache block data and build free list */
    for (i = 0; i < fb->cache_blocks; i++) {
        fb->entries[i].data = kmalloc(CACHE_BLOCK_SIZE, GFP_KERNEL);
        if (!fb->entries[i].data) {
            for (size_t j = 0; j < i; j++) {
                kfree(fb->entries[j].data);
            }
            kfree(fb->entries);
            kfree(fb->hash_table);
            close(fb->fd);
            kfree(fb);
            return -ENOMEM;
        }

        fb->entries[i].lru_next = fb->free_list;
        fb->free_list = &fb->entries[i];
    }

    backend->private = fb;
    backend->size = fb->size;
    backend->sector_size = fb->sector_size;

    pr_info("file: Opened %s (size=%lu cache=%zu blocks=%zu writeback=%d)\n",
            backend->path, fb->size, fb->cache_size, fb->cache_blocks,
            fb->writeback);

    return 0;
}

static void file_close(blk_backend_t *backend) {
    file_backend_t *fb = backend->private;

    if (!fb)
        return;

    /* Flush all dirty entries */
    for (size_t i = 0; i < fb->cache_blocks; i++) {
        if (fb->entries[i].flags & CACHE_ENTRY_DIRTY) {
            cache_flush_entry(fb, &fb->entries[i]);
        }
        kfree(fb->entries[i].data);
    }

    pr_info("file: Closed %s (hits=%lu misses=%lu evictions=%lu "
            "writebacks=%lu)\n",
            backend->path, fb->cache_stats.hits, fb->cache_stats.misses,
            fb->cache_stats.evictions, fb->cache_stats.writebacks);

    kfree(fb->entries);
    kfree(fb->hash_table);
    close(fb->fd);
    kfree(fb);
    backend->private = NULL;
}

static ssize_t file_read(blk_backend_t *backend, uint64_t offset, void *buf,
                         size_t len) {
    file_backend_t *fb = backend->private;
    size_t total = 0;

    if (!fb)
        return -ENODEV;
    if (offset + len > fb->size) {
        if (offset >= fb->size)
            return 0;
        len = fb->size - offset;
    }

    while (total < len) {
        uint64_t block_num = (offset + total) >> CACHE_BLOCK_BITS;
        size_t block_off = (offset + total) & (CACHE_BLOCK_SIZE - 1);
        size_t chunk = CACHE_BLOCK_SIZE - block_off;
        if (chunk > len - total)
            chunk = len - total;

        cache_entry_t *entry = cache_get_entry(fb, block_num, true);
        if (!entry) {
            /* Direct read on cache miss */
            ssize_t ret =
                pread(fb->fd, (uint8_t *)buf + total, chunk, offset + total);
            if (ret < 0)
                return -errno;
            total += ret;
            if (ret < (ssize_t)chunk)
                break;
            continue;
        }

        memcpy((uint8_t *)buf + total, entry->data + block_off, chunk);
        total += chunk;

        cache_readahead(fb, block_num);
    }

    backend->stats.read_ops++;
    backend->stats.read_bytes += total;
    return total;
}

static ssize_t file_write(blk_backend_t *backend, uint64_t offset,
                          const void *buf, size_t len) {
    file_backend_t *fb = backend->private;
    size_t total = 0;

    if (!fb)
        return -ENODEV;
    if (backend->flags & BLK_FLAG_READ_ONLY)
        return -EROFS;

    while (total < len) {
        uint64_t block_num = (offset + total) >> CACHE_BLOCK_BITS;
        size_t block_off = (offset + total) & (CACHE_BLOCK_SIZE - 1);
        size_t chunk = CACHE_BLOCK_SIZE - block_off;
        if (chunk > len - total)
            chunk = len - total;

        /* Load block if partial write */
        bool need_load = (block_off != 0 || chunk != CACHE_BLOCK_SIZE);
        cache_entry_t *entry = cache_get_entry(fb, block_num, need_load);

        if (!entry) {
            if (!need_load) {
                /* Full block write - get any free entry */
                entry = cache_get_free_entry(fb);
                if (entry) {
                    entry->block_num = block_num;
                    entry->flags = CACHE_ENTRY_VALID;
                    cache_hash_insert(fb, entry);
                    lru_insert_head(fb, entry);
                }
            }

            if (!entry) {
                /* Direct write on cache miss */
                ssize_t ret = pwrite(fb->fd, (const uint8_t *)buf + total,
                                     chunk, offset + total);
                if (ret < 0)
                    return -errno;
                total += ret;
                if (ret < (ssize_t)chunk)
                    break;
                continue;
            }
        }

        memcpy(entry->data + block_off, (const uint8_t *)buf + total, chunk);
        entry->flags |= CACHE_ENTRY_DIRTY;
        total += chunk;

        /* Write-through mode */
        if (!fb->writeback) {
            cache_flush_entry(fb, entry);
        }
    }

    backend->stats.write_ops++;
    backend->stats.write_bytes += total;
    return total;
}

static int file_flush(blk_backend_t *backend) {
    file_backend_t *fb = backend->private;

    if (!fb)
        return -ENODEV;

    /* Flush all dirty entries */
    for (size_t i = 0; i < fb->cache_blocks; i++) {
        if (fb->entries[i].flags & CACHE_ENTRY_DIRTY) {
            int ret = cache_flush_entry(fb, &fb->entries[i]);
            if (ret < 0)
                return ret;
        }
    }

    if (fdatasync(fb->fd) < 0) {
        return -errno;
    }

    backend->stats.flush_ops++;
    return 0;
}

static int file_truncate(blk_backend_t *backend, uint64_t size) {
    file_backend_t *fb = backend->private;

    if (!fb)
        return -ENODEV;
    if (backend->flags & BLK_FLAG_READ_ONLY)
        return -EROFS;

    /* Flush first */
    file_flush(backend);

    /* Invalidate cache entries beyond new size */
    uint64_t max_block = (size + CACHE_BLOCK_SIZE - 1) >> CACHE_BLOCK_BITS;
    for (size_t i = 0; i < fb->cache_blocks; i++) {
        if ((fb->entries[i].flags & CACHE_ENTRY_VALID) &&
            fb->entries[i].block_num >= max_block) {
            cache_hash_remove(fb, &fb->entries[i]);
            lru_remove(fb, &fb->entries[i]);
            fb->entries[i].flags = 0;
            fb->entries[i].lru_next = fb->free_list;
            fb->free_list = &fb->entries[i];
        }
    }

    if (ftruncate(fb->fd, size) < 0) {
        return -errno;
    }

    fb->size = size;
    backend->size = size;
    return 0;
}

static int file_get_geometry(blk_backend_t *backend, blk_geometry_t *geom) {
    file_backend_t *fb = backend->private;

    if (!fb)
        return -ENODEV;

    memset(geom, 0, sizeof(*geom));
    geom->total_sectors = fb->size / fb->sector_size;
    geom->sector_size = fb->sector_size;
    geom->physical_sector_size = fb->sector_size;
    geom->optimal_io_size = CACHE_BLOCK_SIZE;
    geom->min_io_size = fb->sector_size;
    geom->max_transfer = BLK_MAX_TRANSFER;
    geom->max_segments = BLK_MAX_SEGMENTS;

    return 0;
}

static int file_get_stats(blk_backend_t *backend, blk_stats_t *stats) {
    if (!stats)
        return -EINVAL;
    memcpy(stats, &backend->stats, sizeof(*stats));
    return 0;
}

static void file_reset_stats(blk_backend_t *backend) {
    file_backend_t *fb = backend->private;
    memset(&backend->stats, 0, sizeof(backend->stats));
    if (fb)
        memset(&fb->cache_stats, 0, sizeof(fb->cache_stats));
}

/* ===========================================================================
 * Backend Registration
 * ===========================================================================
 */

static blk_backend_ops_t file_ops = {
    .open = file_open,
    .close = file_close,
    .read = file_read,
    .write = file_write,
    .flush = file_flush,
    .truncate = file_truncate,
    .get_geometry = file_get_geometry,
    .get_stats = file_get_stats,
    .reset_stats = file_reset_stats,
};

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

blk_backend_t *blk_backend_create_file(const char *path, uint32_t flags,
                                       size_t cache_size) {
    blk_backend_t *backend;
    int ret;

    backend = kzalloc(sizeof(blk_backend_t), GFP_KERNEL);
    if (!backend)
        return NULL;

    backend->type = BLK_BACKEND_FILE;
    backend->ops = &file_ops;
    backend->path = kstrdup(path, GFP_KERNEL);
    backend->flags = flags;
    backend->refcount = 1;

    ret = file_open(backend);
    if (ret < 0) {
        kfree(backend->path);
        kfree(backend);
        return NULL;
    }

    /* Adjust cache size if specified */
    if (cache_size > 0) {
        file_backend_t *fb = backend->private;
        /* Would need to reallocate - for now just log */
        pr_info("file: Requested cache size %zu (using default %zu)\n",
                cache_size, fb->cache_size);
    }

    return backend;
}

blk_backend_ops_t *blk_backend_file_get_ops(void) { return &file_ops; }

/* Get cache statistics */
int blk_file_get_cache_stats(blk_backend_t *backend, uint64_t *hits,
                             uint64_t *misses, uint64_t *evictions,
                             uint64_t *writebacks) {
    file_backend_t *fb;

    if (!backend || backend->type != BLK_BACKEND_FILE)
        return -EINVAL;
    fb = backend->private;
    if (!fb)
        return -ENODEV;

    if (hits)
        *hits = fb->cache_stats.hits;
    if (misses)
        *misses = fb->cache_stats.misses;
    if (evictions)
        *evictions = fb->cache_stats.evictions;
    if (writebacks)
        *writebacks = fb->cache_stats.writebacks;

    return 0;
}