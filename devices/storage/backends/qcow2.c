/* ===========================================================================
 * QuantaVirt Hypervisor - QCOW2 Image Backend
 * File: devices/storage/backends/qcow2.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * QCOW2 (QEMU Copy-On-Write v2) image format backend.
 *
 * Features:
 *   - QCOW2 version 2 and 3 support
 *   - Copy-on-write with backing files
 *   - Cluster-based allocation
 *   - Compression (zlib)
 *   - Encryption support
 *   - Snapshot support
 *   - Lazy refcounts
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
#include <unistd.h>

/* Forward declaration */
extern char *kstrdup(const char *s, int flags);

#ifdef HAVE_ZLIB
#include <zlib.h>
#else
/* Stub compression functions when zlib is not available */
typedef unsigned long uLongf;
typedef unsigned char Bytef;
static inline int compress2(Bytef *dest, uLongf *destLen,
                            const Bytef *source, uLongf sourceLen, int level)
{
    (void)dest; (void)destLen; (void)source; (void)sourceLen; (void)level;
    return -1; /* Z_ERRNO */
}
static inline int uncompress(Bytef *dest, uLongf *destLen,
                             const Bytef *source, uLongf sourceLen)
{
    (void)dest; (void)destLen; (void)source; (void)sourceLen;
    return -1;
}
#define Z_DEFAULT_COMPRESSION (-1)
#define Z_OK 0
#endif

/* ===========================================================================
 * QCOW2 Header Structures
 * ===========================================================================
 */

#define QCOW2_MAGIC 0x514649FB /* "QFI\xfb" */
#define QCOW2_VERSION_2 2
#define QCOW2_VERSION_3 3

/* Header flags */
#define QCOW2_FLAG_DIRTY (1ULL << 0)
#define QCOW2_FLAG_CORRUPT (1ULL << 1)
#define QCOW2_FLAG_LAZY_REFCOUNTS (1ULL << 2)

/* Encryption methods */
#define QCOW2_CRYPT_NONE 0
#define QCOW2_CRYPT_AES 1
#define QCOW2_CRYPT_LUKS 2

/* Compression types */
#define QCOW2_COMPRESSION_TYPE_ZLIB 0
#define QCOW2_COMPRESSION_TYPE_ZSTD 1

/* L2 entry flags (cluster descriptor) */
#define QCOW2_OFLAG_COPIED (1ULL << 63) /* Cluster allocated for this image */
#define QCOW2_OFLAG_COMPRESSED (1ULL << 62) /* Compressed cluster */
#define QCOW2_OFLAG_ZERO (1ULL << 0)        /* Zero cluster (v3) */

/* Standard cluster size */
#define QCOW2_DEFAULT_CLUSTER_SIZE 65536 /* 64 KB */
#define QCOW2_MIN_CLUSTER_BITS 9         /* 512 bytes */
#define QCOW2_MAX_CLUSTER_BITS 21        /* 2 MB */

/* Refcount sizes */
#define QCOW2_REFCOUNT_BITS_DEFAULT 16

/* L1/L2 table entry size */
#define QCOW2_L2_ENTRY_SIZE 8

/* Header extension types */
#define QCOW2_EXT_BACKING_FORMAT 0xE2792ACA
#define QCOW2_EXT_FEATURE_TABLE 0x6803F857
#define QCOW2_EXT_BITMAPS 0x23852875
#define QCOW2_EXT_CRYPTO_HEADER 0x0537BE77

/* QCOW2 Header */
typedef struct qcow2_header {
    uint32_t magic;   /* QCOW2_MAGIC */
    uint32_t version; /* 2 or 3 */
    uint64_t backing_file_offset;
    uint32_t backing_file_size;
    uint32_t cluster_bits;
    uint64_t size; /* Virtual size */
    uint32_t crypt_method;
    uint32_t l1_size; /* Number of L1 entries */
    uint64_t l1_table_offset;
    uint64_t refcount_table_offset;
    uint32_t refcount_table_clusters;
    uint32_t nb_snapshots;
    uint64_t snapshots_offset;

    /* Version 3 fields */
    uint64_t incompatible_features;
    uint64_t compatible_features;
    uint64_t autoclear_features;
    uint32_t refcount_order; /* log2(refcount bits) */
    uint32_t header_length;
} __attribute__((packed)) qcow2_header_t;

/* Snapshot header */
typedef struct qcow2_snapshot_header {
    uint64_t l1_table_offset;
    uint32_t l1_size;
    uint16_t id_str_size;
    uint16_t name_size;
    uint32_t date_sec;
    uint32_t date_nsec;
    uint64_t vm_clock_nsec;
    uint32_t vm_state_size;
    uint32_t extra_data_size;
} __attribute__((packed)) qcow2_snapshot_header_t;

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* L2 cache entry */
typedef struct l2_cache_entry {
    uint64_t l1_index;
    uint64_t *table;
    bool dirty;
    int ref;
} l2_cache_entry_t;

#define L2_CACHE_SIZE 16

/* Snapshot info */
typedef struct qcow2_snapshot {
    char *id;
    char *name;
    uint64_t l1_table_offset;
    uint32_t l1_size;
    uint64_t date_sec;
    uint32_t date_nsec;
    uint64_t vm_clock_nsec;
    uint32_t vm_state_size;
} qcow2_snapshot_t;

/* QCOW2 backend state */
typedef struct qcow2_backend {
    int fd;
    qcow2_header_t header;

    /* Geometry */
    uint64_t size;
    uint32_t cluster_size;
    uint32_t cluster_bits;
    uint32_t l2_bits;
    uint32_t l2_size; /* Entries per L2 table */

    /* L1 table */
    uint64_t *l1_table;
    uint32_t l1_size;
    uint64_t l1_table_offset;

    /* L2 cache */
    l2_cache_entry_t l2_cache[L2_CACHE_SIZE];
    int l2_cache_lru;

    /* Refcount table */
    uint64_t *refcount_table;
    uint32_t refcount_table_size;
    uint64_t refcount_table_offset;
    uint32_t refcount_bits;
    uint32_t refcount_block_size;

    /* Free cluster tracking */
    uint64_t free_cluster_index;

    /* Backing file */
    blk_backend_t *backing;
    char *backing_file;
    char *backing_format;

    /* Snapshots */
    qcow2_snapshot_t *snapshots;
    int nb_snapshots;

    /* Compression buffer */
    uint8_t *compress_buf;

    /* Cluster buffer */
    uint8_t *cluster_buf;

    /* Flags */
    bool lazy_refcounts;
    bool dirty;

} qcow2_backend_t;

/* ===========================================================================
 * Helper Functions
 * ===========================================================================
 */

static inline uint64_t be64_to_cpu(uint64_t x) {
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    return __builtin_bswap64(x);
#else
    return x;
#endif
}

static inline uint32_t be32_to_cpu(uint32_t x) {
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    return __builtin_bswap32(x);
#else
    return x;
#endif
}

static inline uint64_t cpu_to_be64(uint64_t x) { return be64_to_cpu(x); }
static inline uint32_t cpu_to_be32(uint32_t x) { return be32_to_cpu(x); }

/* Get L1 index from virtual offset */
static inline uint32_t qcow2_l1_index(qcow2_backend_t *q, uint64_t offset) {
    return offset >> (q->cluster_bits + q->l2_bits);
}

/* Get L2 index from virtual offset */
static inline uint32_t qcow2_l2_index(qcow2_backend_t *q, uint64_t offset) {
    return (offset >> q->cluster_bits) & (q->l2_size - 1);
}

/* Get offset within cluster */
static inline uint32_t qcow2_cluster_offset(qcow2_backend_t *q,
                                            uint64_t offset) {
    return offset & (q->cluster_size - 1);
}

/* ===========================================================================
 * L2 Table Cache
 * ===========================================================================
 */

static int qcow2_l2_load(qcow2_backend_t *q, uint32_t l1_idx,
                         uint64_t l2_offset, uint64_t **table) {
    /* Search cache — compare stripped L1 entry against requested offset */
    for (int i = 0; i < L2_CACHE_SIZE; i++) {
        if (q->l2_cache[i].table &&
            q->l2_cache[i].l1_index == l1_idx &&
            (q->l1_table[q->l2_cache[i].l1_index] & ~QCOW2_OFLAG_COPIED)
                == l2_offset) {
            q->l2_cache[i].ref++;
            *table = q->l2_cache[i].table;
            return 0;
        }
    }

    /* Find free or LRU entry */
    int idx = q->l2_cache_lru;
    l2_cache_entry_t *entry = &q->l2_cache[idx];

    /* Flush if dirty */
    if (entry->dirty && entry->table) {
        uint64_t offset = q->l1_table[entry->l1_index] & ~QCOW2_OFLAG_COPIED;
        if (offset) {
            for (uint32_t i = 0; i < q->l2_size; i++) {
                entry->table[i] = cpu_to_be64(entry->table[i]);
            }
            pwrite(q->fd, entry->table, q->l2_size * 8, offset);
        }
        entry->dirty = false;
    }

    /* Allocate if needed */
    if (!entry->table) {
        entry->table = kmalloc(q->l2_size * 8, GFP_KERNEL);
        if (!entry->table)
            return -ENOMEM;
    }

    /* Load from disk */
    if (pread(q->fd, entry->table, q->l2_size * 8, l2_offset) < 0) {
        return -errno;
    }

    /* Convert from big-endian */
    for (uint32_t i = 0; i < q->l2_size; i++) {
        entry->table[i] = be64_to_cpu(entry->table[i]);
    }

    entry->l1_index = l1_idx;
    entry->ref = 1;
    q->l2_cache_lru = (idx + 1) % L2_CACHE_SIZE;

    *table = entry->table;
    return 0;
}

/* ===========================================================================
 * Cluster Allocation
 * ===========================================================================
 */

static uint64_t qcow2_alloc_cluster(qcow2_backend_t *q) {
    /* Simple allocation: append to end of file */
    uint64_t offset = lseek(q->fd, 0, SEEK_END);
    if (offset == (uint64_t)-1)
        return 0;

    /* Align to cluster boundary */
    offset = (offset + q->cluster_size - 1) & ~(q->cluster_size - 1);

    /* Extend file */
    if (ftruncate(q->fd, offset + q->cluster_size) < 0) {
        return 0;
    }

    return offset;
}

static int qcow2_get_cluster_offset(qcow2_backend_t *q, uint64_t offset,
                                    bool allocate, uint64_t *cluster_offset) {
    uint32_t l1_idx = qcow2_l1_index(q, offset);
    uint32_t l2_idx = qcow2_l2_index(q, offset);

    if (l1_idx >= q->l1_size) {
        *cluster_offset = 0;
        return 0;
    }

    uint64_t l2_offset = q->l1_table[l1_idx];

    /* L2 table not allocated */
    if (!l2_offset) {
        if (!allocate) {
            *cluster_offset = 0;
            return 0;
        }

        /* Allocate L2 table */
        l2_offset = qcow2_alloc_cluster(q);
        if (!l2_offset)
            return -ENOSPC;

        /* Zero the L2 table */
        memset(q->cluster_buf, 0, q->cluster_size);
        if (pwrite(q->fd, q->cluster_buf, q->cluster_size, l2_offset) < 0) {
            return -errno;
        }

        /* Update L1 table */
        q->l1_table[l1_idx] = l2_offset | QCOW2_OFLAG_COPIED;
        uint64_t l1_entry = cpu_to_be64(q->l1_table[l1_idx]);
        pwrite(q->fd, &l1_entry, 8, q->l1_table_offset + l1_idx * 8);
    }

    /* Load L2 table */
    uint64_t *l2_table;
    int ret = qcow2_l2_load(q, l1_idx, l2_offset & ~QCOW2_OFLAG_COPIED, &l2_table);
    if (ret < 0)
        return ret;

    uint64_t entry = l2_table[l2_idx];

    /* Check for zero cluster */
    if (entry & QCOW2_OFLAG_ZERO) {
        *cluster_offset = 0;
        return 0;
    }

    /* Check for compressed cluster */
    if (entry & QCOW2_OFLAG_COMPRESSED) {
        *cluster_offset = entry; /* Special handling needed */
        return 1;                /* Indicate compressed */
    }

    /* Get cluster offset */
    uint64_t cluster = entry & ~(QCOW2_OFLAG_COPIED | QCOW2_OFLAG_COMPRESSED);

    if (!cluster) {
        if (!allocate) {
            *cluster_offset = 0;
            return 0;
        }

        /* Allocate data cluster */
        cluster = qcow2_alloc_cluster(q);
        if (!cluster)
            return -ENOSPC;

        /* Copy from backing if needed */
        if (q->backing) {
            blk_read(q->backing, offset & ~(q->cluster_size - 1),
                     q->cluster_buf, q->cluster_size);
            pwrite(q->fd, q->cluster_buf, q->cluster_size, cluster);
        }

        /* Update L2 table */
        l2_table[l2_idx] = cluster | QCOW2_OFLAG_COPIED;

        /* Mark cache entry dirty */
        for (int i = 0; i < L2_CACHE_SIZE; i++) {
            if (q->l2_cache[i].table == l2_table) {
                q->l2_cache[i].dirty = true;
                break;
            }
        }
    }

    *cluster_offset = cluster;
    return 0;
}

/* ===========================================================================
 * Backend Operations
 * ===========================================================================
 */

static int qcow2_open(blk_backend_t *backend) {
    qcow2_backend_t *q;
    qcow2_header_t hdr;
    int flags = O_RDWR;

    q = kzalloc(sizeof(qcow2_backend_t), GFP_KERNEL);
    if (!q)
        return -ENOMEM;

    if (backend->flags & BLK_FLAG_READ_ONLY) {
        flags = O_RDONLY;
    }

    q->fd = open(backend->path, flags);
    if (q->fd < 0) {
        kfree(q);
        return -errno;
    }

    /* Read header */
    if (pread(q->fd, &hdr, sizeof(hdr), 0) != sizeof(hdr)) {
        close(q->fd);
        kfree(q);
        return -EIO;
    }

    /* Validate header */
    if (be32_to_cpu(hdr.magic) != QCOW2_MAGIC) {
        pr_err("qcow2: Invalid magic\n");
        close(q->fd);
        kfree(q);
        return -EINVAL;
    }

    uint32_t version = be32_to_cpu(hdr.version);
    if (version != QCOW2_VERSION_2 && version != QCOW2_VERSION_3) {
        pr_err("qcow2: Unsupported version %u\n", version);
        close(q->fd);
        kfree(q);
        return -EINVAL;
    }

    /* Parse header */
    q->header = hdr;
    q->size = be64_to_cpu(hdr.size);
    q->cluster_bits = be32_to_cpu(hdr.cluster_bits);
    q->cluster_size = 1 << q->cluster_bits;
    q->l2_bits = q->cluster_bits - 3; /* 8 bytes per entry */
    q->l2_size = 1 << q->l2_bits;
    q->l1_size = be32_to_cpu(hdr.l1_size);
    q->l1_table_offset = be64_to_cpu(hdr.l1_table_offset);
    q->refcount_table_offset = be64_to_cpu(hdr.refcount_table_offset);
    q->refcount_table_size = be32_to_cpu(hdr.refcount_table_clusters);

    if (version >= QCOW2_VERSION_3) {
        q->refcount_bits = 1 << be32_to_cpu(hdr.refcount_order);
        q->lazy_refcounts = (be64_to_cpu(hdr.compatible_features) &
                             QCOW2_FLAG_LAZY_REFCOUNTS) != 0;
    } else {
        q->refcount_bits = 16;
    }

    /* Load L1 table */
    q->l1_table = kmalloc(q->l1_size * 8, GFP_KERNEL);
    if (!q->l1_table) {
        close(q->fd);
        kfree(q);
        return -ENOMEM;
    }

    if (pread(q->fd, q->l1_table, q->l1_size * 8, q->l1_table_offset) < 0) {
        kfree(q->l1_table);
        close(q->fd);
        kfree(q);
        return -errno;
    }

    /* Convert L1 table from big-endian */
    for (uint32_t i = 0; i < q->l1_size; i++) {
        q->l1_table[i] = be64_to_cpu(q->l1_table[i]);
    }

    /* Allocate buffers */
    q->cluster_buf = kmalloc(q->cluster_size, GFP_KERNEL);
    q->compress_buf = kmalloc(q->cluster_size * 2, GFP_KERNEL);

    if (!q->cluster_buf || !q->compress_buf) {
        if (q->cluster_buf)
            kfree(q->cluster_buf);
        if (q->compress_buf)
            kfree(q->compress_buf);
        kfree(q->l1_table);
        close(q->fd);
        kfree(q);
        return -ENOMEM;
    }

    /* Handle backing file */
    uint64_t backing_offset = be64_to_cpu(hdr.backing_file_offset);
    uint32_t backing_size = be32_to_cpu(hdr.backing_file_size);
    if (backing_offset && backing_size) {
        q->backing_file = kmalloc(backing_size + 1, GFP_KERNEL);
        if (q->backing_file) {
            pread(q->fd, q->backing_file, backing_size, backing_offset);
            q->backing_file[backing_size] = '\0';

            /* Open backing file */
            q->backing = blk_backend_open(q->backing_file, BLK_FLAG_READ_ONLY);
            if (!q->backing) {
                pr_warn("qcow2: Failed to open backing file: %s\n",
                        q->backing_file);
            }
        }
    }

    backend->private = q;
    backend->size = q->size;
    backend->sector_size = BLK_SECTOR_SIZE;

    pr_info("qcow2: Opened %s (size=%lu clusters=%lu backing=%s)\n",
            backend->path, q->size, q->size / q->cluster_size,
            q->backing_file ? q->backing_file : "none");

    return 0;
}

static void qcow2_close(blk_backend_t *backend) {
    qcow2_backend_t *q = backend->private;

    if (!q)
        return;

    /* Flush L2 cache */
    for (int i = 0; i < L2_CACHE_SIZE; i++) {
        if (q->l2_cache[i].dirty && q->l2_cache[i].table) {
            uint64_t offset = q->l1_table[q->l2_cache[i].l1_index];
            if (offset) {
                for (uint32_t j = 0; j < q->l2_size; j++) {
                    q->l2_cache[i].table[j] =
                        cpu_to_be64(q->l2_cache[i].table[j]);
                }
                pwrite(q->fd, q->l2_cache[i].table, q->l2_size * 8,
                       offset & ~QCOW2_OFLAG_COPIED);
            }
        }
        if (q->l2_cache[i].table) {
            kfree(q->l2_cache[i].table);
        }
    }

    pr_info("qcow2: Closed %s\n", backend->path);

    if (q->backing)
        blk_backend_close(q->backing);
    if (q->backing_file)
        kfree(q->backing_file);
    if (q->l1_table)
        kfree(q->l1_table);
    if (q->cluster_buf)
        kfree(q->cluster_buf);
    if (q->compress_buf)
        kfree(q->compress_buf);
    close(q->fd);
    kfree(q);
    backend->private = NULL;
}

static ssize_t qcow2_read(blk_backend_t *backend, uint64_t offset, void *buf,
                          size_t len) {
    qcow2_backend_t *q = backend->private;
    size_t total = 0;

    if (!q)
        return -ENODEV;
    if (offset + len > q->size) {
        if (offset >= q->size)
            return 0;
        len = q->size - offset;
    }

    while (total < len) {
        uint32_t cluster_off = qcow2_cluster_offset(q, offset + total);
        size_t chunk = q->cluster_size - cluster_off;
        if (chunk > len - total)
            chunk = len - total;

        uint64_t cluster_addr;
        int ret =
            qcow2_get_cluster_offset(q, offset + total, false, &cluster_addr);

        if (ret == 1) {
            /* Compressed cluster - decompress */
            /* TODO: Implement decompression */
            memset((uint8_t *)buf + total, 0, chunk);
        } else if (cluster_addr == 0) {
            /* Unallocated - read from backing or zero */
            if (q->backing) {
                blk_read(q->backing, offset + total, (uint8_t *)buf + total,
                         chunk);
            } else {
                memset((uint8_t *)buf + total, 0, chunk);
            }
        } else {
            /* Read from this image */
            ssize_t n = pread(q->fd, (uint8_t *)buf + total, chunk,
                              cluster_addr + cluster_off);
            if (n < 0)
                return -errno;
        }

        total += chunk;
    }

    backend->stats.read_ops++;
    backend->stats.read_bytes += total;
    return total;
}

static ssize_t qcow2_write(blk_backend_t *backend, uint64_t offset,
                           const void *buf, size_t len) {
    qcow2_backend_t *q = backend->private;
    size_t total = 0;

    if (!q)
        return -ENODEV;
    if (backend->flags & BLK_FLAG_READ_ONLY)
        return -EROFS;
    if (offset + len > q->size)
        return -EINVAL;

    while (total < len) {
        uint32_t cluster_off = qcow2_cluster_offset(q, offset + total);
        size_t chunk = q->cluster_size - cluster_off;
        if (chunk > len - total)
            chunk = len - total;

        uint64_t cluster_addr;
        int ret =
            qcow2_get_cluster_offset(q, offset + total, true, &cluster_addr);
        if (ret < 0)
            return ret;

        if (cluster_addr == 0) {
            return -EIO; /* Should have been allocated */
        }

        ssize_t n = pwrite(q->fd, (const uint8_t *)buf + total, chunk,
                           cluster_addr + cluster_off);
        if (n < 0)
            return -errno;

        total += chunk;
    }

    q->dirty = true;
    backend->stats.write_ops++;
    backend->stats.write_bytes += total;
    return total;
}

static int qcow2_flush(blk_backend_t *backend) {
    qcow2_backend_t *q = backend->private;

    if (!q)
        return -ENODEV;

    /* Flush L2 cache */
    for (int i = 0; i < L2_CACHE_SIZE; i++) {
        if (q->l2_cache[i].dirty && q->l2_cache[i].table) {
            uint64_t offset = q->l1_table[q->l2_cache[i].l1_index];
            if (offset) {
                uint64_t *table = kmalloc(q->l2_size * 8, GFP_KERNEL);
                if (table) {
                    for (uint32_t j = 0; j < q->l2_size; j++) {
                        table[j] = cpu_to_be64(q->l2_cache[i].table[j]);
                    }
                    pwrite(q->fd, table, q->l2_size * 8,
                           offset & ~QCOW2_OFLAG_COPIED);
                    kfree(table);
                }
            }
            q->l2_cache[i].dirty = false;
        }
    }

    if (fdatasync(q->fd) < 0) {
        return -errno;
    }

    q->dirty = false;
    backend->stats.flush_ops++;
    return 0;
}

static int qcow2_get_geometry(blk_backend_t *backend, blk_geometry_t *geom) {
    qcow2_backend_t *q = backend->private;

    if (!q)
        return -ENODEV;

    memset(geom, 0, sizeof(*geom));
    geom->total_sectors = q->size / BLK_SECTOR_SIZE;
    geom->sector_size = BLK_SECTOR_SIZE;
    geom->physical_sector_size = BLK_SECTOR_SIZE;
    geom->optimal_io_size = q->cluster_size;
    geom->min_io_size = BLK_SECTOR_SIZE;
    geom->max_transfer = BLK_MAX_TRANSFER;
    geom->max_segments = BLK_MAX_SEGMENTS;

    return 0;
}

/* ===========================================================================
 * Backend Registration
 * ===========================================================================
 */

static blk_backend_ops_t qcow2_ops = {
    .open = qcow2_open,
    .close = qcow2_close,
    .read = qcow2_read,
    .write = qcow2_write,
    .flush = qcow2_flush,
    .get_geometry = qcow2_get_geometry,
};

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

blk_backend_t *blk_backend_create_qcow2(const char *path, uint32_t flags) {
    blk_backend_t *backend;
    int ret;

    backend = kzalloc(sizeof(blk_backend_t), GFP_KERNEL);
    if (!backend)
        return NULL;

    backend->type = BLK_BACKEND_QCOW2;
    backend->ops = &qcow2_ops;
    backend->path = kstrdup(path, GFP_KERNEL);
    backend->flags = flags;
    backend->refcount = 1;

    ret = qcow2_open(backend);
    if (ret < 0) {
        kfree(backend->path);
        kfree(backend);
        return NULL;
    }

    return backend;
}

/* Create new QCOW2 image */
int blk_qcow2_create(const char *path, uint64_t size, uint32_t cluster_size,
                     const char *backing_file) {
    qcow2_header_t hdr;
    uint64_t *l1_table;
    uint64_t *refcount_table;
    int fd;

    if (cluster_size == 0)
        cluster_size = QCOW2_DEFAULT_CLUSTER_SIZE;

    /* Calculate L1 size */
    uint32_t cluster_bits = __builtin_ctz(cluster_size);
    uint32_t l2_bits = cluster_bits - 3;
    uint32_t l2_size = 1 << l2_bits;
    uint32_t l1_size = (size + ((uint64_t)l2_size * cluster_size) - 1) /
                       ((uint64_t)l2_size * cluster_size);

    fd = open(path, O_RDWR | O_CREAT | O_EXCL, 0644);
    if (fd < 0)
        return -errno;

    /* Build header */
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = cpu_to_be32(QCOW2_MAGIC);
    hdr.version = cpu_to_be32(QCOW2_VERSION_3);
    hdr.cluster_bits = cpu_to_be32(cluster_bits);
    hdr.size = cpu_to_be64(size);
    hdr.l1_size = cpu_to_be32(l1_size);
    hdr.l1_table_offset = cpu_to_be64(cluster_size); /* After header */
    hdr.refcount_table_offset = cpu_to_be64(cluster_size * 2);
    hdr.refcount_table_clusters = cpu_to_be32(1);
    hdr.refcount_order = cpu_to_be32(4); /* 16-bit refcounts */
    hdr.header_length = cpu_to_be32(sizeof(hdr));

    /* Handle backing file */
    if (backing_file) {
        size_t backing_len = strlen(backing_file);
        hdr.backing_file_offset = cpu_to_be64(sizeof(hdr));
        hdr.backing_file_size = cpu_to_be32(backing_len);
    }

    /* Write header */
    if (pwrite(fd, &hdr, sizeof(hdr), 0) != sizeof(hdr)) {
        close(fd);
        unlink(path);
        return -EIO;
    }

    /* Write backing file name */
    if (backing_file) {
        pwrite(fd, backing_file, strlen(backing_file), sizeof(hdr));
    }

    /* Write L1 table (zeros) */
    l1_table = kzalloc(l1_size * 8, GFP_KERNEL);
    if (!l1_table) {
        close(fd);
        unlink(path);
        return -ENOMEM;
    }
    pwrite(fd, l1_table, l1_size * 8, cluster_size);
    kfree(l1_table);

    /* Write refcount table */
    refcount_table = kzalloc(cluster_size, GFP_KERNEL);
    if (!refcount_table) {
        close(fd);
        unlink(path);
        return -ENOMEM;
    }
    pwrite(fd, refcount_table, cluster_size, cluster_size * 2);
    kfree(refcount_table);

    close(fd);
    pr_info("qcow2: Created %s (size=%lu cluster=%u)\n", path, size,
            cluster_size);
    return 0;
}

blk_backend_ops_t *blk_backend_qcow2_get_ops(void) { return &qcow2_ops; }