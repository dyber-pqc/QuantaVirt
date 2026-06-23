/* ===========================================================================
 * QuantaVirt Hypervisor - Storage Backend Interface
 * File: devices/storage/backends/backend.h
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Common interface for all storage backends.
 *
 * Supported backends:
 *   - Raw: Direct access to raw disk images
 *   - File: Cached file-based storage
 *   - QCOW2: QEMU Copy-On-Write format
 *   - Encrypted: Post-quantum encrypted storage
 *   - Network: NBD/iSCSI network storage
 * ===========================================================================
 */

#ifndef QUANTAVIRT_STORAGE_BACKEND_H
#define QUANTAVIRT_STORAGE_BACKEND_H

#include <quantavirt/types.h>
#include <sys/types.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

/* Backend types */
typedef enum blk_backend_type {
    BLK_BACKEND_RAW,       /* Raw disk image */
    BLK_BACKEND_FILE,      /* Cached file */
    BLK_BACKEND_QCOW2,     /* QCOW2 format */
    BLK_BACKEND_ENCRYPTED, /* Encrypted storage */
    BLK_BACKEND_NBD,       /* Network Block Device */
    BLK_BACKEND_ISCSI,     /* iSCSI target */
    BLK_BACKEND_MEMORY,    /* RAM disk */
    BLK_BACKEND_NULL,      /* Null device (discard) */
} blk_backend_type_t;

/* Backend flags */
#define BLK_FLAG_READ_ONLY (1 << 0)     /* Read-only access */
#define BLK_FLAG_DIRECT_IO (1 << 1)     /* Direct I/O (O_DIRECT) */
#define BLK_FLAG_SYNC (1 << 2)          /* Synchronous writes */
#define BLK_FLAG_DISCARD (1 << 3)       /* Support TRIM/discard */
#define BLK_FLAG_WRITE_ZEROES (1 << 4)  /* Support write zeroes */
#define BLK_FLAG_FLUSH (1 << 5)         /* Support flush/fsync */
#define BLK_FLAG_FUA (1 << 6)           /* Force Unit Access */
#define BLK_FLAG_COPY_ON_READ (1 << 7)  /* Copy-on-read for backing */
#define BLK_FLAG_DETECT_ZEROES (1 << 8) /* Detect zero writes */
#define BLK_FLAG_ENCRYPTED (1 << 9)     /* Encryption enabled */
#define BLK_FLAG_COMPRESSED (1 << 10)   /* Compression enabled */

/* Request types */
typedef enum blk_request_type {
    BLK_REQ_READ,         /* Read data */
    BLK_REQ_WRITE,        /* Write data */
    BLK_REQ_FLUSH,        /* Flush to disk */
    BLK_REQ_DISCARD,      /* Discard/TRIM */
    BLK_REQ_WRITE_ZEROES, /* Write zeroes */
    BLK_REQ_WRITE_SAME,   /* Write same pattern */
} blk_request_type_t;

/* Request flags */
#define BLK_REQ_F_FUA (1 << 0)      /* Force Unit Access */
#define BLK_REQ_F_PREFLUSH (1 << 1) /* Flush before */
#define BLK_REQ_F_UNMAP (1 << 2)    /* May unmap (for write zeroes) */

/* Completion status */
typedef enum blk_status {
    BLK_SUCCESS = 0,
    BLK_ERROR_IO,           /* Generic I/O error */
    BLK_ERROR_NOSPC,        /* No space left */
    BLK_ERROR_NOTSUP,       /* Operation not supported */
    BLK_ERROR_INVALID,      /* Invalid request */
    BLK_ERROR_PERM,         /* Permission denied */
    BLK_ERROR_BUSY,         /* Device busy */
    BLK_ERROR_TIMEOUT,      /* Request timeout */
    BLK_ERROR_DISCONNECTED, /* Backend disconnected */
} blk_status_t;

/* Default sector size */
#define BLK_SECTOR_SIZE 512
#define BLK_SECTOR_BITS 9

/* Maximum transfer size */
#define BLK_MAX_TRANSFER (1024 * 1024) /* 1 MB */

/* Maximum segments per request */
#define BLK_MAX_SEGMENTS 128

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* I/O vector */
typedef struct blk_iovec {
    void *base; /* Buffer address */
    size_t len; /* Buffer length */
} blk_iovec_t;

/* Block request */
typedef struct blk_request {
    blk_request_type_t type; /* Request type */
    uint32_t flags;          /* Request flags */
    uint64_t offset;         /* Byte offset */
    uint64_t length;         /* Total length */

    /* I/O vectors */
    blk_iovec_t *iov; /* I/O vector array */
    int iov_count;    /* Number of vectors */

    /* Completion callback */
    void (*completion)(struct blk_request *req, blk_status_t status);
    void *opaque; /* Callback context */

    /* Internal */
    blk_status_t status; /* Completion status */
    size_t completed;    /* Bytes completed */
} blk_request_t;

/* Backend geometry */
typedef struct blk_geometry {
    uint64_t total_sectors;        /* Total sectors */
    uint32_t sector_size;          /* Sector size (bytes) */
    uint32_t physical_sector_size; /* Physical sector size */
    uint32_t optimal_io_size;      /* Optimal I/O size */
    uint32_t min_io_size;          /* Minimum I/O size */
    uint32_t max_transfer;         /* Maximum transfer size */
    uint32_t max_segments;         /* Maximum segments */
    uint16_t cylinders;            /* Legacy CHS */
    uint8_t heads;
    uint8_t sectors;
} blk_geometry_t;

/* Backend statistics */
typedef struct blk_stats {
    uint64_t read_ops;         /* Read operations */
    uint64_t write_ops;        /* Write operations */
    uint64_t read_bytes;       /* Bytes read */
    uint64_t write_bytes;      /* Bytes written */
    uint64_t flush_ops;        /* Flush operations */
    uint64_t discard_ops;      /* Discard operations */
    uint64_t read_errors;      /* Read errors */
    uint64_t write_errors;     /* Write errors */
    uint64_t read_latency_ns;  /* Total read latency */
    uint64_t write_latency_ns; /* Total write latency */
} blk_stats_t;

/* Forward declarations */
typedef struct blk_backend blk_backend_t;
typedef struct blk_backend_ops blk_backend_ops_t;

/* Backend operations */
struct blk_backend_ops {
    /* Lifecycle */
    int (*open)(blk_backend_t *backend);
    void (*close)(blk_backend_t *backend);

    /* Synchronous I/O */
    ssize_t (*read)(blk_backend_t *backend, uint64_t offset, void *buf,
                    size_t len);
    ssize_t (*write)(blk_backend_t *backend, uint64_t offset, const void *buf,
                     size_t len);
    ssize_t (*readv)(blk_backend_t *backend, uint64_t offset, blk_iovec_t *iov,
                     int count);
    ssize_t (*writev)(blk_backend_t *backend, uint64_t offset, blk_iovec_t *iov,
                      int count);

    /* Asynchronous I/O */
    int (*submit)(blk_backend_t *backend, blk_request_t *req);
    int (*poll)(blk_backend_t *backend, int timeout_ms);

    /* Control operations */
    int (*flush)(blk_backend_t *backend);
    int (*discard)(blk_backend_t *backend, uint64_t offset, uint64_t length);
    int (*write_zeroes)(blk_backend_t *backend, uint64_t offset,
                        uint64_t length, bool unmap);

    /* Resize */
    int (*truncate)(blk_backend_t *backend, uint64_t size);

    /* Query */
    int (*get_geometry)(blk_backend_t *backend, blk_geometry_t *geom);
    int (*get_stats)(blk_backend_t *backend, blk_stats_t *stats);
    void (*reset_stats)(blk_backend_t *backend);

    /* Snapshot (for QCOW2) */
    int (*create_snapshot)(blk_backend_t *backend, const char *name);
    int (*delete_snapshot)(blk_backend_t *backend, const char *name);
    int (*list_snapshots)(blk_backend_t *backend, void *buffer, size_t size);
    int (*goto_snapshot)(blk_backend_t *backend, const char *name);

    /* Backing file */
    int (*set_backing)(blk_backend_t *backend, blk_backend_t *backing);
    blk_backend_t *(*get_backing)(blk_backend_t *backend);

    /* Changed Block Tracking (CBT) for backup integration */
    int (*cbt_enable)(blk_backend_t *backend);
    int (*cbt_disable)(blk_backend_t *backend);
    int (*cbt_get_bitmap)(blk_backend_t *backend, void *bitmap_out, size_t size);
    uint64_t (*cbt_get_generation)(blk_backend_t *backend);
};

/* Backend configuration */
typedef struct blk_backend_config {
    blk_backend_type_t type; /* Backend type */
    const char *path;        /* File/device path */
    const char *format;      /* Format (raw, qcow2, etc.) */
    uint32_t flags;          /* Backend flags */
    uint64_t size;           /* Size (for create) */
    uint32_t sector_size;    /* Sector size */

    /* Cache settings */
    bool cache_writeback; /* Write-back cache */
    bool cache_direct;    /* Direct I/O */
    size_t cache_size;    /* Cache size (bytes) */

    /* QCOW2 specific */
    const char *backing_file;   /* Backing file path */
    const char *backing_format; /* Backing format */
    uint32_t cluster_size;      /* Cluster size */
    bool lazy_refcounts;        /* Lazy refcounts */
    bool preallocation;         /* Preallocate space */

    /* Encryption */
    const char *encryption_format; /* luks, pqc, etc. */
    const char *key_file;          /* Key file path */
    const uint8_t *key;            /* Key data */
    size_t key_len;                /* Key length */

    /* Network (NBD/iSCSI) */
    const char *host;        /* Server hostname */
    uint16_t port;           /* Server port */
    const char *export_name; /* Export name (NBD) */
    const char *target;      /* Target name (iSCSI) */
    const char *initiator;   /* Initiator name */
    const char *username;    /* Authentication */
    const char *password;
} blk_backend_config_t;

/* Backend instance */
struct blk_backend {
    blk_backend_type_t type; /* Backend type */
    blk_backend_ops_t *ops;  /* Operations */
    void *private;           /* Backend-specific data */

    /* Configuration */
    char *path;     /* Path/URL */
    uint32_t flags; /* Flags */

    /* Geometry */
    uint64_t size;        /* Total size (bytes) */
    uint32_t sector_size; /* Sector size */

    /* Statistics */
    blk_stats_t stats;

    /* Backing chain */
    blk_backend_t *backing; /* Backing file */

    /* Reference count */
    int refcount;

    /* Lock */
    void *lock; /* Mutex for thread safety */
};

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

/* Backend lifecycle */
blk_backend_t *blk_backend_create(blk_backend_config_t *config);
blk_backend_t *blk_backend_open(const char *path, uint32_t flags);
void blk_backend_close(blk_backend_t *backend);
void blk_backend_ref(blk_backend_t *backend);
void blk_backend_unref(blk_backend_t *backend);

/* Synchronous I/O */
ssize_t blk_read(blk_backend_t *backend, uint64_t offset, void *buf,
                 size_t len);
ssize_t blk_write(blk_backend_t *backend, uint64_t offset, const void *buf,
                  size_t len);
ssize_t blk_readv(blk_backend_t *backend, uint64_t offset, blk_iovec_t *iov,
                  int count);
ssize_t blk_writev(blk_backend_t *backend, uint64_t offset, blk_iovec_t *iov,
                   int count);

/* Asynchronous I/O */
int blk_submit(blk_backend_t *backend, blk_request_t *req);
int blk_poll(blk_backend_t *backend, int timeout_ms);

/* Control operations */
int blk_flush(blk_backend_t *backend);
int blk_discard(blk_backend_t *backend, uint64_t offset, uint64_t length);
int blk_write_zeroes(blk_backend_t *backend, uint64_t offset, uint64_t length,
                     bool unmap);
int blk_truncate(blk_backend_t *backend, uint64_t size);

/* Query */
uint64_t blk_get_size(blk_backend_t *backend);
uint32_t blk_get_sector_size(blk_backend_t *backend);
int blk_get_geometry(blk_backend_t *backend, blk_geometry_t *geom);
int blk_get_stats(blk_backend_t *backend, blk_stats_t *stats);
void blk_reset_stats(blk_backend_t *backend);
bool blk_is_read_only(blk_backend_t *backend);
bool blk_has_flag(blk_backend_t *backend, uint32_t flag);

/* Request helpers */
blk_request_t *blk_request_alloc(void);
void blk_request_free(blk_request_t *req);
void blk_request_init(blk_request_t *req, blk_request_type_t type,
                      uint64_t offset, uint64_t length);
int blk_request_add_iov(blk_request_t *req, void *buf, size_t len);

/* Backend registration */
int blk_backend_register(blk_backend_type_t type, blk_backend_ops_t *ops);
blk_backend_ops_t *blk_backend_get_ops(blk_backend_type_t type);

/* Format detection */
blk_backend_type_t blk_detect_format(const char *path);

/* Image creation */
int blk_create_image(blk_backend_config_t *config);

/* Type-specific creation */
blk_backend_t *blk_backend_create_raw(const char *path, uint32_t flags);
blk_backend_t *blk_backend_create_file(const char *path, uint32_t flags,
                                       size_t cache_size);
blk_backend_t *blk_backend_create_qcow2(const char *path, uint32_t flags);
blk_backend_t *blk_backend_create_encrypted(const char *path, uint32_t flags,
                                            const uint8_t *key, size_t key_len);
blk_backend_t *blk_backend_create_nbd(const char *host, uint16_t port,
                                      const char *export_name);
blk_backend_t *blk_backend_create_iscsi(const char *target,
                                        const char *initiator);
blk_backend_t *blk_backend_create_memory(uint64_t size);
blk_backend_t *blk_backend_create_null(uint64_t size);

/* Utility functions */
static inline uint64_t blk_bytes_to_sectors(uint64_t bytes,
                                            uint32_t sector_size) {
    return (bytes + sector_size - 1) / sector_size;
}

static inline uint64_t blk_sectors_to_bytes(uint64_t sectors,
                                            uint32_t sector_size) {
    return sectors * sector_size;
}

static inline bool blk_is_aligned(uint64_t offset, uint64_t length,
                                  uint32_t sector_size) {
    return (offset % sector_size == 0) && (length % sector_size == 0);
}

#endif /* QUANTAVIRT_STORAGE_BACKEND_H */