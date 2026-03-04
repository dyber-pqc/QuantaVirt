/* Enable O_DIRECT, fallocate flags, etc. on Linux */
#define _GNU_SOURCE

/* ===========================================================================
 * QuantaVirt Hypervisor - Raw Disk Image Backend
 * File: devices/storage/backends/raw.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Raw disk image backend for direct file/device access.
 *
 * Features:
 *   - Direct I/O support (O_DIRECT)
 *   - Asynchronous I/O (io_uring/aio)
 *   - Sparse file support
 *   - Discard/TRIM support
 *   - Write zeroes optimization
 * ===========================================================================
 */

#include "backend.h"
#include <quantavirt/debug.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/types.h>

#include <alloca.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <unistd.h>

/* Forward declaration */
extern char *kstrdup(const char *s, int flags);

/* Linux block device ioctls */
#ifdef __linux__
#include <linux/falloc.h>
#include <linux/fiemap.h>
#include <linux/fs.h>

#ifndef BLKDISCARD
#define BLKDISCARD _IO(0x12, 119)
#endif
#ifndef BLKZEROOUT
#define BLKZEROOUT _IO(0x12, 127)
#endif
#ifndef BLKGETSIZE64
#define BLKGETSIZE64 _IOR(0x12, 114, uint64_t)
#endif
#ifndef BLKSSZGET
#define BLKSSZGET _IO(0x12, 104)
#endif
#ifndef BLKPBSZGET
#define BLKPBSZGET _IO(0x12, 123)
#endif
#endif

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

/* Alignment for direct I/O */
#define RAW_ALIGN_SIZE 4096

/* Maximum preadv/pwritev count */
#define RAW_MAX_IOV 1024

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

typedef struct raw_backend {
    int fd;                        /* File descriptor */
    bool is_block;                 /* Is block device */
    bool direct_io;                /* Using O_DIRECT */
    uint64_t size;                 /* File/device size */
    uint32_t sector_size;          /* Logical sector size */
    uint32_t physical_sector_size; /* Physical sector size */

    /* Aligned buffer for unaligned I/O */
    void *bounce_buf;
    size_t bounce_size;

} raw_backend_t;

/* ===========================================================================
 * Helper Functions
 * ===========================================================================
 */

static int raw_get_size(int fd, bool is_block, uint64_t *size) {
    if (is_block) {
#ifdef BLKGETSIZE64
        if (ioctl(fd, BLKGETSIZE64, size) == 0) {
            return 0;
        }
#endif
        return -errno;
    } else {
        struct stat st;
        if (fstat(fd, &st) < 0) {
            return -errno;
        }
        *size = st.st_size;
        return 0;
    }
}

static int raw_get_sector_sizes(int fd, bool is_block, uint32_t *logical,
                                uint32_t *physical) {
    *logical = BLK_SECTOR_SIZE;
    *physical = BLK_SECTOR_SIZE;

    if (is_block) {
#ifdef BLKSSZGET
        int lss;
        if (ioctl(fd, BLKSSZGET, &lss) == 0) {
            *logical = lss;
        }
#endif
#ifdef BLKPBSZGET
        unsigned int pss;
        if (ioctl(fd, BLKPBSZGET, &pss) == 0) {
            *physical = pss;
        }
#endif
    }

    return 0;
}

static void *raw_alloc_aligned(size_t size, size_t align) {
    void *ptr = NULL;
    if (posix_memalign(&ptr, align, size) != 0) {
        return NULL;
    }
    return ptr;
}

/* ===========================================================================
 * Backend Operations
 * ===========================================================================
 */

static int raw_open(blk_backend_t *backend) {
    raw_backend_t *raw;
    struct stat st;
    int flags = O_RDWR;
    int fd;

    raw = kzalloc(sizeof(raw_backend_t), GFP_KERNEL);
    if (!raw)
        return -ENOMEM;

    /* Set open flags */
    if (backend->flags & BLK_FLAG_READ_ONLY) {
        flags = O_RDONLY;
    }
    if (backend->flags & BLK_FLAG_DIRECT_IO) {
        flags |= O_DIRECT;
        raw->direct_io = true;
    }
    if (backend->flags & BLK_FLAG_SYNC) {
        flags |= O_SYNC;
    }

    /* Open file/device */
    fd = open(backend->path, flags);
    if (fd < 0) {
        int err = -errno;
        /* Retry without O_DIRECT */
        if (raw->direct_io) {
            flags &= ~O_DIRECT;
            fd = open(backend->path, flags);
            if (fd >= 0) {
                raw->direct_io = false;
                pr_warn("raw: O_DIRECT not supported for %s\n", backend->path);
            }
        }
        if (fd < 0) {
            kfree(raw);
            return err;
        }
    }

    /* Check if block device */
    if (fstat(fd, &st) < 0) {
        close(fd);
        kfree(raw);
        return -errno;
    }
    raw->is_block = S_ISBLK(st.st_mode);

    /* Get size */
    if (raw_get_size(fd, raw->is_block, &raw->size) < 0) {
        close(fd);
        kfree(raw);
        return -EIO;
    }

    /* Get sector sizes */
    raw_get_sector_sizes(fd, raw->is_block, &raw->sector_size,
                         &raw->physical_sector_size);

    /* Allocate bounce buffer for unaligned I/O */
    if (raw->direct_io) {
        raw->bounce_size = 1024 * 1024; /* 1 MB */
        raw->bounce_buf = raw_alloc_aligned(raw->bounce_size, RAW_ALIGN_SIZE);
        if (!raw->bounce_buf) {
            close(fd);
            kfree(raw);
            return -ENOMEM;
        }
    }

    raw->fd = fd;
    backend->private = raw;
    backend->size = raw->size;
    backend->sector_size = raw->sector_size;

    pr_info("raw: Opened %s (size=%lu sectors=%lu block=%d direct=%d)\n",
            backend->path, raw->size, raw->size / raw->sector_size,
            raw->is_block, raw->direct_io);

    return 0;
}

static void raw_close(blk_backend_t *backend) {
    raw_backend_t *raw = backend->private;

    if (!raw)
        return;

    pr_info("raw: Closed %s (reads=%lu writes=%lu)\n", backend->path,
            backend->stats.read_ops, backend->stats.write_ops);

    if (raw->bounce_buf) {
        free(raw->bounce_buf);
    }
    if (raw->fd >= 0) {
        close(raw->fd);
    }
    kfree(raw);
    backend->private = NULL;
}

static ssize_t raw_read(blk_backend_t *backend, uint64_t offset, void *buf,
                        size_t len) {
    raw_backend_t *raw = backend->private;
    ssize_t ret;

    if (!raw || raw->fd < 0)
        return -ENODEV;
    if (offset + len > raw->size)
        return -EINVAL;

    /* Check alignment for direct I/O */
    if (raw->direct_io) {
        bool aligned = ((uintptr_t)buf % RAW_ALIGN_SIZE == 0) &&
                       (offset % raw->sector_size == 0) &&
                       (len % raw->sector_size == 0);

        if (!aligned && len <= raw->bounce_size) {
            /* Use bounce buffer */
            uint64_t aligned_offset = offset & ~(RAW_ALIGN_SIZE - 1);
            size_t aligned_len =
                ((offset + len + RAW_ALIGN_SIZE - 1) & ~(RAW_ALIGN_SIZE - 1)) -
                aligned_offset;

            if (aligned_len <= raw->bounce_size) {
                ret = pread(raw->fd, raw->bounce_buf, aligned_len,
                            aligned_offset);
                if (ret < 0)
                    return -errno;

                size_t buf_offset = offset - aligned_offset;
                memcpy(buf, (uint8_t *)raw->bounce_buf + buf_offset, len);

                backend->stats.read_ops++;
                backend->stats.read_bytes += len;
                return len;
            }
        }
    }

    ret = pread(raw->fd, buf, len, offset);
    if (ret < 0) {
        backend->stats.read_errors++;
        return -errno;
    }

    backend->stats.read_ops++;
    backend->stats.read_bytes += ret;
    return ret;
}

static ssize_t raw_write(blk_backend_t *backend, uint64_t offset,
                         const void *buf, size_t len) {
    raw_backend_t *raw = backend->private;
    ssize_t ret;

    if (!raw || raw->fd < 0)
        return -ENODEV;
    if (backend->flags & BLK_FLAG_READ_ONLY)
        return -EROFS;
    if (offset + len > raw->size)
        return -EINVAL;

    /* Check alignment for direct I/O */
    if (raw->direct_io) {
        bool aligned = ((uintptr_t)buf % RAW_ALIGN_SIZE == 0) &&
                       (offset % raw->sector_size == 0) &&
                       (len % raw->sector_size == 0);

        if (!aligned && len <= raw->bounce_size) {
            /* Use bounce buffer with read-modify-write */
            uint64_t aligned_offset = offset & ~(RAW_ALIGN_SIZE - 1);
            size_t aligned_len =
                ((offset + len + RAW_ALIGN_SIZE - 1) & ~(RAW_ALIGN_SIZE - 1)) -
                aligned_offset;

            if (aligned_len <= raw->bounce_size) {
                /* Read existing data */
                ret = pread(raw->fd, raw->bounce_buf, aligned_len,
                            aligned_offset);
                if (ret < 0)
                    return -errno;

                /* Modify */
                size_t buf_offset = offset - aligned_offset;
                memcpy((uint8_t *)raw->bounce_buf + buf_offset, buf, len);

                /* Write back */
                ret = pwrite(raw->fd, raw->bounce_buf, aligned_len,
                             aligned_offset);
                if (ret < 0)
                    return -errno;

                backend->stats.write_ops++;
                backend->stats.write_bytes += len;
                return len;
            }
        }
    }

    ret = pwrite(raw->fd, buf, len, offset);
    if (ret < 0) {
        backend->stats.write_errors++;
        return -errno;
    }

    backend->stats.write_ops++;
    backend->stats.write_bytes += ret;
    return ret;
}

static ssize_t raw_readv(blk_backend_t *backend, uint64_t offset,
                         blk_iovec_t *iov, int count) {
    raw_backend_t *raw = backend->private;
    struct iovec *liov;
    ssize_t ret;
    size_t total = 0;

    if (!raw || raw->fd < 0)
        return -ENODEV;
    if (count > RAW_MAX_IOV)
        count = RAW_MAX_IOV;

    liov = alloca(count * sizeof(struct iovec));
    for (int i = 0; i < count; i++) {
        liov[i].iov_base = iov[i].base;
        liov[i].iov_len = iov[i].len;
        total += iov[i].len;
    }

    if (offset + total > raw->size)
        return -EINVAL;

    ret = preadv(raw->fd, liov, count, offset);
    if (ret < 0) {
        backend->stats.read_errors++;
        return -errno;
    }

    backend->stats.read_ops++;
    backend->stats.read_bytes += ret;
    return ret;
}

static ssize_t raw_writev(blk_backend_t *backend, uint64_t offset,
                          blk_iovec_t *iov, int count) {
    raw_backend_t *raw = backend->private;
    struct iovec *liov;
    ssize_t ret;
    size_t total = 0;

    if (!raw || raw->fd < 0)
        return -ENODEV;
    if (backend->flags & BLK_FLAG_READ_ONLY)
        return -EROFS;
    if (count > RAW_MAX_IOV)
        count = RAW_MAX_IOV;

    liov = alloca(count * sizeof(struct iovec));
    for (int i = 0; i < count; i++) {
        liov[i].iov_base = iov[i].base;
        liov[i].iov_len = iov[i].len;
        total += iov[i].len;
    }

    if (offset + total > raw->size)
        return -EINVAL;

    ret = pwritev(raw->fd, liov, count, offset);
    if (ret < 0) {
        backend->stats.write_errors++;
        return -errno;
    }

    backend->stats.write_ops++;
    backend->stats.write_bytes += ret;
    return ret;
}

static int raw_flush(blk_backend_t *backend) {
    raw_backend_t *raw = backend->private;

    if (!raw || raw->fd < 0)
        return -ENODEV;

    if (fdatasync(raw->fd) < 0) {
        return -errno;
    }

    backend->stats.flush_ops++;
    return 0;
}

static int raw_discard(blk_backend_t *backend, uint64_t offset,
                       uint64_t length) {
    raw_backend_t *raw = backend->private;

    if (!raw || raw->fd < 0)
        return -ENODEV;
    if (backend->flags & BLK_FLAG_READ_ONLY)
        return -EROFS;

#ifdef __linux__
    if (raw->is_block) {
        uint64_t range[2] = {offset, length};
        if (ioctl(raw->fd, BLKDISCARD, range) < 0) {
            if (errno == EOPNOTSUPP)
                return -ENOTSUP;
            return -errno;
        }
        backend->stats.discard_ops++;
        return 0;
    } else {
        /* Use fallocate for files */
        if (fallocate(raw->fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
                      offset, length) < 0) {
            if (errno == EOPNOTSUPP)
                return -ENOTSUP;
            return -errno;
        }
        backend->stats.discard_ops++;
        return 0;
    }
#else
    return -ENOTSUP;
#endif
}

static int raw_write_zeroes(blk_backend_t *backend, uint64_t offset,
                            uint64_t length, bool unmap) {
    raw_backend_t *raw = backend->private;

    if (!raw || raw->fd < 0)
        return -ENODEV;
    if (backend->flags & BLK_FLAG_READ_ONLY)
        return -EROFS;

#ifdef __linux__
    if (raw->is_block) {
        uint64_t range[2] = {offset, length};
        if (ioctl(raw->fd, BLKZEROOUT, range) < 0) {
            if (errno == EOPNOTSUPP)
                goto fallback;
            return -errno;
        }
        return 0;
    } else {
        /* Use fallocate for files */
        int mode = FALLOC_FL_ZERO_RANGE;
        if (unmap)
            mode |= FALLOC_FL_PUNCH_HOLE;

        if (fallocate(raw->fd, mode, offset, length) < 0) {
            if (errno == EOPNOTSUPP)
                goto fallback;
            return -errno;
        }
        return 0;
    }
#endif

fallback:
    /* Fallback: write actual zeroes */
    {
        static const char zeroes[65536] = {0};
        uint64_t remaining = length;
        uint64_t pos = offset;

        while (remaining > 0) {
            size_t chunk =
                remaining < sizeof(zeroes) ? remaining : sizeof(zeroes);
            ssize_t ret = pwrite(raw->fd, zeroes, chunk, pos);
            if (ret < 0)
                return -errno;
            pos += ret;
            remaining -= ret;
        }
    }
    return 0;
}

static int raw_truncate(blk_backend_t *backend, uint64_t size) {
    raw_backend_t *raw = backend->private;

    if (!raw || raw->fd < 0)
        return -ENODEV;
    if (backend->flags & BLK_FLAG_READ_ONLY)
        return -EROFS;
    if (raw->is_block)
        return -ENOTSUP; /* Can't resize block devices */

    if (ftruncate(raw->fd, size) < 0) {
        return -errno;
    }

    raw->size = size;
    backend->size = size;
    return 0;
}

static int raw_get_geometry(blk_backend_t *backend, blk_geometry_t *geom) {
    raw_backend_t *raw = backend->private;

    if (!raw)
        return -ENODEV;

    memset(geom, 0, sizeof(*geom));
    geom->total_sectors = raw->size / raw->sector_size;
    geom->sector_size = raw->sector_size;
    geom->physical_sector_size = raw->physical_sector_size;
    geom->optimal_io_size = 128 * 1024; /* 128 KB */
    geom->min_io_size = raw->sector_size;
    geom->max_transfer = BLK_MAX_TRANSFER;
    geom->max_segments = BLK_MAX_SEGMENTS;

    /* Legacy CHS (for compatibility) */
    uint64_t sectors = geom->total_sectors;
    if (sectors > 16383 * 16 * 63) {
        geom->cylinders = 16383;
        geom->heads = 16;
        geom->sectors = 63;
    } else {
        geom->sectors = 63;
        geom->heads = 16;
        geom->cylinders = sectors / (63 * 16);
    }

    return 0;
}

static int raw_get_stats(blk_backend_t *backend, blk_stats_t *stats) {
    if (!stats)
        return -EINVAL;
    memcpy(stats, &backend->stats, sizeof(*stats));
    return 0;
}

static void raw_reset_stats(blk_backend_t *backend) {
    memset(&backend->stats, 0, sizeof(backend->stats));
}

/* ===========================================================================
 * Backend Registration
 * ===========================================================================
 */

static blk_backend_ops_t raw_ops = {
    .open = raw_open,
    .close = raw_close,
    .read = raw_read,
    .write = raw_write,
    .readv = raw_readv,
    .writev = raw_writev,
    .flush = raw_flush,
    .discard = raw_discard,
    .write_zeroes = raw_write_zeroes,
    .truncate = raw_truncate,
    .get_geometry = raw_get_geometry,
    .get_stats = raw_get_stats,
    .reset_stats = raw_reset_stats,
};

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

blk_backend_t *blk_backend_create_raw(const char *path, uint32_t flags) {
    blk_backend_t *backend;
    int ret;

    backend = kzalloc(sizeof(blk_backend_t), GFP_KERNEL);
    if (!backend)
        return NULL;

    backend->type = BLK_BACKEND_RAW;
    backend->ops = &raw_ops;
    backend->path = kstrdup(path, GFP_KERNEL);
    backend->flags = flags;
    backend->refcount = 1;

    ret = raw_open(backend);
    if (ret < 0) {
        kfree(backend->path);
        kfree(backend);
        return NULL;
    }

    return backend;
}

blk_backend_ops_t *blk_backend_raw_get_ops(void) { return &raw_ops; }

/* Create new raw image file */
int blk_raw_create(const char *path, uint64_t size, bool sparse) {
    int flags = O_WRONLY | O_CREAT | O_EXCL;
    int fd;

    fd = open(path, flags, 0644);
    if (fd < 0)
        return -errno;

    if (sparse) {
        /* Just set the size, leaving a sparse file */
        if (ftruncate(fd, size) < 0) {
            int err = -errno;
            close(fd);
            unlink(path);
            return err;
        }
    } else {
        /* Preallocate space */
#ifdef __linux__
        if (fallocate(fd, 0, 0, size) < 0) {
            if (errno != EOPNOTSUPP) {
                int err = -errno;
                close(fd);
                unlink(path);
                return err;
            }
            /* Fallback to ftruncate */
            if (ftruncate(fd, size) < 0) {
                int err = -errno;
                close(fd);
                unlink(path);
                return err;
            }
        }
#else
        if (ftruncate(fd, size) < 0) {
            int err = -errno;
            close(fd);
            unlink(path);
            return err;
        }
#endif
    }

    close(fd);
    pr_info("raw: Created image %s (size=%lu sparse=%d)\n", path, size,
            sparse);
    return 0;
}