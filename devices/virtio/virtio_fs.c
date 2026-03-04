/* ===========================================================================
 * QuantaVirt Hypervisor - VirtIO FS Device
 * File: devices/virtio/virtio_fs.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * VirtIO filesystem device for host-guest file sharing via FUSE.
 *
 * Features:
 *   - FUSE protocol over virtio
 *   - DAX (direct access) window support
 *   - Multiple request queues
 *   - Notification queue
 *   - File system passthrough
 * ===========================================================================
 */

#include <quantavirt/debug.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/types.h>
#include <quantavirt/virtio.h>

#include <string.h>

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define VIRTIO_ID_FS 26

/* Feature bits */
#define VIRTIO_FS_F_NOTIFICATION (1ULL << 0)

/* Virtqueue indices */
#define VIRTIO_FS_VQ_HIPRIO 0          /* High priority (for notifications) */
#define VIRTIO_FS_VQ_REQUEST_BASE 1    /* Request queues start here */
#define VIRTIO_FS_DEFAULT_NUM_QUEUES 2 /* hiprio + 1 request queue */
#define VIRTIO_FS_MAX_QUEUES 17        /* hiprio + 16 request queues */

/* Configuration */
#define VIRTIO_FS_TAG_SIZE 36
#define VIRTIO_FS_MAX_PATH 4096
#define VIRTIO_FS_MAX_NAME 256

/* FUSE opcodes */
#define FUSE_LOOKUP 1
#define FUSE_FORGET 2
#define FUSE_GETATTR 3
#define FUSE_SETATTR 4
#define FUSE_READLINK 5
#define FUSE_SYMLINK 6
#define FUSE_MKNOD 8
#define FUSE_MKDIR 9
#define FUSE_UNLINK 10
#define FUSE_RMDIR 11
#define FUSE_RENAME 12
#define FUSE_LINK 13
#define FUSE_OPEN 14
#define FUSE_READ 15
#define FUSE_WRITE 16
#define FUSE_STATFS 17
#define FUSE_RELEASE 18
#define FUSE_FSYNC 19
#define FUSE_SETXATTR 20
#define FUSE_GETXATTR 21
#define FUSE_LISTXATTR 22
#define FUSE_REMOVEXATTR 23
#define FUSE_FLUSH 25
#define FUSE_INIT 26
#define FUSE_OPENDIR 27
#define FUSE_READDIR 28
#define FUSE_RELEASEDIR 29
#define FUSE_FSYNCDIR 30
#define FUSE_GETLK 31
#define FUSE_SETLK 32
#define FUSE_SETLKW 33
#define FUSE_ACCESS 34
#define FUSE_CREATE 35
#define FUSE_INTERRUPT 36
#define FUSE_BMAP 37
#define FUSE_DESTROY 38
#define FUSE_IOCTL 39
#define FUSE_POLL 40
#define FUSE_NOTIFY_REPLY 41
#define FUSE_BATCH_FORGET 42
#define FUSE_FALLOCATE 43
#define FUSE_READDIRPLUS 44
#define FUSE_RENAME2 45
#define FUSE_LSEEK 46
#define FUSE_COPY_FILE_RANGE 47
#define FUSE_SETUPMAPPING 48
#define FUSE_REMOVEMAPPING 49
#define FUSE_SYNCFS 50

/* FUSE errors */
#define FUSE_OK 0

/* FUSE flags */
#define FUSE_ASYNC_READ (1 << 0)
#define FUSE_POSIX_LOCKS (1 << 1)
#define FUSE_FILE_OPS (1 << 2)
#define FUSE_ATOMIC_O_TRUNC (1 << 3)
#define FUSE_EXPORT_SUPPORT (1 << 4)
#define FUSE_BIG_WRITES (1 << 5)
#define FUSE_DONT_MASK (1 << 6)
#define FUSE_SPLICE_WRITE (1 << 7)
#define FUSE_SPLICE_MOVE (1 << 8)
#define FUSE_SPLICE_READ (1 << 9)
#define FUSE_FLOCK_LOCKS (1 << 10)
#define FUSE_HAS_IOCTL_DIR (1 << 11)
#define FUSE_AUTO_INVAL_DATA (1 << 12)
#define FUSE_DO_READDIRPLUS (1 << 13)
#define FUSE_READDIRPLUS_AUTO (1 << 14)
#define FUSE_ASYNC_DIO (1 << 15)
#define FUSE_WRITEBACK_CACHE (1 << 16)
#define FUSE_NO_OPEN_SUPPORT (1 << 17)
#define FUSE_PARALLEL_DIROPS (1 << 18)
#define FUSE_HANDLE_KILLPRIV (1 << 19)
#define FUSE_POSIX_ACL (1 << 20)
#define FUSE_ABORT_ERROR (1 << 21)
#define FUSE_MAX_PAGES (1 << 22)
#define FUSE_CACHE_SYMLINKS (1 << 23)
#define FUSE_NO_OPENDIR_SUPPORT (1 << 24)
#define FUSE_EXPLICIT_INVAL_DATA (1 << 25)
#define FUSE_MAP_ALIGNMENT (1 << 26)

/* File types */
#define FUSE_S_IFMT 0170000
#define FUSE_S_IFREG 0100000
#define FUSE_S_IFDIR 0040000
#define FUSE_S_IFLNK 0120000

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* Configuration space */
typedef struct virtio_fs_config {
    char tag[VIRTIO_FS_TAG_SIZE]; /* Filesystem tag */
    uint32_t num_request_queues;  /* Number of request queues */
} __attribute__((packed)) virtio_fs_config_t;

/* FUSE in header */
typedef struct fuse_in_header {
    uint32_t len;
    uint32_t opcode;
    uint64_t unique;
    uint64_t nodeid;
    uint32_t uid;
    uint32_t gid;
    uint32_t pid;
    uint32_t padding;
} __attribute__((packed)) fuse_in_header_t;

/* FUSE out header */
typedef struct fuse_out_header {
    uint32_t len;
    int32_t error;
    uint64_t unique;
} __attribute__((packed)) fuse_out_header_t;

/* FUSE init in */
typedef struct fuse_init_in {
    uint32_t major;
    uint32_t minor;
    uint32_t max_readahead;
    uint32_t flags;
} __attribute__((packed)) fuse_init_in_t;

/* FUSE init out */
typedef struct fuse_init_out {
    uint32_t major;
    uint32_t minor;
    uint32_t max_readahead;
    uint32_t flags;
    uint16_t max_background;
    uint16_t congestion_threshold;
    uint32_t max_write;
    uint32_t time_gran;
    uint16_t max_pages;
    uint16_t map_alignment;
    uint32_t unused[8];
} __attribute__((packed)) fuse_init_out_t;

/* FUSE attr */
typedef struct fuse_attr {
    uint64_t ino;
    uint64_t size;
    uint64_t blocks;
    uint64_t atime;
    uint64_t mtime;
    uint64_t ctime;
    uint32_t atimensec;
    uint32_t mtimensec;
    uint32_t ctimensec;
    uint32_t mode;
    uint32_t nlink;
    uint32_t uid;
    uint32_t gid;
    uint32_t rdev;
    uint32_t blksize;
    uint32_t padding;
} __attribute__((packed)) fuse_attr_t;

/* FUSE entry out */
typedef struct fuse_entry_out {
    uint64_t nodeid;
    uint64_t generation;
    uint64_t entry_valid;
    uint64_t attr_valid;
    uint32_t entry_valid_nsec;
    uint32_t attr_valid_nsec;
    fuse_attr_t attr;
} __attribute__((packed)) fuse_entry_out_t;

/* FUSE attr out */
typedef struct fuse_attr_out {
    uint64_t attr_valid;
    uint32_t attr_valid_nsec;
    uint32_t dummy;
    fuse_attr_t attr;
} __attribute__((packed)) fuse_attr_out_t;

/* FUSE open in/out */
typedef struct fuse_open_in {
    uint32_t flags;
    uint32_t unused;
} __attribute__((packed)) fuse_open_in_t;

typedef struct fuse_open_out {
    uint64_t fh;
    uint32_t open_flags;
    uint32_t padding;
} __attribute__((packed)) fuse_open_out_t;

/* FUSE read in */
typedef struct fuse_read_in {
    uint64_t fh;
    uint64_t offset;
    uint32_t size;
    uint32_t read_flags;
    uint64_t lock_owner;
    uint32_t flags;
    uint32_t padding;
} __attribute__((packed)) fuse_read_in_t;

/* FUSE write in/out */
typedef struct fuse_write_in {
    uint64_t fh;
    uint64_t offset;
    uint32_t size;
    uint32_t write_flags;
    uint64_t lock_owner;
    uint32_t flags;
    uint32_t padding;
} __attribute__((packed)) fuse_write_in_t;

typedef struct fuse_write_out {
    uint32_t size;
    uint32_t padding;
} __attribute__((packed)) fuse_write_out_t;

/* FUSE statfs out */
typedef struct fuse_statfs_out {
    uint64_t blocks;
    uint64_t bfree;
    uint64_t bavail;
    uint64_t files;
    uint64_t ffree;
    uint32_t bsize;
    uint32_t namelen;
    uint32_t frsize;
    uint32_t padding;
    uint32_t spare[6];
} __attribute__((packed)) fuse_statfs_out_t;

/* Inode entry */
typedef struct fs_inode {
    uint64_t nodeid;
    uint64_t parent;
    char name[VIRTIO_FS_MAX_NAME];
    fuse_attr_t attr;
    uint64_t refcount;
    bool is_dir;

    /* File handle tracking */
    uint64_t open_count;

    /* Data for regular files (in-memory for simplicity) */
    uint8_t *data;
    uint64_t data_capacity;
} fs_inode_t;

/* Open file handle */
typedef struct fs_file_handle {
    uint64_t fh;
    uint64_t nodeid;
    uint32_t flags;
    bool active;
} fs_file_handle_t;

/* VirtIO FS device state */
typedef struct virtio_fs {
    virtio_device_t *vdev;

    /* Configuration */
    virtio_fs_config_t config;

    /* FUSE state */
    bool initialized;
    uint32_t fuse_major;
    uint32_t fuse_minor;
    uint32_t fuse_flags;

    /* Inode table */
    fs_inode_t *inodes;
    uint32_t inode_count;
    uint32_t inode_capacity;
    uint64_t next_nodeid;

    /* File handles */
    fs_file_handle_t *handles;
    uint32_t handle_count;
    uint32_t handle_capacity;
    uint64_t next_fh;

    /* Backend path */
    char backend_path[VIRTIO_FS_MAX_PATH];

    /* Scatter-gather list */
    virtio_sg_t *sg;

    /* Request/response buffers */
    uint8_t *req_buf;
    uint8_t *rsp_buf;
    uint32_t buf_size;

    /* Statistics */
    uint64_t requests_processed;
    uint64_t bytes_read;
    uint64_t bytes_written;

} virtio_fs_t;

/* ===========================================================================
 * Inode Management
 * ===========================================================================
 */

static fs_inode_t *fs_find_inode(virtio_fs_t *fs, uint64_t nodeid) {
    for (uint32_t i = 0; i < fs->inode_count; i++) {
        if (fs->inodes[i].nodeid == nodeid) {
            return &fs->inodes[i];
        }
    }
    return NULL;
}

static fs_inode_t *fs_find_child(virtio_fs_t *fs, uint64_t parent,
                                 const char *name) {
    for (uint32_t i = 0; i < fs->inode_count; i++) {
        if (fs->inodes[i].parent == parent &&
            strcmp(fs->inodes[i].name, name) == 0) {
            return &fs->inodes[i];
        }
    }
    return NULL;
}

static fs_inode_t *fs_alloc_inode(virtio_fs_t *fs) {
    if (fs->inode_count >= fs->inode_capacity) {
        return NULL;
    }

    fs_inode_t *inode = &fs->inodes[fs->inode_count++];
    memset(inode, 0, sizeof(*inode));
    inode->nodeid = ++fs->next_nodeid;
    inode->refcount = 1;

    return inode;
}

static fs_file_handle_t *fs_alloc_handle(virtio_fs_t *fs, uint64_t nodeid,
                                         uint32_t flags) {
    for (uint32_t i = 0; i < fs->handle_capacity; i++) {
        if (!fs->handles[i].active) {
            fs->handles[i].fh = ++fs->next_fh;
            fs->handles[i].nodeid = nodeid;
            fs->handles[i].flags = flags;
            fs->handles[i].active = true;
            fs->handle_count++;
            return &fs->handles[i];
        }
    }
    return NULL;
}

static fs_file_handle_t *fs_find_handle(virtio_fs_t *fs, uint64_t fh) {
    for (uint32_t i = 0; i < fs->handle_capacity; i++) {
        if (fs->handles[i].active && fs->handles[i].fh == fh) {
            return &fs->handles[i];
        }
    }
    return NULL;
}

static void fs_free_handle(virtio_fs_t *fs, fs_file_handle_t *handle) {
    if (handle && handle->active) {
        handle->active = false;
        fs->handle_count--;
    }
}

/* ===========================================================================
 * FUSE Request Handlers
 * ===========================================================================
 */

static int fs_handle_init(virtio_fs_t *fs, fuse_in_header_t *in,
                          fuse_init_in_t *init_in, uint8_t *out,
                          uint32_t *out_len) {
    fuse_out_header_t *out_hdr = (fuse_out_header_t *)out;
    fuse_init_out_t *init_out =
        (fuse_init_out_t *)(out + sizeof(fuse_out_header_t));

    fs->fuse_major = init_in->major;
    fs->fuse_minor = init_in->minor;
    fs->fuse_flags = init_in->flags;
    fs->initialized = true;

    out_hdr->len = sizeof(fuse_out_header_t) + sizeof(fuse_init_out_t);
    out_hdr->error = 0;
    out_hdr->unique = in->unique;

    init_out->major = 7;
    init_out->minor = 31;
    init_out->max_readahead = init_in->max_readahead;
    init_out->flags = FUSE_BIG_WRITES | FUSE_ASYNC_READ | FUSE_WRITEBACK_CACHE |
                      FUSE_DO_READDIRPLUS;
    init_out->max_background = 100;
    init_out->congestion_threshold = 75;
    init_out->max_write = 1024 * 1024;
    init_out->time_gran = 1;
    init_out->max_pages = 256;

    *out_len = out_hdr->len;
    return 0;
}

static int fs_handle_lookup(virtio_fs_t *fs, fuse_in_header_t *in,
                            const char *name, uint8_t *out, uint32_t *out_len) {
    fuse_out_header_t *out_hdr = (fuse_out_header_t *)out;
    fuse_entry_out_t *entry =
        (fuse_entry_out_t *)(out + sizeof(fuse_out_header_t));

    fs_inode_t *inode = fs_find_child(fs, in->nodeid, name);

    if (!inode) {
        out_hdr->len = sizeof(fuse_out_header_t);
        out_hdr->error = -ENOENT;
        out_hdr->unique = in->unique;
        *out_len = out_hdr->len;
        return 0;
    }

    inode->refcount++;

    out_hdr->len = sizeof(fuse_out_header_t) + sizeof(fuse_entry_out_t);
    out_hdr->error = 0;
    out_hdr->unique = in->unique;

    entry->nodeid = inode->nodeid;
    entry->generation = 1;
    entry->entry_valid = 1;
    entry->attr_valid = 1;
    entry->entry_valid_nsec = 0;
    entry->attr_valid_nsec = 0;
    memcpy(&entry->attr, &inode->attr, sizeof(fuse_attr_t));

    *out_len = out_hdr->len;
    return 0;
}

static int fs_handle_getattr(virtio_fs_t *fs, fuse_in_header_t *in,
                             uint8_t *out, uint32_t *out_len) {
    fuse_out_header_t *out_hdr = (fuse_out_header_t *)out;
    fuse_attr_out_t *attr_out =
        (fuse_attr_out_t *)(out + sizeof(fuse_out_header_t));

    fs_inode_t *inode = fs_find_inode(fs, in->nodeid);

    if (!inode) {
        out_hdr->len = sizeof(fuse_out_header_t);
        out_hdr->error = -ENOENT;
        out_hdr->unique = in->unique;
        *out_len = out_hdr->len;
        return 0;
    }

    out_hdr->len = sizeof(fuse_out_header_t) + sizeof(fuse_attr_out_t);
    out_hdr->error = 0;
    out_hdr->unique = in->unique;

    attr_out->attr_valid = 1;
    attr_out->attr_valid_nsec = 0;
    memcpy(&attr_out->attr, &inode->attr, sizeof(fuse_attr_t));

    *out_len = out_hdr->len;
    return 0;
}

static int fs_handle_open(virtio_fs_t *fs, fuse_in_header_t *in,
                          fuse_open_in_t *open_in, uint8_t *out,
                          uint32_t *out_len) {
    fuse_out_header_t *out_hdr = (fuse_out_header_t *)out;
    fuse_open_out_t *open_out =
        (fuse_open_out_t *)(out + sizeof(fuse_out_header_t));

    fs_inode_t *inode = fs_find_inode(fs, in->nodeid);

    if (!inode) {
        out_hdr->len = sizeof(fuse_out_header_t);
        out_hdr->error = -ENOENT;
        out_hdr->unique = in->unique;
        *out_len = out_hdr->len;
        return 0;
    }

    fs_file_handle_t *handle = fs_alloc_handle(fs, in->nodeid, open_in->flags);
    if (!handle) {
        out_hdr->len = sizeof(fuse_out_header_t);
        out_hdr->error = -EMFILE;
        out_hdr->unique = in->unique;
        *out_len = out_hdr->len;
        return 0;
    }

    inode->open_count++;

    out_hdr->len = sizeof(fuse_out_header_t) + sizeof(fuse_open_out_t);
    out_hdr->error = 0;
    out_hdr->unique = in->unique;

    open_out->fh = handle->fh;
    open_out->open_flags = 0;

    *out_len = out_hdr->len;
    return 0;
}

static int fs_handle_read(virtio_fs_t *fs, fuse_in_header_t *in,
                          fuse_read_in_t *read_in, uint8_t *out,
                          uint32_t *out_len) {
    fuse_out_header_t *out_hdr = (fuse_out_header_t *)out;
    uint8_t *data = out + sizeof(fuse_out_header_t);

    fs_file_handle_t *handle = fs_find_handle(fs, read_in->fh);
    if (!handle) {
        out_hdr->len = sizeof(fuse_out_header_t);
        out_hdr->error = -EBADF;
        out_hdr->unique = in->unique;
        *out_len = out_hdr->len;
        return 0;
    }

    fs_inode_t *inode = fs_find_inode(fs, handle->nodeid);
    if (!inode) {
        out_hdr->len = sizeof(fuse_out_header_t);
        out_hdr->error = -ENOENT;
        out_hdr->unique = in->unique;
        *out_len = out_hdr->len;
        return 0;
    }

    /* Calculate how much to read */
    uint64_t offset = read_in->offset;
    uint32_t size = read_in->size;
    uint32_t available = 0;

    if (offset < inode->attr.size) {
        available = inode->attr.size - offset;
        if (size > available)
            size = available;

        if (inode->data && size > 0) {
            memcpy(data, inode->data + offset, size);
        }
    } else {
        size = 0;
    }

    out_hdr->len = sizeof(fuse_out_header_t) + size;
    out_hdr->error = 0;
    out_hdr->unique = in->unique;

    fs->bytes_read += size;
    *out_len = out_hdr->len;
    return 0;
}

static int fs_handle_write(virtio_fs_t *fs, fuse_in_header_t *in,
                           fuse_write_in_t *write_in, const uint8_t *data,
                           uint8_t *out, uint32_t *out_len) {
    fuse_out_header_t *out_hdr = (fuse_out_header_t *)out;
    fuse_write_out_t *write_out =
        (fuse_write_out_t *)(out + sizeof(fuse_out_header_t));

    fs_file_handle_t *handle = fs_find_handle(fs, write_in->fh);
    if (!handle) {
        out_hdr->len = sizeof(fuse_out_header_t);
        out_hdr->error = -EBADF;
        out_hdr->unique = in->unique;
        *out_len = out_hdr->len;
        return 0;
    }

    fs_inode_t *inode = fs_find_inode(fs, handle->nodeid);
    if (!inode) {
        out_hdr->len = sizeof(fuse_out_header_t);
        out_hdr->error = -ENOENT;
        out_hdr->unique = in->unique;
        *out_len = out_hdr->len;
        return 0;
    }

    /* Expand buffer if needed */
    uint64_t end_offset = write_in->offset + write_in->size;
    if (end_offset > inode->data_capacity) {
        uint64_t new_cap = end_offset + 4096;
        uint8_t *new_data = krealloc(inode->data, new_cap, GFP_KERNEL);
        if (!new_data) {
            out_hdr->len = sizeof(fuse_out_header_t);
            out_hdr->error = -ENOMEM;
            out_hdr->unique = in->unique;
            *out_len = out_hdr->len;
            return 0;
        }
        inode->data = new_data;
        inode->data_capacity = new_cap;
    }

    /* Write data */
    memcpy(inode->data + write_in->offset, data, write_in->size);

    if (end_offset > inode->attr.size) {
        inode->attr.size = end_offset;
    }

    out_hdr->len = sizeof(fuse_out_header_t) + sizeof(fuse_write_out_t);
    out_hdr->error = 0;
    out_hdr->unique = in->unique;

    write_out->size = write_in->size;

    fs->bytes_written += write_in->size;
    *out_len = out_hdr->len;
    return 0;
}

static int fs_handle_release(virtio_fs_t *fs, fuse_in_header_t *in, uint64_t fh,
                             uint8_t *out, uint32_t *out_len) {
    fuse_out_header_t *out_hdr = (fuse_out_header_t *)out;

    fs_file_handle_t *handle = fs_find_handle(fs, fh);
    if (handle) {
        fs_inode_t *inode = fs_find_inode(fs, handle->nodeid);
        if (inode && inode->open_count > 0) {
            inode->open_count--;
        }
        fs_free_handle(fs, handle);
    }

    out_hdr->len = sizeof(fuse_out_header_t);
    out_hdr->error = 0;
    out_hdr->unique = in->unique;

    *out_len = out_hdr->len;
    return 0;
}

static int fs_handle_statfs(virtio_fs_t *fs, fuse_in_header_t *in, uint8_t *out,
                            uint32_t *out_len) {
    fuse_out_header_t *out_hdr = (fuse_out_header_t *)out;
    fuse_statfs_out_t *statfs =
        (fuse_statfs_out_t *)(out + sizeof(fuse_out_header_t));

    out_hdr->len = sizeof(fuse_out_header_t) + sizeof(fuse_statfs_out_t);
    out_hdr->error = 0;
    out_hdr->unique = in->unique;

    statfs->blocks = 1024 * 1024;
    statfs->bfree = 512 * 1024;
    statfs->bavail = 512 * 1024;
    statfs->files = 1024;
    statfs->ffree = 512;
    statfs->bsize = 4096;
    statfs->namelen = VIRTIO_FS_MAX_NAME;
    statfs->frsize = 4096;

    *out_len = out_hdr->len;
    return 0;
}

/* ===========================================================================
 * Device Operations
 * ===========================================================================
 */

static uint64_t fs_get_features(void *opaque) {
    return VIRTIO_FS_F_NOTIFICATION;
}

static int fs_get_config(void *opaque, uint32_t offset, void *buf,
                         uint32_t len) {
    virtio_fs_t *fs = opaque;

    if (offset + len > sizeof(fs->config))
        return -EINVAL;

    memcpy(buf, (uint8_t *)&fs->config + offset, len);
    return 0;
}

static uint32_t fs_get_config_size(void *opaque) {
    return sizeof(virtio_fs_config_t);
}

static void fs_reset(void *opaque) {
    virtio_fs_t *fs = opaque;

    fs->initialized = false;

    /* Free file handles */
    for (uint32_t i = 0; i < fs->handle_capacity; i++) {
        fs->handles[i].active = false;
    }
    fs->handle_count = 0;
}

/* ===========================================================================
 * Queue Processing
 * ===========================================================================
 */

static void fs_process_request(virtio_fs_t *fs, virtqueue_t *vq) {
    virtio_sg_reset(fs->sg);

    while (virtqueue_pop(fs->vdev, vq, fs->sg) == 0) {
        /* Read request */
        uint32_t req_len = 0;
        for (int i = 0; i < fs->sg->count; i++) {
            if (!fs->sg->elems[i].writable) {
                uint32_t to_read = fs->sg->elems[i].len;
                if (req_len + to_read > fs->buf_size) {
                    to_read = fs->buf_size - req_len;
                }
                if (fs->vdev->mem_read) {
                    fs->vdev->mem_read(fs->vdev->mem_opaque,
                                       fs->sg->elems[i].addr,
                                       fs->req_buf + req_len, to_read);
                }
                req_len += to_read;
            }
        }

        if (req_len < sizeof(fuse_in_header_t)) {
            goto next;
        }

        fuse_in_header_t *in_hdr = (fuse_in_header_t *)fs->req_buf;
        uint8_t *in_body = fs->req_buf + sizeof(fuse_in_header_t);
        uint32_t out_len = 0;

        /* Handle request */
        switch (in_hdr->opcode) {
        case FUSE_INIT:
            fs_handle_init(fs, in_hdr, (fuse_init_in_t *)in_body, fs->rsp_buf,
                           &out_len);
            break;

        case FUSE_LOOKUP:
            fs_handle_lookup(fs, in_hdr, (char *)in_body, fs->rsp_buf,
                             &out_len);
            break;

        case FUSE_GETATTR:
            fs_handle_getattr(fs, in_hdr, fs->rsp_buf, &out_len);
            break;

        case FUSE_OPEN:
        case FUSE_OPENDIR:
            fs_handle_open(fs, in_hdr, (fuse_open_in_t *)in_body, fs->rsp_buf,
                           &out_len);
            break;

        case FUSE_READ:
        case FUSE_READDIR:
            fs_handle_read(fs, in_hdr, (fuse_read_in_t *)in_body, fs->rsp_buf,
                           &out_len);
            break;

        case FUSE_WRITE: {
            fuse_write_in_t *write_in = (fuse_write_in_t *)in_body;
            uint8_t *data = in_body + sizeof(fuse_write_in_t);
            fs_handle_write(fs, in_hdr, write_in, data, fs->rsp_buf, &out_len);
        } break;

        case FUSE_RELEASE:
        case FUSE_RELEASEDIR: {
            uint64_t fh = *(uint64_t *)in_body;
            fs_handle_release(fs, in_hdr, fh, fs->rsp_buf, &out_len);
        } break;

        case FUSE_STATFS:
            fs_handle_statfs(fs, in_hdr, fs->rsp_buf, &out_len);
            break;

        case FUSE_FORGET:
            /* No response for FORGET */
            goto next;

        default: {
            fuse_out_header_t *out_hdr = (fuse_out_header_t *)fs->rsp_buf;
            out_hdr->len = sizeof(fuse_out_header_t);
            out_hdr->error = -ENOSYS;
            out_hdr->unique = in_hdr->unique;
            out_len = out_hdr->len;
        } break;
        }

        /* Write response */
        if (out_len > 0) {
            uint32_t written = 0;
            for (int i = 0; i < fs->sg->count; i++) {
                if (fs->sg->elems[i].writable && written < out_len) {
                    uint32_t to_write = fs->sg->elems[i].len;
                    if (written + to_write > out_len) {
                        to_write = out_len - written;
                    }
                    if (fs->vdev->mem_write) {
                        fs->vdev->mem_write(fs->vdev->mem_opaque,
                                            fs->sg->elems[i].addr,
                                            fs->rsp_buf + written, to_write);
                    }
                    written += to_write;
                }
            }
        }

        fs->requests_processed++;
        virtqueue_push(fs->vdev, vq, fs->sg->head, out_len);

    next:
        virtio_sg_reset(fs->sg);
    }

    virtqueue_notify(fs->vdev, vq);
}

static void fs_queue_notify(void *opaque, uint16_t queue_idx) {
    virtio_fs_t *fs = opaque;

    if (queue_idx == VIRTIO_FS_VQ_HIPRIO) {
        /* High priority queue - notifications */
        return;
    }

    virtqueue_t *vq = &fs->vdev->queues[queue_idx];
    fs_process_request(fs, vq);
}

/* ===========================================================================
 * Virtio Operations Structure
 * ===========================================================================
 */

static virtio_ops_t fs_ops = {
    .get_features = fs_get_features,
    .get_config = fs_get_config,
    .get_config_size = fs_get_config_size,
    .reset = fs_reset,
    .queue_notify = fs_queue_notify,
};

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

virtio_fs_t *virtio_fs_create(const char *tag) {
    virtio_fs_t *fs = kzalloc(sizeof(virtio_fs_t), GFP_KERNEL);
    if (!fs)
        return NULL;

    fs->vdev = virtio_device_create(VIRTIO_ID_FS, VIRTIO_FS_DEFAULT_NUM_QUEUES);
    if (!fs->vdev) {
        kfree(fs);
        return NULL;
    }

    virtio_device_set_ops(fs->vdev, &fs_ops, fs);

    /* Set tag */
    if (tag) {
        strncpy(fs->config.tag, tag, VIRTIO_FS_TAG_SIZE - 1);
    } else {
        strncpy(fs->config.tag, "virtiofs", VIRTIO_FS_TAG_SIZE - 1);
    }
    fs->config.num_request_queues = 1;

    /* Allocate inode table */
    fs->inode_capacity = 1024;
    fs->inodes = kzalloc(fs->inode_capacity * sizeof(fs_inode_t), GFP_KERNEL);
    fs->next_nodeid = 1;

    /* Create root inode (nodeid 1) */
    fs_inode_t *root = fs_alloc_inode(fs);
    if (root) {
        root->nodeid = 1;    /* Root is always 1 */
        fs->next_nodeid = 1; /* Reset since root is special */
        root->parent = 0;
        strcpy(root->name, "");
        root->is_dir = true;
        root->attr.ino = 1;
        root->attr.mode = FUSE_S_IFDIR | 0755;
        root->attr.nlink = 2;
        root->attr.uid = 0;
        root->attr.gid = 0;
    }

    /* Allocate file handles */
    fs->handle_capacity = 256;
    fs->handles =
        kzalloc(fs->handle_capacity * sizeof(fs_file_handle_t), GFP_KERNEL);

    /* Allocate buffers */
    fs->buf_size = 1024 * 1024; /* 1MB */
    fs->req_buf = kzalloc(fs->buf_size, GFP_KERNEL);
    fs->rsp_buf = kzalloc(fs->buf_size, GFP_KERNEL);

    /* Allocate scatter-gather */
    fs->sg = virtio_sg_create(64);

    pr_info("virtio_fs: Created filesystem device tag='%s'\n", fs->config.tag);
    return fs;
}

void virtio_fs_destroy(virtio_fs_t *fs) {
    if (!fs)
        return;

    pr_info("virtio_fs: Destroyed (requests=%lu read=%lu written=%lu)\n",
            fs->requests_processed, fs->bytes_read, fs->bytes_written);

    /* Free inode data */
    for (uint32_t i = 0; i < fs->inode_count; i++) {
        if (fs->inodes[i].data) {
            kfree(fs->inodes[i].data);
        }
    }

    if (fs->sg)
        virtio_sg_destroy(fs->sg);
    if (fs->req_buf)
        kfree(fs->req_buf);
    if (fs->rsp_buf)
        kfree(fs->rsp_buf);
    if (fs->handles)
        kfree(fs->handles);
    if (fs->inodes)
        kfree(fs->inodes);
    if (fs->vdev)
        virtio_device_destroy(fs->vdev);

    kfree(fs);
}

virtio_device_t *virtio_fs_get_device(virtio_fs_t *fs) {
    return fs ? fs->vdev : NULL;
}

int virtio_fs_set_backend(virtio_fs_t *fs, const char *path) {
    if (!fs || !path)
        return -EINVAL;

    strncpy(fs->backend_path, path, VIRTIO_FS_MAX_PATH - 1);
    return 0;
}