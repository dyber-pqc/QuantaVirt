/* ===========================================================================
 * QuantaVirt Hypervisor - Error Code Definitions
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Standard error codes for the QuantaVirt hypervisor kernel.
 * Functions return negative values on error (e.g., -EINVAL).
 * ===========================================================================
 */

#ifndef QUANTAVIRT_ERRNO_H
#define QUANTAVIRT_ERRNO_H

/* ===========================================================================
 * Error Codes
 * ===========================================================================
 * All defines are guarded with #ifndef so that this header can coexist
 * with the system <errno.h> in userspace (POSIX) compilation units.
 * ===========================================================================
 */

#ifndef ESUCCESS
#define ESUCCESS        0       /* Success */
#endif
#ifndef EPERM
#define EPERM           1       /* Operation not permitted */
#endif
#ifndef ENOENT
#define ENOENT          2       /* No such file or entry */
#endif
#ifndef EIO
#define EIO             3       /* I/O error */
#endif
#ifndef ENOMEM
#define ENOMEM          4       /* Out of memory */
#endif
#ifndef EACCES
#define EACCES          5       /* Permission denied */
#endif
#ifndef EFAULT
#define EFAULT          6       /* Bad address */
#endif
#ifndef EBUSY
#define EBUSY           7       /* Resource busy */
#endif
#ifndef EEXIST
#define EEXIST          8       /* Already exists */
#endif
#ifndef ENODEV
#define ENODEV          9       /* No such device */
#endif
#ifndef EINVAL
#define EINVAL          10      /* Invalid argument */
#endif
#ifndef ENOSPC
#define ENOSPC          11      /* No space left */
#endif
#ifndef ERANGE
#define ERANGE          12      /* Value out of range */
#endif
#ifndef ENOSYS
#define ENOSYS          13      /* Function not implemented */
#endif
#ifndef ENOTSUP
#define ENOTSUP         14      /* Not supported */
#endif
#ifndef EAGAIN
#define EAGAIN          15      /* Try again */
#endif
#ifndef ETIMEDOUT
#define ETIMEDOUT       16      /* Operation timed out */
#endif
#ifndef EOVERFLOW
#define EOVERFLOW       17      /* Value too large */
#endif
#ifndef ENOTCONN
#define ENOTCONN        18      /* Not connected */
#endif
#ifndef ECONNREFUSED
#define ECONNREFUSED    19      /* Connection refused */
#endif
#ifndef ECONNRESET
#define ECONNRESET      20      /* Connection reset */
#endif
#ifndef EALREADY
#define EALREADY        21      /* Already in progress */
#endif
#ifndef EINPROGRESS
#define EINPROGRESS     22      /* Operation in progress */
#endif
#ifndef ECANCELED
#define ECANCELED       23      /* Operation cancelled */
#endif
#ifndef EBADMSG
#define EBADMSG         24      /* Bad message */
#endif
#ifndef EPROTO
#define EPROTO          25      /* Protocol error */
#endif
#ifndef EMSGSIZE
#define EMSGSIZE        26      /* Message too large */
#endif
#ifndef EISCONN
#define EISCONN         27      /* Already connected */
#endif
#ifndef ENOTBLK
#define ENOTBLK         28      /* Block device required */
#endif
#ifndef EADDRINUSE
#define EADDRINUSE      29      /* Address already in use */
#endif
#ifndef EROFS
#define EROFS           30      /* Read-only file system */
#endif
#ifndef EPIPE
#define EPIPE           31      /* Broken pipe */
#endif
#ifndef EWOULDBLOCK
#define EWOULDBLOCK     EAGAIN  /* Operation would block */
#endif
#ifndef EBADF
#define EBADF           32      /* Bad file descriptor */
#endif
#ifndef EMFILE
#define EMFILE          33      /* Too many open files */
#endif
#ifndef EINTR
#define EINTR           34      /* Interrupted system call */
#endif
#ifndef EHOSTUNREACH
#define EHOSTUNREACH    35      /* No route to host */
#endif
#ifndef EOPNOTSUPP
#define EOPNOTSUPP      ENOTSUP /* Operation not supported */
#endif
#ifndef ENXIO
#define ENXIO           36      /* No such device or address */
#endif

/* ===========================================================================
 * Error Helpers
 * ===========================================================================
 */

#define IS_ERR_VALUE(x) ((x) < 0)

/**
 * Convert a pointer to an error code.
 * NULL pointers return -ENOMEM by convention.
 */
static inline int PTR_ERR(const void *ptr)
{
    return (int)(long)ptr;
}

/**
 * Convert an error code to a pointer.
 */
static inline void *ERR_PTR(int error)
{
    return (void *)(long)error;
}

/**
 * Check if a pointer is an error pointer.
 */
static inline int IS_ERR(const void *ptr)
{
    return (unsigned long)ptr >= (unsigned long)-4095;
}

#endif /* QUANTAVIRT_ERRNO_H */
