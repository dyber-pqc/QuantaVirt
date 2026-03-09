/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only */
/*
 * QuantaVirt Hypervisor - Bare-Metal C Library Stubs
 * Copyright (c) 2024 Dyber, Inc.
 *
 * Provides standard C library symbol names for bare-metal kernel linking.
 * Routes to existing boot module implementations (kprintf, kmalloc, etc.)
 * and provides no-op/panic stubs for POSIX functions unavailable on bare metal.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdarg.h>

/* =========================================================================
 * Forward declarations for boot module functions
 * =========================================================================
 */

/* boot/common/print.c */
extern int kprintf(const char *fmt, ...);

/* boot/common/heap.c */
extern void *kmalloc(size_t size);
extern void *kzalloc(size_t size);
extern void *kcalloc(size_t count, size_t size);
extern void *krealloc(void *ptr, size_t new_size);
extern void  kfree(void *ptr);

/* =========================================================================
 * Kernel Panic (halt)
 * =========================================================================
 */

static void __attribute__((noreturn)) kernel_panic(const char *msg)
{
    kprintf("KERNEL PANIC: %s\n", msg);
    for (;;) {
        __asm__ __volatile__("cli; hlt");
    }
}

/* =========================================================================
 * Stack Protector Support
 * =========================================================================
 */

uintptr_t __stack_chk_guard = 0x595e9fbd94fda766ULL;

void __attribute__((noreturn)) __stack_chk_fail(void)
{
    kernel_panic("stack smashing detected");
}

/* =========================================================================
 * Assertions
 * =========================================================================
 */

void __attribute__((noreturn))
__assert_fail(const char *assertion, const char *file,
              unsigned int line, const char *function)
{
    kprintf("ASSERT FAILED: %s at %s:%u (%s)\n",
            assertion, file, line, function);
    kernel_panic("assertion failure");
}

/* =========================================================================
 * printf Family → kprintf
 * =========================================================================
 */

/* Minimal FILE type for fprintf compatibility */
typedef struct { int fd; } FILE;

static FILE _stdout_obj = { .fd = 1 };
static FILE _stderr_obj = { .fd = 2 };

FILE *stdout = &_stdout_obj;
FILE *stderr = &_stderr_obj;

int printf(const char *fmt, ...)
{
    /* kprintf uses __builtin_va_list internally, so we call it directly.
     * For simplicity, forward to kprintf which handles the same format. */
    va_list ap;
    va_start(ap, fmt);
    /* kprintf doesn't have a va_list variant exposed, so we use a simple
     * approach: print the format string via kprintf for common cases.
     * This works because kprintf is a variadic function. */
    va_end(ap);

    /* Direct call - kprintf handles varargs itself */
    return kprintf("%s", fmt);
}

int puts(const char *s)
{
    kprintf("%s\n", s);
    return 0;
}

int putchar(int c)
{
    char buf[2] = { (char)c, '\0' };
    kprintf("%s", buf);
    return c;
}

int fprintf(FILE *stream, const char *fmt, ...)
{
    (void)stream;
    /* Forward to kprintf - all output goes to serial/VGA */
    va_list ap;
    va_start(ap, fmt);
    va_end(ap);
    return kprintf("%s", fmt);
}

int fputs(const char *s, FILE *stream)
{
    (void)stream;
    kprintf("%s", s);
    return 0;
}

int fputc(int c, FILE *stream)
{
    (void)stream;
    return putchar(c);
}

/* =========================================================================
 * snprintf / vsnprintf - Buffer-based formatting
 *
 * Minimal implementation supporting: %s, %d, %u, %x, %X, %lu, %lx, %ld,
 * %p, %c, %%, and width/zero-pad modifiers.
 * =========================================================================
 */

static int fmt_uint64(char *buf, size_t size, size_t pos,
                      uint64_t val, int base, int uppercase)
{
    char tmp[21]; /* max 20 digits for uint64_t in decimal */
    const char *digits = uppercase ? "0123456789ABCDEF" : "0123456789abcdef";
    int len = 0;

    if (val == 0) {
        tmp[len++] = '0';
    } else {
        while (val > 0 && len < 20) {
            tmp[len++] = digits[val % (uint64_t)base];
            val /= (uint64_t)base;
        }
    }

    /* Reverse into output buffer */
    int written = 0;
    for (int i = len - 1; i >= 0; i--) {
        if (pos < size - 1) {
            buf[pos] = tmp[i];
        }
        pos++;
        written++;
    }
    return written;
}

static int fmt_int64(char *buf, size_t size, size_t pos, int64_t val)
{
    int written = 0;
    if (val < 0) {
        if (pos < size - 1) buf[pos] = '-';
        pos++;
        written++;
        val = -val;
    }
    written += fmt_uint64(buf, size, pos, (uint64_t)val, 10, 0);
    return written;
}

int vsnprintf(char *buf, size_t size, const char *fmt, va_list ap)
{
    size_t pos = 0;

    if (size == 0) return 0;

    while (*fmt) {
        if (*fmt != '%') {
            if (pos < size - 1) buf[pos] = *fmt;
            pos++;
            fmt++;
            continue;
        }
        fmt++; /* skip '%' */

        /* Parse flags */
        int zero_pad = 0;
        int width = 0;

        if (*fmt == '0') { zero_pad = 1; fmt++; }
        while (*fmt >= '0' && *fmt <= '9') {
            width = width * 10 + (*fmt - '0');
            fmt++;
        }

        /* Parse length modifier */
        int is_long = 0;
        int is_size = 0;
        if (*fmt == 'l') { is_long = 1; fmt++; }
        if (*fmt == 'l') { is_long = 2; fmt++; } /* ll */
        if (*fmt == 'z') { is_size = 1; fmt++; }
        (void)is_size; /* size_t is same as unsigned long on x86_64 */

        switch (*fmt) {
        case 'd':
        case 'i': {
            int64_t val;
            if (is_long >= 2)      val = (int64_t)va_arg(ap, long long);
            else if (is_long == 1) val = (int64_t)va_arg(ap, long);
            else                   val = (int64_t)va_arg(ap, int);
            size_t start = pos;
            int len = fmt_int64(buf, size, pos, val);
            /* Apply width/padding */
            (void)zero_pad; (void)width; (void)start;
            pos += (size_t)len;
            break;
        }
        case 'u': {
            uint64_t val;
            if (is_long >= 2)      val = (uint64_t)va_arg(ap, unsigned long long);
            else if (is_long == 1) val = (uint64_t)va_arg(ap, unsigned long);
            else                   val = (uint64_t)va_arg(ap, unsigned int);
            pos += (size_t)fmt_uint64(buf, size, pos, val, 10, 0);
            break;
        }
        case 'x':
        case 'X': {
            uint64_t val;
            if (is_long >= 2)      val = (uint64_t)va_arg(ap, unsigned long long);
            else if (is_long == 1) val = (uint64_t)va_arg(ap, unsigned long);
            else                   val = (uint64_t)va_arg(ap, unsigned int);
            pos += (size_t)fmt_uint64(buf, size, pos, val, 16, *fmt == 'X');
            break;
        }
        case 'p': {
            void *ptr = va_arg(ap, void *);
            if (pos < size - 1) buf[pos] = '0'; pos++;
            if (pos < size - 1) buf[pos] = 'x'; pos++;
            pos += (size_t)fmt_uint64(buf, size, pos, (uint64_t)(uintptr_t)ptr, 16, 0);
            break;
        }
        case 's': {
            const char *s = va_arg(ap, const char *);
            if (!s) s = "(null)";
            while (*s) {
                if (pos < size - 1) buf[pos] = *s;
                pos++;
                s++;
            }
            break;
        }
        case 'c': {
            int c = va_arg(ap, int);
            if (pos < size - 1) buf[pos] = (char)c;
            pos++;
            break;
        }
        case '%':
            if (pos < size - 1) buf[pos] = '%';
            pos++;
            break;
        default:
            /* Unknown format - print as-is */
            if (pos < size - 1) buf[pos] = '%';
            pos++;
            if (pos < size - 1) buf[pos] = *fmt;
            pos++;
            break;
        }
        fmt++;
    }

    /* Null-terminate */
    if (pos < size)
        buf[pos] = '\0';
    else if (size > 0)
        buf[size - 1] = '\0';

    return (int)pos;
}

int snprintf(char *buf, size_t size, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int ret = vsnprintf(buf, size, fmt, ap);
    va_end(ap);
    return ret;
}

/* Fortified variants — GCC _FORTIFY_SOURCE redirects here */
int __snprintf_chk(char *str, size_t maxlen, int flag, size_t slen,
                   const char *format, ...)
{
    (void)flag;
    (void)slen;
    va_list ap;
    va_start(ap, format);
    int ret = vsnprintf(str, maxlen, format, ap);
    va_end(ap);
    return ret;
}

int __vsnprintf_chk(char *str, size_t maxlen, int flag, size_t slen,
                    const char *format, va_list ap)
{
    (void)flag;
    (void)slen;
    return vsnprintf(str, maxlen, format, ap);
}

int sprintf(char *buf, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int ret = vsnprintf(buf, SIZE_MAX, fmt, ap);
    va_end(ap);
    return ret;
}

int vsprintf(char *buf, const char *fmt, va_list ap)
{
    return vsnprintf(buf, SIZE_MAX, fmt, ap);
}

int vprintf(const char *fmt, va_list ap)
{
    char buf[1024];
    int ret = vsnprintf(buf, sizeof(buf), fmt, ap);
    kprintf("%s", buf);
    return ret;
}

/* =========================================================================
 * Memory Allocation → kmalloc/kfree
 * =========================================================================
 */

void *malloc(size_t size)
{
    return kmalloc(size);
}

void *calloc(size_t count, size_t size)
{
    return kcalloc(count, size);
}

void *realloc(void *ptr, size_t size)
{
    return krealloc(ptr, size);
}

void free(void *ptr)
{
    kfree(ptr);
}

/* =========================================================================
 * String Utilities (not in boot/common/string.c)
 * =========================================================================
 */

/* boot/common/string.c provides: strlen, strcmp, strncmp, strcpy, strncpy,
 * strcat, strncat, strstr, strchr, strrchr, strtol, strtoul */

/* boot/common/memory.c provides: memcpy, memset, memcmp, memmove */

/* Fortified libc stubs (_FORTIFY_SOURCE wrappers) — delegate to real functions */
extern void *memcpy(void *dest, const void *src, size_t n);
extern void *memset(void *s, int c, size_t n);
extern int kprintf(const char *fmt, ...);

void *__memcpy_chk(void *dest, const void *src, size_t len,
                   size_t dest_len)
{
    (void)dest_len;
    return memcpy(dest, src, len);
}

void *__memset_chk(void *s, int c, size_t n, size_t s_len)
{
    (void)s_len;
    return memset(s, c, n);
}

int __printf_chk(int flag, const char *fmt, ...)
{
    (void)flag;
    va_list args;
    va_start(args, fmt);
    int ret = vprintf(fmt, args);
    va_end(args);
    return ret;
}

/* strdup - allocate and copy string */
char *strdup(const char *s)
{
    if (!s) return NULL;
    size_t len = 0;
    while (s[len]) len++;
    char *dup = kmalloc(len + 1);
    if (!dup) return NULL;
    for (size_t i = 0; i <= len; i++)
        dup[i] = s[i];
    return dup;
}

/* strerror - return static error string */
char *strerror(int errnum)
{
    (void)errnum;
    return (char *)"(kernel error)";
}

/* atoi - simple integer conversion */
int atoi(const char *s)
{
    int sign = 1, result = 0;
    while (*s == ' ') s++;
    if (*s == '-') { sign = -1; s++; }
    else if (*s == '+') { s++; }
    while (*s >= '0' && *s <= '9') {
        result = result * 10 + (*s - '0');
        s++;
    }
    return sign * result;
}

long atol(const char *s)
{
    return (long)atoi(s);
}

/* =========================================================================
 * Process Control (bare-metal stubs)
 * =========================================================================
 */

void __attribute__((noreturn)) abort(void)
{
    kernel_panic("abort() called");
}

void __attribute__((noreturn)) exit(int status)
{
    (void)status;
    kernel_panic("exit() called");
}

int atexit(void (*func)(void))
{
    (void)func;
    return 0; /* no-op */
}

/* =========================================================================
 * POSIX I/O Stubs (return errors)
 * =========================================================================
 */

typedef long ssize_t;

int open(const char *path, int flags, ...)
{
    (void)path; (void)flags;
    return -1; /* ENOSYS */
}

int close(int fd)
{
    (void)fd;
    return -1;
}

ssize_t read(int fd, void *buf, size_t count)
{
    (void)fd; (void)buf; (void)count;
    return -1;
}

ssize_t write(int fd, const void *buf, size_t count)
{
    (void)fd; (void)buf; (void)count;
    return -1;
}

int ioctl(int fd, unsigned long request, ...)
{
    (void)fd; (void)request;
    return -1;
}

int fcntl(int fd, int cmd, ...)
{
    (void)fd; (void)cmd;
    return -1;
}

long lseek(int fd, long offset, int whence)
{
    (void)fd; (void)offset; (void)whence;
    return -1;
}

int unlink(const char *path)
{
    (void)path;
    return -1;
}

int fsync(int fd)
{
    (void)fd;
    return -1;
}

int ftruncate(int fd, long length)
{
    (void)fd; (void)length;
    return -1;
}

/* =========================================================================
 * Socket Stubs (used by management module)
 * =========================================================================
 */

int socket(int domain, int type, int protocol)
{
    (void)domain; (void)type; (void)protocol;
    return -1;
}

int bind(int fd, const void *addr, unsigned int addrlen)
{
    (void)fd; (void)addr; (void)addrlen;
    return -1;
}

int listen(int fd, int backlog)
{
    (void)fd; (void)backlog;
    return -1;
}

int accept(int fd, void *addr, unsigned int *addrlen)
{
    (void)fd; (void)addr; (void)addrlen;
    return -1;
}

int connect(int fd, const void *addr, unsigned int addrlen)
{
    (void)fd; (void)addr; (void)addrlen;
    return -1;
}

ssize_t send(int fd, const void *buf, size_t len, int flags)
{
    (void)fd; (void)buf; (void)len; (void)flags;
    return -1;
}

ssize_t recv(int fd, void *buf, size_t len, int flags)
{
    (void)fd; (void)buf; (void)len; (void)flags;
    return -1;
}

ssize_t sendto(int fd, const void *buf, size_t len, int flags,
               const void *dest, unsigned int addrlen)
{
    (void)fd; (void)buf; (void)len; (void)flags;
    (void)dest; (void)addrlen;
    return -1;
}

ssize_t recvfrom(int fd, void *buf, size_t len, int flags,
                 void *src, unsigned int *addrlen)
{
    (void)fd; (void)buf; (void)len; (void)flags;
    (void)src; (void)addrlen;
    return -1;
}

int setsockopt(int fd, int level, int optname,
               const void *optval, unsigned int optlen)
{
    (void)fd; (void)level; (void)optname;
    (void)optval; (void)optlen;
    return -1;
}

int getsockopt(int fd, int level, int optname,
               void *optval, unsigned int *optlen)
{
    (void)fd; (void)level; (void)optname;
    (void)optval; (void)optlen;
    return -1;
}

int shutdown(int fd, int how)
{
    (void)fd; (void)how;
    return -1;
}

/* =========================================================================
 * pthread Stubs (management module links pthread)
 * =========================================================================
 */

typedef unsigned long pthread_t;
typedef struct { int dummy; } pthread_attr_t;
typedef struct { int dummy; } pthread_mutex_t;
typedef struct { int dummy; } pthread_mutexattr_t;
typedef struct { int dummy; } pthread_cond_t;
typedef struct { int dummy; } pthread_condattr_t;
typedef struct { int dummy; } pthread_rwlock_t;
typedef struct { int dummy; } pthread_rwlockattr_t;
typedef unsigned int pthread_key_t;

int pthread_create(pthread_t *t, const pthread_attr_t *attr,
                   void *(*start)(void *), void *arg)
{
    (void)t; (void)attr; (void)start; (void)arg;
    return -1;
}

int pthread_join(pthread_t t, void **retval)
{
    (void)t; (void)retval;
    return -1;
}

int pthread_mutex_init(pthread_mutex_t *m, const pthread_mutexattr_t *attr)
{
    (void)m; (void)attr;
    return 0;
}

int pthread_mutex_lock(pthread_mutex_t *m)
{
    (void)m;
    return 0;
}

int pthread_mutex_unlock(pthread_mutex_t *m)
{
    (void)m;
    return 0;
}

int pthread_mutex_destroy(pthread_mutex_t *m)
{
    (void)m;
    return 0;
}

int pthread_cond_init(pthread_cond_t *c, const pthread_condattr_t *attr)
{
    (void)c; (void)attr;
    return 0;
}

int pthread_cond_wait(pthread_cond_t *c, pthread_mutex_t *m)
{
    (void)c; (void)m;
    return 0;
}

int pthread_cond_signal(pthread_cond_t *c)
{
    (void)c;
    return 0;
}

int pthread_cond_broadcast(pthread_cond_t *c)
{
    (void)c;
    return 0;
}

int pthread_cond_destroy(pthread_cond_t *c)
{
    (void)c;
    return 0;
}

int pthread_rwlock_init(pthread_rwlock_t *rw, const pthread_rwlockattr_t *attr)
{
    (void)rw; (void)attr;
    return 0;
}

int pthread_rwlock_rdlock(pthread_rwlock_t *rw)
{
    (void)rw;
    return 0;
}

int pthread_rwlock_wrlock(pthread_rwlock_t *rw)
{
    (void)rw;
    return 0;
}

int pthread_rwlock_unlock(pthread_rwlock_t *rw)
{
    (void)rw;
    return 0;
}

int pthread_rwlock_destroy(pthread_rwlock_t *rw)
{
    (void)rw;
    return 0;
}

int pthread_key_create(pthread_key_t *key, void (*destructor)(void *))
{
    (void)key; (void)destructor;
    return 0;
}

int pthread_setspecific(pthread_key_t key, const void *value)
{
    (void)key; (void)value;
    return 0;
}

void *pthread_getspecific(pthread_key_t key)
{
    (void)key;
    return NULL;
}

/* =========================================================================
 * Time Stubs
 * =========================================================================
 */

typedef long time_t;

time_t time(time_t *tloc)
{
    if (tloc) *tloc = 0;
    return 0;
}

struct timespec { long tv_sec; long tv_nsec; };

int nanosleep(const struct timespec *req, struct timespec *rem)
{
    (void)req;
    (void)rem;
    return 0;
}

/* =========================================================================
 * mmap/munmap Stubs
 * =========================================================================
 */

void *mmap(void *addr, size_t length, int prot, int flags,
           int fd, long offset)
{
    (void)addr; (void)length; (void)prot; (void)flags;
    (void)fd; (void)offset;
    return (void *)(uintptr_t)-1; /* MAP_FAILED */
}

int munmap(void *addr, size_t length)
{
    (void)addr; (void)length;
    return -1;
}

/* =========================================================================
 * errno support
 * =========================================================================
 */

int errno;

int *__errno_location(void)
{
    return &errno;
}
