/* ===========================================================================
 * QuantaVirt Hypervisor - PTY Character Backend
 * File: devices/serial/pty.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Pseudo-terminal backend for serial device emulation.
 *
 * Features:
 *   - PTY master/slave pair creation
 *   - Non-blocking I/O
 *   - Terminal settings (baud, parity, etc.)
 *   - Break signal handling
 *   - Multiple PTY support
 *   - Automatic symlink creation
 * ===========================================================================
 */

#define _GNU_SOURCE  /* Required for posix_openpt, grantpt, unlockpt, ptsname, cfmakeraw */

#include <fcntl.h>
#include <poll.h>
#include <quantavirt/debug.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/types.h>
#include <sys/ioctl.h>
#include <termios.h>

#include <errno.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* ===========================================================================
 * UART Backend Operations Type
 * ===========================================================================
 * Defines the operations table for UART character backends (PTY, file,
 * socket, stdio, null).  This would normally live in a shared UART header;
 * it is defined here so that the various backends can be compiled
 * independently.
 * ===========================================================================
 */

#ifndef QUANTAVIRT_UART_BACKEND_OPS_DEFINED
#define QUANTAVIRT_UART_BACKEND_OPS_DEFINED
typedef struct uart_backend_ops {
    int  (*write)(void *opaque, const uint8_t *buf, size_t len);
    int  (*read)(void *opaque, uint8_t *buf, size_t len);
    int  (*poll)(void *opaque);
    void (*set_break)(void *opaque, bool enable);
    void (*set_params)(void *opaque, int baud, int bits, char parity, int stop);
} uart_backend_ops_t;
#endif

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

/* Buffer sizes */
#define PTY_READ_BUF_SIZE 4096
#define PTY_WRITE_BUF_SIZE 4096

/* PTY name length */
#define PTY_NAME_MAX 256

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* PTY state */
typedef struct pty_state {
    int master_fd;                   /* Master PTY fd */
    char slave_name[PTY_NAME_MAX];   /* Slave PTY name */
    char symlink_path[PTY_NAME_MAX]; /* Optional symlink */
    bool symlink_created;

    /* Terminal settings */
    struct termios termios;
    int baud_rate;
    int data_bits;
    char parity;
    int stop_bits;

    /* Break state */
    bool break_enabled;

    /* Read buffer */
    uint8_t *read_buf;
    size_t read_buf_size;

    /* Statistics */
    uint64_t bytes_written;
    uint64_t bytes_read;

    /* Callback for data available */
    void (*data_cb)(void *opaque);
    void *data_opaque;

} pty_state_t;

/* ===========================================================================
 * Baud Rate Conversion
 * ===========================================================================
 */

static speed_t baud_to_speed(int baud) {
    switch (baud) {
    case 50:
        return B50;
    case 75:
        return B75;
    case 110:
        return B110;
    case 134:
        return B134;
    case 150:
        return B150;
    case 200:
        return B200;
    case 300:
        return B300;
    case 600:
        return B600;
    case 1200:
        return B1200;
    case 1800:
        return B1800;
    case 2400:
        return B2400;
    case 4800:
        return B4800;
    case 9600:
        return B9600;
    case 19200:
        return B19200;
    case 38400:
        return B38400;
    case 57600:
        return B57600;
    case 115200:
        return B115200;
    case 230400:
        return B230400;
#ifdef B460800
    case 460800:
        return B460800;
#endif
#ifdef B500000
    case 500000:
        return B500000;
#endif
#ifdef B576000
    case 576000:
        return B576000;
#endif
#ifdef B921600
    case 921600:
        return B921600;
#endif
#ifdef B1000000
    case 1000000:
        return B1000000;
#endif
    default:
        return B9600;
    }
}

/* ===========================================================================
 * Terminal Configuration
 * ===========================================================================
 */

static int pty_configure(pty_state_t *pty) {
    struct termios tio;

    if (tcgetattr(pty->master_fd, &tio) < 0) {
        return -errno;
    }

    /* Start with raw mode */
    cfmakeraw(&tio);

    /* Set baud rate */
    speed_t speed = baud_to_speed(pty->baud_rate);
    cfsetispeed(&tio, speed);
    cfsetospeed(&tio, speed);

    /* Character size */
    tio.c_cflag &= ~CSIZE;
    switch (pty->data_bits) {
    case 5:
        tio.c_cflag |= CS5;
        break;
    case 6:
        tio.c_cflag |= CS6;
        break;
    case 7:
        tio.c_cflag |= CS7;
        break;
    case 8:
    default:
        tio.c_cflag |= CS8;
        break;
    }

    /* Parity */
    tio.c_cflag &= ~(PARENB | PARODD);
    switch (pty->parity) {
    case 'E':
    case 'e':
        tio.c_cflag |= PARENB;
        break;
    case 'O':
    case 'o':
        tio.c_cflag |= PARENB | PARODD;
        break;
    case 'N':
    case 'n':
    default:
        break;
    }

    /* Stop bits */
    if (pty->stop_bits == 2) {
        tio.c_cflag |= CSTOPB;
    } else {
        tio.c_cflag &= ~CSTOPB;
    }

    /* Enable receiver, ignore modem control */
    tio.c_cflag |= CREAD | CLOCAL;

    /* No flow control */
    tio.c_cflag &= ~CRTSCTS;
    tio.c_iflag &= ~(IXON | IXOFF | IXANY);

    /* No processing */
    tio.c_lflag = 0;
    tio.c_oflag = 0;

    /* Immediate read */
    tio.c_cc[VMIN] = 0;
    tio.c_cc[VTIME] = 0;

    if (tcsetattr(pty->master_fd, TCSANOW, &tio) < 0) {
        return -errno;
    }

    pty->termios = tio;

    return 0;
}

/* ===========================================================================
 * Backend Operations
 * ===========================================================================
 */

static int pty_write(void *opaque, const uint8_t *buf, size_t len) {
    pty_state_t *pty = opaque;
    ssize_t ret;

    if (pty->master_fd < 0)
        return -ENODEV;

    ret = write(pty->master_fd, buf, len);
    if (ret < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return 0;
        }
        return -errno;
    }

    pty->bytes_written += ret;
    return ret;
}

static int pty_read(void *opaque, uint8_t *buf, size_t len) {
    pty_state_t *pty = opaque;
    ssize_t ret;

    if (pty->master_fd < 0)
        return -ENODEV;

    ret = read(pty->master_fd, buf, len);
    if (ret < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return 0;
        }
        return -errno;
    }

    pty->bytes_read += ret;
    return ret;
}

static int pty_poll(void *opaque) {
    pty_state_t *pty = opaque;
    struct pollfd pfd;

    if (pty->master_fd < 0)
        return 0;

    pfd.fd = pty->master_fd;
    pfd.events = POLLIN;
    pfd.revents = 0;

    int ret = poll(&pfd, 1, 0);
    if (ret > 0 && (pfd.revents & POLLIN)) {
        return 1;
    }

    return 0;
}

static void pty_set_break(void *opaque, bool enable) {
    pty_state_t *pty = opaque;

    if (pty->master_fd < 0)
        return;

    pty->break_enabled = enable;

    if (enable) {
        tcsendbreak(pty->master_fd, 0);
    }
}

static void pty_set_params(void *opaque, int baud, int bits, char parity,
                           int stop) {
    pty_state_t *pty = opaque;

    pty->baud_rate = baud;
    pty->data_bits = bits;
    pty->parity = parity;
    pty->stop_bits = stop;

    pty_configure(pty);
}

/* Backend operations table */
static uart_backend_ops_t pty_ops = {
    .write = pty_write,
    .read = pty_read,
    .poll = pty_poll,
    .set_break = pty_set_break,
    .set_params = pty_set_params,
};

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

pty_state_t *pty_create(const char *symlink_path) {
    pty_state_t *pty;
    int master_fd;

    pty = kzalloc(sizeof(pty_state_t), GFP_KERNEL);
    if (!pty)
        return NULL;

    /* Open PTY master */
    master_fd = posix_openpt(O_RDWR | O_NOCTTY | O_NONBLOCK);
    if (master_fd < 0) {
        pr_err("pty: Failed to open PTY master: %d\n", errno);
        kfree(pty);
        return NULL;
    }

    /* Grant access to slave */
    if (grantpt(master_fd) < 0) {
        pr_err("pty: grantpt failed: %d\n", errno);
        close(master_fd);
        kfree(pty);
        return NULL;
    }

    /* Unlock slave */
    if (unlockpt(master_fd) < 0) {
        pr_err("pty: unlockpt failed: %d\n", errno);
        close(master_fd);
        kfree(pty);
        return NULL;
    }

    /* Get slave name */
    char *slave_name = ptsname(master_fd);
    if (!slave_name) {
        pr_err("pty: ptsname failed: %d\n", errno);
        close(master_fd);
        kfree(pty);
        return NULL;
    }

    pty->master_fd = master_fd;
    strncpy(pty->slave_name, slave_name, PTY_NAME_MAX - 1);

    /* Default settings */
    pty->baud_rate = 115200;
    pty->data_bits = 8;
    pty->parity = 'N';
    pty->stop_bits = 1;

    /* Configure terminal */
    pty_configure(pty);

    /* Allocate read buffer */
    pty->read_buf = kmalloc(PTY_READ_BUF_SIZE, GFP_KERNEL);
    pty->read_buf_size = PTY_READ_BUF_SIZE;

    /* Create symlink if requested */
    if (symlink_path && symlink_path[0]) {
        unlink(symlink_path); /* Remove existing */
        if (symlink(pty->slave_name, symlink_path) == 0) {
            strncpy(pty->symlink_path, symlink_path, PTY_NAME_MAX - 1);
            pty->symlink_created = true;
            pr_info("pty: Created %s -> %s\n", symlink_path, pty->slave_name);
        } else {
            pr_warn("pty: Failed to create symlink %s: %d\n", symlink_path,
                    errno);
        }
    }

    pr_info("pty: Created PTY %s (fd=%d)\n", pty->slave_name, master_fd);

    return pty;
}

void pty_destroy(pty_state_t *pty) {
    if (!pty)
        return;

    pr_info("pty: Destroyed %s (written=%lu read=%lu)\n", pty->slave_name,
            pty->bytes_written, pty->bytes_read);

    /* Remove symlink */
    if (pty->symlink_created && pty->symlink_path[0]) {
        unlink(pty->symlink_path);
    }

    /* Close PTY */
    if (pty->master_fd >= 0) {
        close(pty->master_fd);
    }

    /* Free buffer */
    if (pty->read_buf) {
        kfree(pty->read_buf);
    }

    kfree(pty);
}

uart_backend_ops_t *pty_get_ops(void) { return &pty_ops; }

void *pty_get_opaque(pty_state_t *pty) { return pty; }

const char *pty_get_slave_name(pty_state_t *pty) {
    return pty ? pty->slave_name : NULL;
}

int pty_get_fd(pty_state_t *pty) { return pty ? pty->master_fd : -1; }

void pty_set_data_callback(pty_state_t *pty, void (*cb)(void *), void *opaque) {
    if (!pty)
        return;
    pty->data_cb = cb;
    pty->data_opaque = opaque;
}

/* ===========================================================================
 * File Backend
 * ===========================================================================
 */

typedef struct file_backend {
    int fd;
    char path[256];
    bool append;
    uint64_t bytes_written;
} file_backend_t;

static int file_write(void *opaque, const uint8_t *buf, size_t len) {
    file_backend_t *fb = opaque;
    ssize_t ret;

    if (fb->fd < 0)
        return -ENODEV;

    ret = write(fb->fd, buf, len);
    if (ret < 0)
        return -errno;

    fb->bytes_written += ret;
    return ret;
}

static int file_read(void *opaque, uint8_t *buf, size_t len) {
    /* File backend is write-only */
    return 0;
}

static int file_poll(void *opaque) { return 0; }

static uart_backend_ops_t file_ops = {
    .write = file_write,
    .read = file_read,
    .poll = file_poll,
};

file_backend_t *file_backend_create(const char *path, bool append) {
    file_backend_t *fb;
    int flags;

    fb = kzalloc(sizeof(file_backend_t), GFP_KERNEL);
    if (!fb)
        return NULL;

    flags = O_WRONLY | O_CREAT;
    if (append) {
        flags |= O_APPEND;
    } else {
        flags |= O_TRUNC;
    }

    fb->fd = open(path, flags, 0644);
    if (fb->fd < 0) {
        pr_err("file_backend: Failed to open %s: %d\n", path, errno);
        kfree(fb);
        return NULL;
    }

    strncpy(fb->path, path, sizeof(fb->path) - 1);
    fb->append = append;

    pr_info("file_backend: Created %s\n", path);

    return fb;
}

void file_backend_destroy(file_backend_t *fb) {
    if (!fb)
        return;

    pr_info("file_backend: Destroyed %s (written=%lu)\n", fb->path,
            fb->bytes_written);

    if (fb->fd >= 0)
        close(fb->fd);
    kfree(fb);
}

uart_backend_ops_t *file_backend_get_ops(void) { return &file_ops; }

void *file_backend_get_opaque(file_backend_t *fb) { return fb; }

/* ===========================================================================
 * Socket Backend (for network serial consoles)
 * ===========================================================================
 */

typedef struct socket_backend {
    int listen_fd; /* Listening socket */
    int client_fd; /* Connected client */
    uint16_t port;
    bool is_server;
    uint64_t bytes_written;
    uint64_t bytes_read;
} socket_backend_t;

static int socket_write(void *opaque, const uint8_t *buf, size_t len) {
    socket_backend_t *sb = opaque;
    ssize_t ret;

    if (sb->client_fd < 0)
        return -ENOTCONN;

    ret = send(sb->client_fd, buf, len, MSG_NOSIGNAL);
    if (ret < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK)
            return 0;
        if (errno == EPIPE || errno == ECONNRESET) {
            close(sb->client_fd);
            sb->client_fd = -1;
        }
        return -errno;
    }

    sb->bytes_written += ret;
    return ret;
}

static int socket_read(void *opaque, uint8_t *buf, size_t len) {
    socket_backend_t *sb = opaque;
    ssize_t ret;

    if (sb->client_fd < 0)
        return 0;

    ret = recv(sb->client_fd, buf, len, MSG_DONTWAIT);
    if (ret < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK)
            return 0;
        return -errno;
    }
    if (ret == 0) {
        /* Connection closed */
        close(sb->client_fd);
        sb->client_fd = -1;
        return 0;
    }

    sb->bytes_read += ret;
    return ret;
}

static int socket_poll(void *opaque) {
    socket_backend_t *sb = opaque;
    struct pollfd pfd;

    /* Check for new connections */
    if (sb->is_server && sb->client_fd < 0 && sb->listen_fd >= 0) {
        pfd.fd = sb->listen_fd;
        pfd.events = POLLIN;
        pfd.revents = 0;

        if (poll(&pfd, 1, 0) > 0 && (pfd.revents & POLLIN)) {
            int client = accept(sb->listen_fd, NULL, NULL);
            if (client >= 0) {
                fcntl(client, F_SETFL, O_NONBLOCK);
                sb->client_fd = client;
                pr_info("socket_backend: Client connected on port %d\n",
                        sb->port);
            }
        }
    }

    /* Check for data */
    if (sb->client_fd >= 0) {
        pfd.fd = sb->client_fd;
        pfd.events = POLLIN;
        pfd.revents = 0;

        if (poll(&pfd, 1, 0) > 0 && (pfd.revents & POLLIN)) {
            return 1;
        }
    }

    return 0;
}

static uart_backend_ops_t socket_ops = {
    .write = socket_write,
    .read = socket_read,
    .poll = socket_poll,
};

socket_backend_t *socket_backend_create(uint16_t port) {
    socket_backend_t *sb;
    struct sockaddr_in addr;
    int opt = 1;

    sb = kzalloc(sizeof(socket_backend_t), GFP_KERNEL);
    if (!sb)
        return NULL;

    sb->listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (sb->listen_fd < 0) {
        pr_err("socket_backend: Failed to create socket: %d\n", errno);
        kfree(sb);
        return NULL;
    }

    setsockopt(sb->listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);

    if (bind(sb->listen_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        pr_err("socket_backend: Failed to bind port %d: %d\n", port, errno);
        close(sb->listen_fd);
        kfree(sb);
        return NULL;
    }

    if (listen(sb->listen_fd, 1) < 0) {
        pr_err("socket_backend: Failed to listen: %d\n", errno);
        close(sb->listen_fd);
        kfree(sb);
        return NULL;
    }

    fcntl(sb->listen_fd, F_SETFL, O_NONBLOCK);

    sb->port = port;
    sb->client_fd = -1;
    sb->is_server = true;

    pr_info("socket_backend: Listening on port %d\n", port);

    return sb;
}

void socket_backend_destroy(socket_backend_t *sb) {
    if (!sb)
        return;

    pr_info("socket_backend: Destroyed port %d (written=%lu read=%lu)\n",
            sb->port, sb->bytes_written, sb->bytes_read);

    if (sb->client_fd >= 0)
        close(sb->client_fd);
    if (sb->listen_fd >= 0)
        close(sb->listen_fd);
    kfree(sb);
}

uart_backend_ops_t *socket_backend_get_ops(void) { return &socket_ops; }

void *socket_backend_get_opaque(socket_backend_t *sb) { return sb; }

/* ===========================================================================
 * Null Backend (discard output)
 * ===========================================================================
 */

static int null_write(void *opaque, const uint8_t *buf, size_t len) {
    return len; /* Discard */
}

static int null_read(void *opaque, uint8_t *buf, size_t len) { return 0; }

static int null_poll(void *opaque) { return 0; }

static uart_backend_ops_t null_ops = {
    .write = null_write,
    .read = null_read,
    .poll = null_poll,
};

uart_backend_ops_t *null_backend_get_ops(void) { return &null_ops; }

/* ===========================================================================
 * Stdio Backend (for debug console)
 * ===========================================================================
 */

typedef struct stdio_backend {
    int in_fd;
    int out_fd;
    struct termios orig_termios;
    bool termios_saved;
} stdio_backend_t;

static int stdio_write(void *opaque, const uint8_t *buf, size_t len) {
    stdio_backend_t *sb = opaque;
    return write(sb->out_fd, buf, len);
}

static int stdio_read(void *opaque, uint8_t *buf, size_t len) {
    stdio_backend_t *sb = opaque;
    ssize_t ret = read(sb->in_fd, buf, len);
    if (ret < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
        return 0;
    return ret < 0 ? -errno : ret;
}

static int stdio_poll(void *opaque) {
    stdio_backend_t *sb = opaque;
    struct pollfd pfd = {.fd = sb->in_fd, .events = POLLIN};
    return (poll(&pfd, 1, 0) > 0 && (pfd.revents & POLLIN)) ? 1 : 0;
}

static uart_backend_ops_t stdio_ops = {
    .write = stdio_write,
    .read = stdio_read,
    .poll = stdio_poll,
};

stdio_backend_t *stdio_backend_create(bool raw_mode) {
    stdio_backend_t *sb;

    sb = kzalloc(sizeof(stdio_backend_t), GFP_KERNEL);
    if (!sb)
        return NULL;

    sb->in_fd = STDIN_FILENO;
    sb->out_fd = STDOUT_FILENO;

    if (raw_mode && isatty(sb->in_fd)) {
        if (tcgetattr(sb->in_fd, &sb->orig_termios) == 0) {
            struct termios raw = sb->orig_termios;
            cfmakeraw(&raw);
            tcsetattr(sb->in_fd, TCSANOW, &raw);
            sb->termios_saved = true;
        }
        fcntl(sb->in_fd, F_SETFL, O_NONBLOCK);
    }

    return sb;
}

void stdio_backend_destroy(stdio_backend_t *sb) {
    if (!sb)
        return;

    if (sb->termios_saved) {
        tcsetattr(sb->in_fd, TCSANOW, &sb->orig_termios);
    }

    kfree(sb);
}

uart_backend_ops_t *stdio_backend_get_ops(void) { return &stdio_ops; }

void *stdio_backend_get_opaque(stdio_backend_t *sb) { return sb; }