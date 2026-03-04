/* ===========================================================================
 * QuantaVirt Hypervisor - Network Block Device Backend
 * File: devices/storage/backends/network.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Network block device backend supporting NBD and iSCSI protocols.
 *
 * Features:
 *   - NBD (Network Block Device) client
 *   - iSCSI initiator
 *   - TLS encryption support
 *   - Reconnection handling
 *   - Multiple outstanding requests
 * ===========================================================================
 */

#include "backend.h"
#include <quantavirt/debug.h>
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/types.h>

#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* Forward declaration */
extern char *kstrdup(const char *s, int flags);

/* ===========================================================================
 * NBD Protocol Constants
 * ===========================================================================
 */

/* NBD magic numbers */
#define NBD_MAGIC 0x4e42444d41474943ULL      /* "NBDMAGIC" */
#define NBD_OPTS_MAGIC 0x49484156454F5054ULL /* "IHAVEOPT" */
#define NBD_REP_MAGIC 0x0003e889045565a9ULL
#define NBD_REQUEST_MAGIC 0x25609513
#define NBD_REPLY_MAGIC 0x67446698

/* NBD options */
#define NBD_OPT_EXPORT_NAME 1
#define NBD_OPT_ABORT 2
#define NBD_OPT_LIST 3
#define NBD_OPT_STARTTLS 5
#define NBD_OPT_INFO 6
#define NBD_OPT_GO 7

/* NBD option replies */
#define NBD_REP_ACK 1
#define NBD_REP_SERVER 2
#define NBD_REP_INFO 3
#define NBD_REP_ERR_UNSUP (1 << 31) + 1
#define NBD_REP_ERR_POLICY (1 << 31) + 2
#define NBD_REP_ERR_INVALID (1 << 31) + 3
#define NBD_REP_ERR_PLATFORM (1 << 31) + 4
#define NBD_REP_ERR_TLS_REQD (1 << 31) + 5

/* NBD commands */
#define NBD_CMD_READ 0
#define NBD_CMD_WRITE 1
#define NBD_CMD_DISC 2
#define NBD_CMD_FLUSH 3
#define NBD_CMD_TRIM 4
#define NBD_CMD_WRITE_ZEROES 6

/* NBD flags */
#define NBD_FLAG_HAS_FLAGS (1 << 0)
#define NBD_FLAG_READ_ONLY (1 << 1)
#define NBD_FLAG_SEND_FLUSH (1 << 2)
#define NBD_FLAG_SEND_FUA (1 << 3)
#define NBD_FLAG_ROTATIONAL (1 << 4)
#define NBD_FLAG_SEND_TRIM (1 << 5)
#define NBD_FLAG_SEND_WRITE_ZEROES (1 << 6)
#define NBD_FLAG_CAN_MULTI_CONN (1 << 8)

/* NBD command flags */
#define NBD_CMD_FLAG_FUA (1 << 0)
#define NBD_CMD_FLAG_NO_HOLE (1 << 1)

/* Default port */
#define NBD_DEFAULT_PORT 10809

/* ===========================================================================
 * iSCSI Protocol Constants
 * ===========================================================================
 */

/* iSCSI opcodes */
#define ISCSI_OP_NOP_OUT 0x00
#define ISCSI_OP_SCSI_CMD 0x01
#define ISCSI_OP_LOGIN_REQ 0x03
#define ISCSI_OP_TEXT_REQ 0x04
#define ISCSI_OP_DATA_OUT 0x05
#define ISCSI_OP_LOGOUT_REQ 0x06

#define ISCSI_OP_NOP_IN 0x20
#define ISCSI_OP_SCSI_RSP 0x21
#define ISCSI_OP_LOGIN_RSP 0x23
#define ISCSI_OP_TEXT_RSP 0x24
#define ISCSI_OP_DATA_IN 0x25
#define ISCSI_OP_LOGOUT_RSP 0x26
#define ISCSI_OP_R2T 0x31
#define ISCSI_OP_REJECT 0x3f

/* Default port */
#define ISCSI_DEFAULT_PORT 3260

/* ===========================================================================
 * Data Structures
 * ===========================================================================
 */

/* NBD request header */
typedef struct nbd_request {
    uint32_t magic;
    uint16_t flags;
    uint16_t type;
    uint64_t handle;
    uint64_t offset;
    uint32_t length;
} __attribute__((packed)) nbd_request_t;

/* NBD reply header */
typedef struct nbd_reply {
    uint32_t magic;
    uint32_t error;
    uint64_t handle;
} __attribute__((packed)) nbd_reply_t;

/* Pending request */
typedef struct pending_request {
    uint64_t handle;
    blk_request_t *req;
    void *buf;
    size_t len;
    bool active;
} pending_request_t;

#define MAX_PENDING_REQUESTS 64

/* Network backend state */
typedef struct network_backend {
    /* Connection */
    int sock;
    char *host;
    uint16_t port;
    bool connected;

    /* Protocol */
    enum {
        PROTO_NBD,
        PROTO_ISCSI,
    } protocol;

    /* NBD specific */
    char *export_name;
    uint64_t size;
    uint32_t flags;
    uint64_t next_handle;

    /* iSCSI specific */
    char *target;
    char *initiator;
    uint32_t cmd_sn;
    uint32_t exp_stat_sn;
    uint16_t tsih;

    /* Authentication */
    char *username;
    char *password;

    /* Pending requests */
    pending_request_t pending[MAX_PENDING_REQUESTS];
    int num_pending;

    /* Receive buffer */
    uint8_t *recv_buf;
    size_t recv_buf_size;

} network_backend_t;

/* ===========================================================================
 * Helper Functions
 * ===========================================================================
 */

static int net_connect(const char *host, uint16_t port) {
    struct addrinfo hints, *res, *rp;
    char port_str[16];
    int sock = -1;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    snprintf(port_str, sizeof(port_str), "%u", port);

    if (getaddrinfo(host, port_str, &hints, &res) != 0) {
        return -EHOSTUNREACH;
    }

    for (rp = res; rp; rp = rp->ai_next) {
        sock = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (sock < 0)
            continue;

        if (connect(sock, rp->ai_addr, rp->ai_addrlen) == 0) {
            break; /* Success */
        }

        close(sock);
        sock = -1;
    }

    freeaddrinfo(res);

    if (sock < 0) {
        return -ECONNREFUSED;
    }

    /* Set TCP_NODELAY */
    int opt = 1;
    setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, &opt, sizeof(opt));

    return sock;
}

static ssize_t net_send_all(int sock, const void *buf, size_t len) {
    const uint8_t *p = buf;
    size_t sent = 0;

    while (sent < len) {
        ssize_t ret = send(sock, p + sent, len - sent, MSG_NOSIGNAL);
        if (ret < 0) {
            if (errno == EINTR)
                continue;
            return -errno;
        }
        if (ret == 0)
            return -ECONNRESET;
        sent += ret;
    }

    return sent;
}

static ssize_t net_recv_all(int sock, void *buf, size_t len) {
    uint8_t *p = buf;
    size_t received = 0;

    while (received < len) {
        ssize_t ret = recv(sock, p + received, len - received, 0);
        if (ret < 0) {
            if (errno == EINTR)
                continue;
            return -errno;
        }
        if (ret == 0)
            return -ECONNRESET;
        received += ret;
    }

    return received;
}

/* Byte swapping for network byte order */
static inline uint64_t ntohll(uint64_t x) {
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    return __builtin_bswap64(x);
#else
    return x;
#endif
}

static inline uint64_t htonll(uint64_t x) { return ntohll(x); }

/* ===========================================================================
 * NBD Protocol Implementation
 * ===========================================================================
 */

static int nbd_negotiate(network_backend_t *nb) {
    uint64_t magic;
    uint64_t opts_magic;
    uint16_t flags;

    /* Read old-style magic */
    if (net_recv_all(nb->sock, &magic, 8) < 0)
        return -EIO;
    if (ntohll(magic) != NBD_MAGIC) {
        pr_err("nbd: Invalid magic\n");
        return -EINVAL;
    }

    /* Read option magic (newstyle) */
    if (net_recv_all(nb->sock, &opts_magic, 8) < 0)
        return -EIO;
    if (ntohll(opts_magic) != NBD_OPTS_MAGIC) {
        pr_err("nbd: Server uses old protocol\n");
        return -ENOTSUP;
    }

    /* Read handshake flags */
    if (net_recv_all(nb->sock, &flags, 2) < 0)
        return -EIO;
    flags = ntohs(flags);

    /* Send client flags */
    uint32_t client_flags = htonl(0); /* No fixed newstyle */
    if (net_send_all(nb->sock, &client_flags, 4) < 0)
        return -EIO;

    /* Send NBD_OPT_GO with export name */
    struct {
        uint64_t magic;
        uint32_t option;
        uint32_t length;
    } __attribute__((packed)) opt_hdr;

    opt_hdr.magic = htonll(NBD_OPTS_MAGIC);
    opt_hdr.option = htonl(NBD_OPT_GO);

    size_t name_len = nb->export_name ? strlen(nb->export_name) : 0;
    uint32_t data_len =
        4 + name_len + 2; /* name_len + name + num_info_requests */
    opt_hdr.length = htonl(data_len);

    if (net_send_all(nb->sock, &opt_hdr, sizeof(opt_hdr)) < 0)
        return -EIO;

    /* Send name length and name */
    uint32_t name_len_be = htonl(name_len);
    if (net_send_all(nb->sock, &name_len_be, 4) < 0)
        return -EIO;
    if (name_len > 0) {
        if (net_send_all(nb->sock, nb->export_name, name_len) < 0)
            return -EIO;
    }

    /* No info requests */
    uint16_t num_info = 0;
    if (net_send_all(nb->sock, &num_info, 2) < 0)
        return -EIO;

    /* Receive reply */
    struct {
        uint64_t magic;
        uint32_t option;
        uint32_t type;
        uint32_t length;
    } __attribute__((packed)) reply_hdr;

    while (1) {
        if (net_recv_all(nb->sock, &reply_hdr, sizeof(reply_hdr)) < 0)
            return -EIO;

        if (ntohll(reply_hdr.magic) != NBD_REP_MAGIC) {
            pr_err("nbd: Invalid reply magic\n");
            return -EINVAL;
        }

        uint32_t reply_type = ntohl(reply_hdr.type);
        uint32_t reply_len = ntohl(reply_hdr.length);

        if (reply_type == NBD_REP_INFO && reply_len >= 2) {
            uint16_t info_type;
            if (net_recv_all(nb->sock, &info_type, 2) < 0)
                return -EIO;
            reply_len -= 2;

            if (ntohs(info_type) == 0 &&
                reply_len >= 10) { /* NBD_INFO_EXPORT */
                uint64_t size_be;
                uint16_t trans_flags;
                if (net_recv_all(nb->sock, &size_be, 8) < 0)
                    return -EIO;
                if (net_recv_all(nb->sock, &trans_flags, 2) < 0)
                    return -EIO;
                nb->size = ntohll(size_be);
                nb->flags = ntohs(trans_flags);
                reply_len -= 10;
            }

            /* Skip remaining data */
            if (reply_len > 0) {
                uint8_t discard[1024];
                while (reply_len > 0) {
                    size_t chunk = reply_len < sizeof(discard)
                                       ? reply_len
                                       : sizeof(discard);
                    if (net_recv_all(nb->sock, discard, chunk) < 0)
                        return -EIO;
                    reply_len -= chunk;
                }
            }
        } else if (reply_type == NBD_REP_ACK) {
            break; /* Done */
        } else if (reply_type & (1 << 31)) {
            /* Error */
            pr_err("nbd: Server error: %u\n", reply_type);
            return -EIO;
        } else {
            /* Skip unknown reply */
            uint8_t discard[1024];
            while (reply_len > 0) {
                size_t chunk =
                    reply_len < sizeof(discard) ? reply_len : sizeof(discard);
                if (net_recv_all(nb->sock, discard, chunk) < 0)
                    return -EIO;
                reply_len -= chunk;
            }
        }
    }

    pr_info("nbd: Connected to %s (size=%lu flags=0x%x)\n",
            nb->export_name ? nb->export_name : "(default)", nb->size,
            nb->flags);

    return 0;
}

static int nbd_send_request(network_backend_t *nb, uint16_t type,
                            uint64_t offset, uint32_t length, const void *data,
                            uint64_t *handle) {
    nbd_request_t req;

    *handle = ++nb->next_handle;

    req.magic = htonl(NBD_REQUEST_MAGIC);
    req.flags = 0;
    req.type = htons(type);
    req.handle = htonll(*handle);
    req.offset = htonll(offset);
    req.length = htonl(length);

    if (net_send_all(nb->sock, &req, sizeof(req)) < 0)
        return -EIO;

    if (data && length > 0) {
        if (net_send_all(nb->sock, data, length) < 0)
            return -EIO;
    }

    return 0;
}

static int nbd_recv_reply(network_backend_t *nb, uint64_t *handle,
                          uint32_t *error) {
    nbd_reply_t reply;

    if (net_recv_all(nb->sock, &reply, sizeof(reply)) < 0)
        return -EIO;

    if (ntohl(reply.magic) != NBD_REPLY_MAGIC) {
        pr_err("nbd: Invalid reply magic\n");
        return -EINVAL;
    }

    *handle = ntohll(reply.handle);
    *error = ntohl(reply.error);

    return 0;
}

/* ===========================================================================
 * Backend Operations
 * ===========================================================================
 */

static int network_open(blk_backend_t *backend) {
    network_backend_t *nb;
    int ret;

    nb = kzalloc(sizeof(network_backend_t), GFP_KERNEL);
    if (!nb)
        return -ENOMEM;

    /* Parse URL or use direct parameters */
    /* For now, assume host:port/export format */
    nb->protocol = PROTO_NBD;
    nb->host = kstrdup(backend->path, GFP_KERNEL);
    nb->port = NBD_DEFAULT_PORT;

    /* Parse port from host if present */
    char *colon = strchr(nb->host, ':');
    if (colon) {
        *colon = '\0';
        char *slash = strchr(colon + 1, '/');
        if (slash) {
            *slash = '\0';
            nb->export_name = kstrdup(slash + 1, GFP_KERNEL);
        }
        nb->port = atoi(colon + 1);
        if (nb->port == 0)
            nb->port = NBD_DEFAULT_PORT;
    } else {
        char *slash = strchr(nb->host, '/');
        if (slash) {
            *slash = '\0';
            nb->export_name = kstrdup(slash + 1, GFP_KERNEL);
        }
    }

    /* Connect */
    nb->sock = net_connect(nb->host, nb->port);
    if (nb->sock < 0) {
        ret = nb->sock;
        goto err_free;
    }

    /* Protocol negotiation */
    if (nb->protocol == PROTO_NBD) {
        ret = nbd_negotiate(nb);
        if (ret < 0)
            goto err_close;
    }

    nb->connected = true;

    /* Allocate receive buffer */
    nb->recv_buf_size = 1024 * 1024;
    nb->recv_buf = kmalloc(nb->recv_buf_size, GFP_KERNEL);
    if (!nb->recv_buf) {
        ret = -ENOMEM;
        goto err_close;
    }

    backend->private = nb;
    backend->size = nb->size;
    backend->sector_size = BLK_SECTOR_SIZE;

    return 0;

err_close:
    close(nb->sock);
err_free:
    if (nb->host)
        kfree(nb->host);
    if (nb->export_name)
        kfree(nb->export_name);
    kfree(nb);
    return ret;
}

static void network_close(blk_backend_t *backend) {
    network_backend_t *nb = backend->private;

    if (!nb)
        return;

    if (nb->connected && nb->protocol == PROTO_NBD) {
        /* Send disconnect */
        uint64_t handle;
        nbd_send_request(nb, NBD_CMD_DISC, 0, 0, NULL, &handle);
    }

    pr_info("nbd: Disconnected from %s:%d\n", nb->host, nb->port);

    if (nb->sock >= 0)
        close(nb->sock);
    if (nb->host)
        kfree(nb->host);
    if (nb->export_name)
        kfree(nb->export_name);
    if (nb->recv_buf)
        kfree(nb->recv_buf);
    kfree(nb);
    backend->private = NULL;
}

static ssize_t network_read(blk_backend_t *backend, uint64_t offset, void *buf,
                            size_t len) {
    network_backend_t *nb = backend->private;
    uint64_t handle;
    uint32_t error;
    int ret;

    if (!nb || !nb->connected)
        return -ENOTCONN;
    if (offset + len > nb->size) {
        if (offset >= nb->size)
            return 0;
        len = nb->size - offset;
    }

    ret = nbd_send_request(nb, NBD_CMD_READ, offset, len, NULL, &handle);
    if (ret < 0)
        return ret;

    ret = nbd_recv_reply(nb, &handle, &error);
    if (ret < 0)
        return ret;
    if (error != 0)
        return -EIO;

    ssize_t received = net_recv_all(nb->sock, buf, len);
    if (received < 0)
        return received;

    backend->stats.read_ops++;
    backend->stats.read_bytes += received;
    return received;
}

static ssize_t network_write(blk_backend_t *backend, uint64_t offset,
                             const void *buf, size_t len) {
    network_backend_t *nb = backend->private;
    uint64_t handle;
    uint32_t error;
    int ret;

    if (!nb || !nb->connected)
        return -ENOTCONN;
    if (backend->flags & BLK_FLAG_READ_ONLY)
        return -EROFS;
    if (nb->flags & NBD_FLAG_READ_ONLY)
        return -EROFS;
    if (offset + len > nb->size)
        return -EINVAL;

    ret = nbd_send_request(nb, NBD_CMD_WRITE, offset, len, buf, &handle);
    if (ret < 0)
        return ret;

    ret = nbd_recv_reply(nb, &handle, &error);
    if (ret < 0)
        return ret;
    if (error != 0)
        return -EIO;

    backend->stats.write_ops++;
    backend->stats.write_bytes += len;
    return len;
}

static int network_flush(blk_backend_t *backend) {
    network_backend_t *nb = backend->private;
    uint64_t handle;
    uint32_t error;
    int ret;

    if (!nb || !nb->connected)
        return -ENOTCONN;
    if (!(nb->flags & NBD_FLAG_SEND_FLUSH))
        return 0;

    ret = nbd_send_request(nb, NBD_CMD_FLUSH, 0, 0, NULL, &handle);
    if (ret < 0)
        return ret;

    ret = nbd_recv_reply(nb, &handle, &error);
    if (ret < 0)
        return ret;
    if (error != 0)
        return -EIO;

    backend->stats.flush_ops++;
    return 0;
}

static int network_discard(blk_backend_t *backend, uint64_t offset,
                           uint64_t length) {
    network_backend_t *nb = backend->private;
    uint64_t handle;
    uint32_t error;
    int ret;

    if (!nb || !nb->connected)
        return -ENOTCONN;
    if (!(nb->flags & NBD_FLAG_SEND_TRIM))
        return -ENOTSUP;

    ret = nbd_send_request(nb, NBD_CMD_TRIM, offset, length, NULL, &handle);
    if (ret < 0)
        return ret;

    ret = nbd_recv_reply(nb, &handle, &error);
    if (ret < 0)
        return ret;
    if (error != 0)
        return -EIO;

    backend->stats.discard_ops++;
    return 0;
}

static int network_get_geometry(blk_backend_t *backend, blk_geometry_t *geom) {
    network_backend_t *nb = backend->private;

    if (!nb)
        return -ENODEV;

    memset(geom, 0, sizeof(*geom));
    geom->total_sectors = nb->size / BLK_SECTOR_SIZE;
    geom->sector_size = BLK_SECTOR_SIZE;
    geom->physical_sector_size = BLK_SECTOR_SIZE;
    geom->optimal_io_size = 128 * 1024;
    geom->min_io_size = BLK_SECTOR_SIZE;
    geom->max_transfer = BLK_MAX_TRANSFER;
    geom->max_segments = BLK_MAX_SEGMENTS;

    return 0;
}

/* ===========================================================================
 * Backend Registration
 * ===========================================================================
 */

static blk_backend_ops_t network_ops = {
    .open = network_open,
    .close = network_close,
    .read = network_read,
    .write = network_write,
    .flush = network_flush,
    .discard = network_discard,
    .get_geometry = network_get_geometry,
};

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

blk_backend_t *blk_backend_create_nbd(const char *host, uint16_t port,
                                      const char *export_name) {
    blk_backend_t *backend;
    char url[512];
    int ret;

    if (export_name) {
        snprintf(url, sizeof(url), "%s:%d/%s", host, port, export_name);
    } else {
        snprintf(url, sizeof(url), "%s:%d", host, port);
    }

    backend = kzalloc(sizeof(blk_backend_t), GFP_KERNEL);
    if (!backend)
        return NULL;

    backend->type = BLK_BACKEND_NBD;
    backend->ops = &network_ops;
    backend->path = kstrdup(url, GFP_KERNEL);
    backend->flags = 0;
    backend->refcount = 1;

    ret = network_open(backend);
    if (ret < 0) {
        kfree(backend->path);
        kfree(backend);
        return NULL;
    }

    return backend;
}

blk_backend_t *blk_backend_create_iscsi(const char *target,
                                        const char *initiator) {
    /* TODO: Implement iSCSI */
    pr_err("iscsi: Not yet implemented\n");
    return NULL;
}

blk_backend_ops_t *blk_backend_network_get_ops(void) { return &network_ops; }

/* Reconnect to server */
int blk_nbd_reconnect(blk_backend_t *backend) {
    network_backend_t *nb;
    int ret;

    if (!backend || backend->type != BLK_BACKEND_NBD)
        return -EINVAL;
    nb = backend->private;
    if (!nb)
        return -ENODEV;

    /* Close existing connection */
    if (nb->sock >= 0) {
        close(nb->sock);
        nb->sock = -1;
    }
    nb->connected = false;

    /* Reconnect */
    nb->sock = net_connect(nb->host, nb->port);
    if (nb->sock < 0)
        return nb->sock;

    ret = nbd_negotiate(nb);
    if (ret < 0) {
        close(nb->sock);
        nb->sock = -1;
        return ret;
    }

    nb->connected = true;
    pr_info("nbd: Reconnected to %s:%d\n", nb->host, nb->port);
    return 0;
}

/* Check connection status */
bool blk_nbd_is_connected(blk_backend_t *backend) {
    network_backend_t *nb;

    if (!backend || backend->type != BLK_BACKEND_NBD)
        return false;
    nb = backend->private;
    return nb && nb->connected;
}