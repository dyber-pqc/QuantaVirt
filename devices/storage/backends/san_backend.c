/* ===========================================================================
 * QuantaVirt Hypervisor - SAN Storage Backend Implementation
 * File: devices/storage/backends/san_backend.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Implements the blk_backend_ops_t interface for QuantaSAN distributed
 * storage. Routes block I/O through the host's SAN agent which manages
 * chunk placement, replication, and encryption.
 *
 * I/O Flow:
 *   1. VirtIO-blk receives guest request (read/write at LBA offset)
 *   2. SAN backend maps LBA → (volume_id, chunk_idx, offset_within_chunk)
 *   3. Request forwarded to SAN agent via local socket/REST
 *   4. SAN agent reads/writes chunk on local disk (or proxies to remote)
 *   5. Completion callback fires back to VirtIO-blk → guest
 * ===========================================================================
 */

#include "san_backend.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ===========================================================================
 * Forward declarations
 * ===========================================================================
 */

static int san_open(blk_backend_t *backend);
static void san_close(blk_backend_t *backend);
static ssize_t san_read(blk_backend_t *backend, uint64_t offset, void *buf,
                        size_t len);
static ssize_t san_write(blk_backend_t *backend, uint64_t offset,
                         const void *buf, size_t len);
static ssize_t san_readv(blk_backend_t *backend, uint64_t offset,
                         blk_iovec_t *iov, int count);
static ssize_t san_writev(blk_backend_t *backend, uint64_t offset,
                          blk_iovec_t *iov, int count);
static int san_submit(blk_backend_t *backend, blk_request_t *req);
static int san_poll(blk_backend_t *backend, int timeout_ms);
static int san_flush(blk_backend_t *backend);
static int san_discard(blk_backend_t *backend, uint64_t offset,
                       uint64_t length);
static int san_write_zeroes(blk_backend_t *backend, uint64_t offset,
                            uint64_t length, bool unmap);
static int san_get_geometry(blk_backend_t *backend, blk_geometry_t *geom);
static int san_get_stats(blk_backend_t *backend, blk_stats_t *stats);
static void san_reset_stats(blk_backend_t *backend);

/* ===========================================================================
 * Operations table
 * ===========================================================================
 */

static const blk_backend_ops_t san_ops = {
    .open = san_open,
    .close = san_close,
    .read = san_read,
    .write = san_write,
    .readv = san_readv,
    .writev = san_writev,
    .submit = san_submit,
    .poll = san_poll,
    .flush = san_flush,
    .discard = san_discard,
    .write_zeroes = san_write_zeroes,
    .truncate = NULL,       /* SAN volumes are resized via QuantaCenter API */
    .get_geometry = san_get_geometry,
    .get_stats = san_get_stats,
    .reset_stats = san_reset_stats,
    .create_snapshot = NULL, /* Snapshots via QuantaCenter API */
    .delete_snapshot = NULL,
    .list_snapshots = NULL,
    .goto_snapshot = NULL,
    .set_backing = NULL,
    .get_backing = NULL,
};

/* ===========================================================================
 * Helper: Map byte offset to chunk index + offset within chunk
 * ===========================================================================
 */

static void san_map_offset(uint64_t byte_offset, uint64_t *chunk_idx,
                           uint64_t *chunk_offset)
{
    *chunk_idx = byte_offset / SAN_CHUNK_SIZE;
    *chunk_offset = byte_offset % SAN_CHUNK_SIZE;
}

/* ===========================================================================
 * Lifecycle
 * ===========================================================================
 */

static int san_open(blk_backend_t *backend)
{
    san_backend_state_t *state;

    if (!backend || !backend->private) {
        return -EINVAL;
    }

    state = (san_backend_state_t *)backend->private;

    printf("[SAN] Opening volume %s (pool=%s, size=%lu, replicas=%d)\n",
           state->config.volume_id, state->config.pool_id,
           (unsigned long)state->config.size_bytes, state->config.replicas);

    /*
     * In production:
     * 1. Connect to local SAN agent via Unix socket or REST
     * 2. Send volume open request with volume_id
     * 3. Agent verifies access and returns volume metadata
     * 4. For iSCSI mode: establish iSCSI session to agent's target
     * 5. For NVMe-oF mode: connect to NVMe-oF subsystem
     * 6. For local mode: agent opens chunk files directly
     */

    state->connected = 1;
    state->volume_state = SAN_VOL_HEALTHY;

    printf("[SAN] Volume %s connected (mode=%d, encryption=%s)\n",
           state->config.volume_id, state->config.mode,
           state->config.encryption ? "PQC" : "none");

    return 0;
}

static void san_close(blk_backend_t *backend)
{
    san_backend_state_t *state;

    if (!backend || !backend->private) {
        return;
    }

    state = (san_backend_state_t *)backend->private;

    printf("[SAN] Closing volume %s (read=%lu, written=%lu)\n",
           state->config.volume_id,
           (unsigned long)state->read_bytes,
           (unsigned long)state->write_bytes);

    /* In production: close iSCSI/NVMe-oF session, notify SAN agent */
    state->connected = 0;
}

/* ===========================================================================
 * Synchronous I/O
 * ===========================================================================
 */

static ssize_t san_read(blk_backend_t *backend, uint64_t offset, void *buf,
                        size_t len)
{
    san_backend_state_t *state;
    uint64_t chunk_idx, chunk_offset;

    if (!backend || !backend->private || !buf) {
        return -EINVAL;
    }

    state = (san_backend_state_t *)backend->private;
    if (!state->connected) {
        return -ENOTCONN;
    }

    if (offset + len > state->config.size_bytes) {
        return -ENOSPC;
    }

    san_map_offset(offset, &chunk_idx, &chunk_offset);

    /*
     * In production: route to SAN agent
     *   POST /api/v1/chunks/{volume_id}/{chunk_idx}/read
     *   { "offset": chunk_offset, "length": len }
     *
     * For iSCSI mode: send SCSI READ command via iSCSI PDU
     * For NVMe-oF mode: send NVMe Read command
     */

    /* Stub: return zeroed data */
    memset(buf, 0, len);

    state->read_ops++;
    state->read_bytes += len;

    return (ssize_t)len;
}

static ssize_t san_write(blk_backend_t *backend, uint64_t offset,
                         const void *buf, size_t len)
{
    san_backend_state_t *state;
    uint64_t chunk_idx, chunk_offset;

    if (!backend || !backend->private || !buf) {
        return -EINVAL;
    }

    state = (san_backend_state_t *)backend->private;
    if (!state->connected) {
        return -ENOTCONN;
    }

    if (state->config.read_only) {
        return -EROFS;
    }

    if (offset + len > state->config.size_bytes) {
        return -ENOSPC;
    }

    san_map_offset(offset, &chunk_idx, &chunk_offset);

    /*
     * In production: route to SAN agent
     *   POST /api/v1/chunks/{volume_id}/{chunk_idx}/write
     *   { "offset": chunk_offset, "data": base64(buf) }
     *
     * Synchronous replication: agent writes to all replica hosts
     * before returning success. Write-ahead journal ensures ordering.
     */

    state->write_ops++;
    state->write_bytes += len;

    return (ssize_t)len;
}

static ssize_t san_readv(blk_backend_t *backend, uint64_t offset,
                         blk_iovec_t *iov, int count)
{
    ssize_t total = 0;
    uint64_t pos = offset;

    for (int i = 0; i < count; i++) {
        ssize_t ret = san_read(backend, pos, iov[i].base, iov[i].len);
        if (ret < 0) {
            return ret;
        }
        total += ret;
        pos += (uint64_t)ret;
    }
    return total;
}

static ssize_t san_writev(blk_backend_t *backend, uint64_t offset,
                          blk_iovec_t *iov, int count)
{
    ssize_t total = 0;
    uint64_t pos = offset;

    for (int i = 0; i < count; i++) {
        ssize_t ret = san_write(backend, pos, iov[i].base, iov[i].len);
        if (ret < 0) {
            return ret;
        }
        total += ret;
        pos += (uint64_t)ret;
    }
    return total;
}

/* ===========================================================================
 * Asynchronous I/O
 * ===========================================================================
 */

static int san_submit(blk_backend_t *backend, blk_request_t *req)
{
    san_backend_state_t *state;

    if (!backend || !backend->private || !req) {
        return -EINVAL;
    }

    state = (san_backend_state_t *)backend->private;
    if (!state->connected) {
        req->status = BLK_ERROR_DISCONNECTED;
        if (req->completion) {
            req->completion(req, BLK_ERROR_DISCONNECTED);
        }
        return -ENOTCONN;
    }

    /* Execute synchronously for now; async via io_uring in production */
    switch (req->type) {
    case BLK_REQ_READ: {
        ssize_t ret = san_readv(backend, req->offset, req->iov, req->iov_count);
        req->status = (ret >= 0) ? BLK_SUCCESS : BLK_ERROR_IO;
        req->completed = (ret >= 0) ? (size_t)ret : 0;
        break;
    }
    case BLK_REQ_WRITE: {
        ssize_t ret =
            san_writev(backend, req->offset, req->iov, req->iov_count);
        req->status = (ret >= 0) ? BLK_SUCCESS : BLK_ERROR_IO;
        req->completed = (ret >= 0) ? (size_t)ret : 0;
        break;
    }
    case BLK_REQ_FLUSH:
        req->status = (san_flush(backend) == 0) ? BLK_SUCCESS : BLK_ERROR_IO;
        break;
    case BLK_REQ_DISCARD:
        req->status =
            (san_discard(backend, req->offset, req->length) == 0)
                ? BLK_SUCCESS
                : BLK_ERROR_NOTSUP;
        break;
    case BLK_REQ_WRITE_ZEROES:
        req->status =
            (san_write_zeroes(backend, req->offset, req->length, false) == 0)
                ? BLK_SUCCESS
                : BLK_ERROR_NOTSUP;
        break;
    default:
        req->status = BLK_ERROR_INVALID;
        break;
    }

    if (req->completion) {
        req->completion(req, req->status);
    }
    return 0;
}

static int san_poll(blk_backend_t *backend, int timeout_ms)
{
    (void)backend;
    (void)timeout_ms;
    /* Synchronous backend — nothing to poll */
    return 0;
}

/* ===========================================================================
 * Control Operations
 * ===========================================================================
 */

static int san_flush(blk_backend_t *backend)
{
    san_backend_state_t *state;

    if (!backend || !backend->private) {
        return -EINVAL;
    }

    state = (san_backend_state_t *)backend->private;
    if (!state->connected) {
        return -ENOTCONN;
    }

    /* In production: flush write-ahead journal, sync replicas */
    return 0;
}

static int san_discard(blk_backend_t *backend, uint64_t offset,
                       uint64_t length)
{
    san_backend_state_t *state;

    if (!backend || !backend->private) {
        return -EINVAL;
    }

    state = (san_backend_state_t *)backend->private;
    if (!state->connected) {
        return -ENOTCONN;
    }

    /* In production: mark chunks as discarded, free space */
    (void)offset;
    (void)length;
    return 0;
}

static int san_write_zeroes(blk_backend_t *backend, uint64_t offset,
                            uint64_t length, bool unmap)
{
    san_backend_state_t *state;

    if (!backend || !backend->private) {
        return -EINVAL;
    }

    state = (san_backend_state_t *)backend->private;
    if (!state->connected) {
        return -ENOTCONN;
    }

    /* In production: zero-fill chunks or thin-provision */
    (void)offset;
    (void)length;
    (void)unmap;
    return 0;
}

/* ===========================================================================
 * Query
 * ===========================================================================
 */

static int san_get_geometry(blk_backend_t *backend, blk_geometry_t *geom)
{
    san_backend_state_t *state;

    if (!backend || !backend->private || !geom) {
        return -EINVAL;
    }

    state = (san_backend_state_t *)backend->private;

    memset(geom, 0, sizeof(*geom));
    geom->sector_size = BLK_SECTOR_SIZE;
    geom->physical_sector_size = 4096; /* SAN uses 4K physical sectors */
    geom->total_sectors = state->config.size_bytes / BLK_SECTOR_SIZE;
    geom->optimal_io_size = SAN_CHUNK_SIZE;
    geom->min_io_size = BLK_SECTOR_SIZE;
    geom->max_transfer = BLK_MAX_TRANSFER;
    geom->max_segments = BLK_MAX_SEGMENTS;

    return 0;
}

static int san_get_stats(blk_backend_t *backend, blk_stats_t *stats)
{
    san_backend_state_t *state;

    if (!backend || !backend->private || !stats) {
        return -EINVAL;
    }

    state = (san_backend_state_t *)backend->private;

    memset(stats, 0, sizeof(*stats));
    stats->read_ops = state->read_ops;
    stats->write_ops = state->write_ops;
    stats->read_bytes = state->read_bytes;
    stats->write_bytes = state->write_bytes;
    stats->read_latency_ns = state->read_latency_ns;
    stats->write_latency_ns = state->write_latency_ns;

    return 0;
}

static void san_reset_stats(blk_backend_t *backend)
{
    san_backend_state_t *state;

    if (!backend || !backend->private) {
        return;
    }

    state = (san_backend_state_t *)backend->private;
    state->read_ops = 0;
    state->write_ops = 0;
    state->read_bytes = 0;
    state->write_bytes = 0;
    state->read_latency_ns = 0;
    state->write_latency_ns = 0;
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

int san_backend_init(void)
{
    printf("[SAN] SAN storage backend initialized\n");
    return 0;
}

blk_backend_t *san_backend_create(const san_volume_config_t *config)
{
    blk_backend_t *backend;
    san_backend_state_t *state;

    if (!config || config->volume_id[0] == '\0') {
        return NULL;
    }

    backend = (blk_backend_t *)calloc(1, sizeof(blk_backend_t));
    if (!backend) {
        return NULL;
    }

    state = (san_backend_state_t *)calloc(1, sizeof(san_backend_state_t));
    if (!state) {
        free(backend);
        return NULL;
    }

    memcpy(&state->config, config, sizeof(san_volume_config_t));
    state->connected = 0;
    state->volume_state = SAN_VOL_OFFLINE;
    state->pending_count = 0;

    backend->ops = &san_ops;
    backend->private = state;

    printf("[SAN] Backend created for volume %s (%lu bytes)\n",
           config->volume_id, (unsigned long)config->size_bytes);

    return backend;
}

int san_backend_connect(blk_backend_t *backend)
{
    if (!backend || !backend->ops || !backend->ops->open) {
        return -EINVAL;
    }
    return backend->ops->open(backend);
}

void san_backend_disconnect(blk_backend_t *backend)
{
    if (backend && backend->ops && backend->ops->close) {
        backend->ops->close(backend);
    }
}

int san_backend_get_volume_state(blk_backend_t *backend)
{
    san_backend_state_t *state;

    if (!backend || !backend->private) {
        return SAN_VOL_OFFLINE;
    }

    state = (san_backend_state_t *)backend->private;
    return state->volume_state;
}

const blk_backend_ops_t *san_backend_get_ops(void)
{
    return &san_ops;
}
