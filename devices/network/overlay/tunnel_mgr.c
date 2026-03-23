/* ===========================================================================
 * QuantaVirt Hypervisor - Overlay Tunnel Manager
 * File: devices/network/overlay/tunnel_mgr.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 * Manages an array of VXLAN and Geneve tunnels with VNI-based lookup.
 * Thread-safe via mutex. Supports up to 256 concurrent tunnels.
 * ===========================================================================
 */

#include "tunnel_mgr.h"
#include "vxlan.h"
#include "geneve.h"
#include <quantavirt/errno.h>
#include <quantavirt/mm.h>
#include <quantavirt/types.h>

#include <string.h>

/* Forward declarations for mutex (provided by kernel/stubs) */
typedef struct { int locked; } mutex_t;
extern void mutex_init(mutex_t *m);
extern void mutex_lock(mutex_t *m);
extern void mutex_unlock(mutex_t *m);

/* ===========================================================================
 * Internal Structures
 * ===========================================================================
 */

/* Individual tunnel slot */
typedef struct tunnel_entry {
    int      active;         /* 1 = in use, 0 = free */
    int      type;           /* TUNNEL_TYPE_VXLAN or TUNNEL_TYPE_GENEVE */
    uint32_t vni;
    uint32_t local_ip;
    uint32_t remote_ip;
    uint16_t udp_port;

    /* Protocol-specific handle (exactly one is non-NULL) */
    vxlan_tunnel_t  *vxlan;
    geneve_tunnel_t *geneve;
} tunnel_entry_t;

/* Manager state */
static struct {
    int             initialized;
    tunnel_entry_t  tunnels[TUNNEL_MGR_MAX_TUNNELS];
    mutex_t         lock;
} g_mgr;

/* ===========================================================================
 * Helpers
 * ===========================================================================
 */

/* Find a free slot. Returns index or -1. Caller must hold lock. */
static int tunnel_find_free_slot(void)
{
    int i;
    for (i = 0; i < TUNNEL_MGR_MAX_TUNNELS; i++) {
        if (!g_mgr.tunnels[i].active)
            return i;
    }
    return -1;
}

/* Validate tunnel_id. Caller must hold lock. */
static int tunnel_valid(int tunnel_id)
{
    if (tunnel_id < 0 || tunnel_id >= TUNNEL_MGR_MAX_TUNNELS)
        return 0;
    return g_mgr.tunnels[tunnel_id].active;
}

/* ===========================================================================
 * API Implementation
 * ===========================================================================
 */

int tunnel_mgr_init(void)
{
    if (g_mgr.initialized)
        return -EALREADY;

    memset(&g_mgr, 0, sizeof(g_mgr));
    mutex_init(&g_mgr.lock);
    g_mgr.initialized = 1;

    return 0;
}

void tunnel_mgr_destroy(void)
{
    int i;

    if (!g_mgr.initialized)
        return;

    mutex_lock(&g_mgr.lock);

    for (i = 0; i < TUNNEL_MGR_MAX_TUNNELS; i++) {
        tunnel_entry_t *e = &g_mgr.tunnels[i];
        if (!e->active)
            continue;

        if (e->type == TUNNEL_TYPE_VXLAN && e->vxlan)
            vxlan_tunnel_destroy(e->vxlan);
        else if (e->type == TUNNEL_TYPE_GENEVE && e->geneve)
            geneve_tunnel_destroy(e->geneve);

        e->active = 0;
    }

    g_mgr.initialized = 0;
    mutex_unlock(&g_mgr.lock);
}

int tunnel_mgr_add(int type, uint32_t local_ip, uint32_t remote_ip,
                   uint32_t vni)
{
    int slot;
    int ret;
    tunnel_entry_t *e;
    uint16_t port;

    if (!g_mgr.initialized)
        return -EINVAL;

    if (type != TUNNEL_TYPE_VXLAN && type != TUNNEL_TYPE_GENEVE)
        return -EINVAL;

    if (vni > VXLAN_VNI_MAX)
        return -EINVAL;

    mutex_lock(&g_mgr.lock);

    slot = tunnel_find_free_slot();
    if (slot < 0) {
        mutex_unlock(&g_mgr.lock);
        return -ENOSPC;
    }

    e = &g_mgr.tunnels[slot];
    memset(e, 0, sizeof(tunnel_entry_t));
    e->type      = type;
    e->vni       = vni;
    e->local_ip  = local_ip;
    e->remote_ip = remote_ip;

    if (type == TUNNEL_TYPE_VXLAN) {
        port = VXLAN_DEFAULT_PORT;
        e->udp_port = port;
        ret = vxlan_tunnel_create(local_ip, remote_ip, vni, port,
                                  &e->vxlan);
        if (ret < 0) {
            mutex_unlock(&g_mgr.lock);
            return ret;
        }
    } else {
        port = GENEVE_DEFAULT_PORT;
        e->udp_port = port;
        ret = geneve_tunnel_create(local_ip, remote_ip, vni, port,
                                   &e->geneve);
        if (ret < 0) {
            mutex_unlock(&g_mgr.lock);
            return ret;
        }
    }

    e->active = 1;
    mutex_unlock(&g_mgr.lock);

    return slot;
}

int tunnel_mgr_remove(int tunnel_id)
{
    tunnel_entry_t *e;

    if (!g_mgr.initialized)
        return -EINVAL;

    mutex_lock(&g_mgr.lock);

    if (!tunnel_valid(tunnel_id)) {
        mutex_unlock(&g_mgr.lock);
        return -ENOENT;
    }

    e = &g_mgr.tunnels[tunnel_id];

    if (e->type == TUNNEL_TYPE_VXLAN && e->vxlan)
        vxlan_tunnel_destroy(e->vxlan);
    else if (e->type == TUNNEL_TYPE_GENEVE && e->geneve)
        geneve_tunnel_destroy(e->geneve);

    memset(e, 0, sizeof(tunnel_entry_t));
    mutex_unlock(&g_mgr.lock);

    return 0;
}

int tunnel_mgr_lookup_by_vni(uint32_t vni)
{
    int i;

    if (!g_mgr.initialized)
        return -EINVAL;

    mutex_lock(&g_mgr.lock);

    for (i = 0; i < TUNNEL_MGR_MAX_TUNNELS; i++) {
        if (g_mgr.tunnels[i].active && g_mgr.tunnels[i].vni == vni) {
            mutex_unlock(&g_mgr.lock);
            return i;
        }
    }

    mutex_unlock(&g_mgr.lock);
    return -ENOENT;
}

int tunnel_mgr_get_info(int tunnel_id, tunnel_info_t *info)
{
    tunnel_entry_t *e;

    if (!g_mgr.initialized || !info)
        return -EINVAL;

    mutex_lock(&g_mgr.lock);

    if (!tunnel_valid(tunnel_id)) {
        mutex_unlock(&g_mgr.lock);
        return -ENOENT;
    }

    e = &g_mgr.tunnels[tunnel_id];
    info->tunnel_id = tunnel_id;
    info->type      = e->type;
    info->local_ip  = e->local_ip;
    info->remote_ip = e->remote_ip;
    info->vni       = e->vni;
    info->udp_port  = e->udp_port;

    mutex_unlock(&g_mgr.lock);
    return 0;
}

int tunnel_mgr_get_stats(int tunnel_id, tunnel_stats_t *stats)
{
    tunnel_entry_t *e;

    if (!g_mgr.initialized || !stats)
        return -EINVAL;

    mutex_lock(&g_mgr.lock);

    if (!tunnel_valid(tunnel_id)) {
        mutex_unlock(&g_mgr.lock);
        return -ENOENT;
    }

    e = &g_mgr.tunnels[tunnel_id];
    memset(stats, 0, sizeof(tunnel_stats_t));

    if (e->type == TUNNEL_TYPE_VXLAN && e->vxlan) {
        vxlan_stats_t vs;
        if (vxlan_tunnel_get_stats(e->vxlan, &vs) == 0) {
            stats->packets_tx = vs.packets_tx;
            stats->packets_rx = vs.packets_rx;
            stats->bytes_tx   = vs.bytes_tx;
            stats->bytes_rx   = vs.bytes_rx;
            stats->errors     = vs.errors;
        }
    } else if (e->type == TUNNEL_TYPE_GENEVE && e->geneve) {
        geneve_stats_t gs;
        if (geneve_tunnel_get_stats(e->geneve, &gs) == 0) {
            stats->packets_tx = gs.packets_tx;
            stats->packets_rx = gs.packets_rx;
            stats->bytes_tx   = gs.bytes_tx;
            stats->bytes_rx   = gs.bytes_rx;
            stats->errors     = gs.errors;
        }
    }

    mutex_unlock(&g_mgr.lock);
    return 0;
}

void *tunnel_mgr_get_vxlan(int tunnel_id)
{
    void *result = NULL;

    if (!g_mgr.initialized)
        return NULL;

    mutex_lock(&g_mgr.lock);

    if (tunnel_valid(tunnel_id) &&
        g_mgr.tunnels[tunnel_id].type == TUNNEL_TYPE_VXLAN)
        result = g_mgr.tunnels[tunnel_id].vxlan;

    mutex_unlock(&g_mgr.lock);
    return result;
}

void *tunnel_mgr_get_geneve(int tunnel_id)
{
    void *result = NULL;

    if (!g_mgr.initialized)
        return NULL;

    mutex_lock(&g_mgr.lock);

    if (tunnel_valid(tunnel_id) &&
        g_mgr.tunnels[tunnel_id].type == TUNNEL_TYPE_GENEVE)
        result = g_mgr.tunnels[tunnel_id].geneve;

    mutex_unlock(&g_mgr.lock);
    return result;
}
