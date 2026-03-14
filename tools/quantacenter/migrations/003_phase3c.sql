-- ===========================================================================
-- QuantaCenter Phase 3C Schema — Platform Services
-- File: tools/quantacenter/migrations/003_phase3c.sql
-- Copyright (c) 2024 Dyber, Inc.
-- SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
-- ===========================================================================

-- QuantaSAN: Storage Pools
CREATE TABLE IF NOT EXISTS san_pools (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    state       TEXT NOT NULL DEFAULT 'active',
    total_bytes INTEGER NOT NULL DEFAULT 0,
    used_bytes  INTEGER NOT NULL DEFAULT 0,
    created_at  TEXT NOT NULL DEFAULT (datetime('now'))
);

-- QuantaSAN: Pool Members (host disks contributing to a pool)
CREATE TABLE IF NOT EXISTS san_pool_members (
    pool_id       TEXT NOT NULL REFERENCES san_pools(id) ON DELETE CASCADE,
    host_id       TEXT NOT NULL,
    disk_path     TEXT NOT NULL,
    capacity_bytes INTEGER NOT NULL DEFAULT 0,
    used_bytes    INTEGER NOT NULL DEFAULT 0,
    state         TEXT NOT NULL DEFAULT 'online',
    PRIMARY KEY (pool_id, host_id, disk_path)
);

-- QuantaSAN: Volumes
CREATE TABLE IF NOT EXISTS san_volumes (
    id              TEXT PRIMARY KEY,
    name            TEXT NOT NULL,
    pool_id         TEXT NOT NULL REFERENCES san_pools(id) ON DELETE CASCADE,
    size_bytes      INTEGER NOT NULL,
    replicas        INTEGER NOT NULL DEFAULT 3,
    state           TEXT NOT NULL DEFAULT 'healthy',
    encryption_enabled INTEGER NOT NULL DEFAULT 1,
    vm_id           TEXT,
    created_at      TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_san_volumes_pool ON san_volumes(pool_id);
CREATE INDEX IF NOT EXISTS idx_san_volumes_vm ON san_volumes(vm_id);

-- QuantaSAN: Chunk Placement Map
CREATE TABLE IF NOT EXISTS san_chunks (
    volume_id   TEXT NOT NULL REFERENCES san_volumes(id) ON DELETE CASCADE,
    chunk_idx   INTEGER NOT NULL,
    host_id     TEXT NOT NULL,
    disk_path   TEXT NOT NULL,
    state       TEXT NOT NULL DEFAULT 'synced',
    PRIMARY KEY (volume_id, chunk_idx, host_id)
);

CREATE INDEX IF NOT EXISTS idx_san_chunks_host ON san_chunks(host_id);

-- QuantaNet: Virtual Networks
CREATE TABLE IF NOT EXISTS sdn_networks (
    id              TEXT PRIMARY KEY,
    name            TEXT NOT NULL UNIQUE,
    vni             INTEGER NOT NULL UNIQUE,
    subnet          TEXT NOT NULL,
    gateway         TEXT,
    dhcp_start      TEXT,
    dhcp_end        TEXT,
    mtu             INTEGER NOT NULL DEFAULT 1450,
    pqc_encrypted   INTEGER NOT NULL DEFAULT 1,
    state           TEXT NOT NULL DEFAULT 'active',
    created_at      TEXT NOT NULL DEFAULT (datetime('now'))
);

-- QuantaNet: Security Groups
CREATE TABLE IF NOT EXISTS sdn_security_groups (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    network_id  TEXT NOT NULL REFERENCES sdn_networks(id) ON DELETE CASCADE,
    description TEXT NOT NULL DEFAULT ''
);

-- QuantaNet: Firewall Rules
CREATE TABLE IF NOT EXISTS sdn_rules (
    id              TEXT PRIMARY KEY,
    sg_id           TEXT NOT NULL REFERENCES sdn_security_groups(id) ON DELETE CASCADE,
    direction       TEXT NOT NULL,
    protocol        TEXT,
    port_min        INTEGER,
    port_max        INTEGER,
    remote_sg_id    TEXT,
    remote_cidr     TEXT,
    action          TEXT NOT NULL DEFAULT 'allow',
    priority        INTEGER NOT NULL DEFAULT 500
);

CREATE INDEX IF NOT EXISTS idx_sdn_rules_sg ON sdn_rules(sg_id);

-- QuantaNet: Port Assignments (VM NIC → network)
CREATE TABLE IF NOT EXISTS sdn_ports (
    id          TEXT PRIMARY KEY,
    network_id  TEXT NOT NULL REFERENCES sdn_networks(id) ON DELETE CASCADE,
    vm_id       TEXT NOT NULL,
    mac         TEXT NOT NULL,
    ip          TEXT,
    sg_ids      TEXT NOT NULL DEFAULT '',
    host_id     TEXT NOT NULL,
    state       TEXT NOT NULL DEFAULT 'active'
);

CREATE INDEX IF NOT EXISTS idx_sdn_ports_network ON sdn_ports(network_id);
CREATE INDEX IF NOT EXISTS idx_sdn_ports_vm ON sdn_ports(vm_id);

-- QuantaNet: Tunnel Mesh
CREATE TABLE IF NOT EXISTS sdn_tunnels (
    src_host    TEXT NOT NULL,
    dst_host    TEXT NOT NULL,
    tunnel_ip   TEXT,
    state       TEXT NOT NULL DEFAULT 'up',
    pqc_session_id TEXT,
    PRIMARY KEY (src_host, dst_host)
);

-- Guest Agent: Status Tracking
CREATE TABLE IF NOT EXISTS guest_agents (
    vm_id           TEXT PRIMARY KEY,
    agent_version   TEXT,
    os_type         TEXT,
    os_name         TEXT,
    hostname        TEXT,
    state           TEXT NOT NULL DEFAULT 'disconnected',
    last_heartbeat  TEXT,
    capabilities    TEXT NOT NULL DEFAULT '[]',
    guest_info      TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_guest_agents_state ON guest_agents(state);
