-- Multi-node cluster, HA fencing and migration at scale.
--
-- hosts.cluster_cert_sha256 / cluster_port: the agent's certificate
-- fingerprint and lease port, read from GET /api/v1/migration/identity over
-- the pinned agent connection; they make the host a cluster member.
-- hosts.fenced_at / fence_method: when and how the host was last fenced.
ALTER TABLE hosts ADD COLUMN IF NOT EXISTS cluster_cert_sha256 TEXT;
ALTER TABLE hosts ADD COLUMN IF NOT EXISTS cluster_port INTEGER;
ALTER TABLE hosts ADD COLUMN IF NOT EXISTS fenced_at TEXT;
ALTER TABLE hosts ADD COLUMN IF NOT EXISTS fence_method TEXT;

-- HA VMs in the same anti-affinity group never share a host when they are
-- placed by HA or evacuation.
ALTER TABLE ha_policies ADD COLUMN IF NOT EXISTS anti_affinity_group TEXT;

-- Port forwards (JSON) so a VM keeps them when it moves; HA restart count.
ALTER TABLE vms ADD COLUMN IF NOT EXISTS port_forwards TEXT;
ALTER TABLE vms ADD COLUMN IF NOT EXISTS ha_restarts INTEGER NOT NULL DEFAULT 0;

-- Migration options, last progress report (QEMU query-migrate) and why it
-- ran (manual, evacuation).
ALTER TABLE migrations ADD COLUMN IF NOT EXISTS options TEXT;
ALTER TABLE migrations ADD COLUMN IF NOT EXISTS progress TEXT;
ALTER TABLE migrations ADD COLUMN IF NOT EXISTS reason TEXT;
ALTER TABLE migrations ADD COLUMN IF NOT EXISTS updated_at TEXT;
CREATE INDEX IF NOT EXISTS idx_migrations_state ON migrations(state);
