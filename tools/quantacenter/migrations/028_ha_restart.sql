-- Fencing that survives a QuantaCenter restart.
--
-- hosts.cluster_acked_id: the member set the host is known to be on. It is
-- cleared before QuantaCenter sends the host another set and written once the
-- host answered, so whatever QuantaCenter was doing when it stopped, a value
-- here is the set the host really has. NULL: not known.
-- hosts.cluster_acked_ttl_secs: the longest lease the host may hold under it.
ALTER TABLE hosts ADD COLUMN IF NOT EXISTS cluster_acked_id TEXT;
ALTER TABLE hosts ADD COLUMN IF NOT EXISTS cluster_acked_ttl_secs BIGINT;
