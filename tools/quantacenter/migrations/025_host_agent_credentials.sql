-- Per-host agent credentials. agent_token: the bearer token QuantaCenter
-- presents to this host's agent, and the only token that agent's heartbeats
-- are accepted with (instead of the shared [agent] token). tls_pin: SHA-256
-- fingerprint of the agent's TLS certificate; when set, the agent is trusted
-- by that fingerprint alone. Both NULL = the shared token and CA settings.
ALTER TABLE hosts ADD COLUMN IF NOT EXISTS agent_token TEXT;
ALTER TABLE hosts ADD COLUMN IF NOT EXISTS tls_pin TEXT;
