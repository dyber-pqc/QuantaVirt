// ===========================================================================
// QuantaCenter Configuration
// File: tools/quantacenter/src/config.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use serde::Deserialize;
use std::path::PathBuf;

#[derive(Debug, Deserialize, Clone)]
pub struct Config {
    #[serde(default = "default_server")]
    pub server: ServerConfig,
    #[serde(default = "default_tls")]
    pub tls: TlsConfig,
    #[serde(default = "default_database")]
    pub database: DatabaseConfig,
    #[serde(default)]
    pub auth: AuthConfig,
    #[serde(default = "default_poller")]
    pub poller: PollerConfig,
    #[serde(default)]
    pub agent: AgentConfig,
    #[serde(default)]
    pub logging: LoggingConfig,
    #[serde(default)]
    pub rate_limit: RateLimitConfig,
    #[serde(default)]
    pub vault: VaultConfig,
    #[serde(default)]
    pub backup: BackupSchedulerConfig,
    #[serde(default)]
    pub ha: HaSettings,
    #[serde(default)]
    pub migration: MigrationSettings,
}

/// High availability: failure detection, fencing and VM restart (ha/).
#[derive(Debug, Deserialize, Clone)]
pub struct HaSettings {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// How often the HA monitor runs (seconds).
    #[serde(default = "default_ha_check")]
    pub check_interval_secs: u64,
    /// No heartbeat for this long: the host is `suspect`.
    #[serde(default = "default_ha_suspect")]
    pub suspect_after_secs: u64,
    /// No heartbeat for this long: the host is `faulted` and gets fenced.
    #[serde(default = "default_ha_faulted")]
    pub faulted_after_secs: u64,
    /// Quorum lease the agents hold (cluster.rs in the agent). A host that
    /// cannot renew it within this time kills its HA VMs.
    #[serde(default = "default_lease_ttl")]
    pub lease_ttl_secs: u64,
    /// How often agents renew their leases from each other (milliseconds).
    #[serde(default = "default_lease_renew")]
    pub lease_renew_ms: u64,
    /// Extra wait after the lease TTL before a fenced host's VMs are
    /// restarted (clock rate differences, kill latency).
    #[serde(default = "default_fence_margin")]
    pub fence_margin_secs: u64,
    /// HA restarts run at once.
    #[serde(default = "default_ha_restarts")]
    pub max_concurrent_restarts: usize,
    /// Optional STONITH hook, run as `<command> <host_id> <host_name>
    /// <agent_address>`; exit status 0 means the host is powered off. Tried
    /// before the quorum lease; e.g. an IPMI/Redfish power-off script.
    #[serde(default)]
    pub fence_command: Option<String>,
}

impl Default for HaSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            check_interval_secs: default_ha_check(),
            suspect_after_secs: default_ha_suspect(),
            faulted_after_secs: default_ha_faulted(),
            lease_ttl_secs: default_lease_ttl(),
            lease_renew_ms: default_lease_renew(),
            fence_margin_secs: default_fence_margin(),
            max_concurrent_restarts: default_ha_restarts(),
            fence_command: None,
        }
    }
}

fn default_ha_check() -> u64 {
    5
}
fn default_ha_suspect() -> u64 {
    20
}
fn default_ha_faulted() -> u64 {
    45
}
fn default_lease_ttl() -> u64 {
    30
}
fn default_lease_renew() -> u64 {
    2000
}
fn default_fence_margin() -> u64 {
    10
}
fn default_ha_restarts() -> usize {
    4
}

/// Live migration orchestration (migration/).
#[derive(Debug, Deserialize, Clone)]
pub struct MigrationSettings {
    /// Migrations running at once in the whole cluster; more wait queued.
    #[serde(default = "default_mig_global")]
    pub max_concurrent: usize,
    /// Migrations a single host takes part in at once (as source or
    /// destination).
    #[serde(default = "default_mig_per_host")]
    pub max_per_host: usize,
    /// Default bandwidth cap per migration, Mbit/s (none: QEMU's default).
    #[serde(default)]
    pub max_bandwidth_mbps: Option<u64>,
    /// Default longest final pause, milliseconds.
    #[serde(default = "default_downtime")]
    pub downtime_limit_ms: u64,
    /// Default for QEMU auto-converge (vCPU throttling when the guest
    /// dirties memory faster than it can be sent).
    #[serde(default = "default_true")]
    pub auto_converge: bool,
    /// Give up on a migration after this long (seconds).
    #[serde(default = "default_mig_timeout")]
    pub timeout_secs: u64,
}

impl Default for MigrationSettings {
    fn default() -> Self {
        Self {
            max_concurrent: default_mig_global(),
            max_per_host: default_mig_per_host(),
            max_bandwidth_mbps: None,
            downtime_limit_ms: default_downtime(),
            auto_converge: true,
            timeout_secs: default_mig_timeout(),
        }
    }
}

fn default_mig_global() -> usize {
    4
}
fn default_mig_per_host() -> usize {
    2
}
fn default_downtime() -> u64 {
    300
}
fn default_mig_timeout() -> u64 {
    1800
}

/// QuantaProtect backup scheduler (runs protection-policy schedules).
#[derive(Debug, Deserialize, Clone)]
pub struct BackupSchedulerConfig {
    /// Run the scheduler at all. Queued and scheduled backups only run
    /// while this is on.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// How often (seconds) to look for due schedules and queued jobs.
    #[serde(default = "default_backup_tick")]
    pub interval_secs: u64,
    /// Backups of different VMs that may run at once. Backups of the same
    /// VM never overlap regardless.
    #[serde(default = "default_backup_concurrency")]
    pub max_concurrent: usize,
    /// Timeout (seconds) for reading a whole disk image from a host agent.
    #[serde(default = "default_disk_read_timeout")]
    pub disk_read_timeout_secs: u64,
}

impl Default for BackupSchedulerConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_secs: default_backup_tick(),
            max_concurrent: default_backup_concurrency(),
            disk_read_timeout_secs: default_disk_read_timeout(),
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_backup_tick() -> u64 {
    30
}

fn default_backup_concurrency() -> usize {
    2
}

fn default_disk_read_timeout() -> u64 {
    3600
}

/// How QuantaCenter authenticates to and verifies host agents.
#[derive(Debug, Deserialize, Clone)]
pub struct AgentConfig {
    /// Shared bearer token presented to host agents. Falls back to the
    /// QUANTAVIRT_AGENT_TOKEN environment variable. Must match the agents'
    /// configured token, or agent calls are rejected with 401.
    #[serde(default)]
    pub token: Option<String>,
    /// PEM CA/certificate file used to verify host-agent TLS certificates.
    #[serde(default)]
    pub ca_cert: Option<std::path::PathBuf>,
    /// Skip agent TLS verification. INSECURE — bootstrap/dev only; logged loudly.
    #[serde(default)]
    pub insecure_skip_verify: bool,
    /// Timeout (seconds) for requests to host agents.
    #[serde(default = "default_agent_timeout")]
    pub timeout_secs: u64,
    /// Let a heartbeat from an unknown host register it. Off by default:
    /// the shared token then cannot add hosts, which QuantaCenter would
    /// schedule VMs (and their disk passphrases) onto. An admin adds hosts
    /// with POST /api/v1/hosts instead.
    #[serde(default)]
    pub auto_register: bool,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            token: None,
            ca_cert: None,
            insecure_skip_verify: false,
            timeout_secs: default_agent_timeout(),
            auto_register: false,
        }
    }
}

fn default_agent_timeout() -> u64 {
    30
}

#[derive(Debug, Deserialize, Clone)]
pub struct ServerConfig {
    #[serde(default = "default_host")]
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
}

#[derive(Debug, Deserialize, Clone)]
pub struct TlsConfig {
    #[serde(default = "default_tls_enabled")]
    pub enabled: bool,
    pub cert_path: Option<PathBuf>,
    pub key_path: Option<PathBuf>,
    #[serde(default = "default_auto_cert")]
    pub auto_generate: bool,
    #[serde(default = "default_cert_dir")]
    pub cert_dir: PathBuf,
    /// Key exchange on the HTTPS listener (browsers, CLI, agents, scrapers):
    /// "required" (default) accepts only X25519MLKEM768; "preferred" also
    /// accepts classical X25519/secp256r1 for clients without ML-KEM. TLS
    /// 1.3 only either way. QuantaCenter's own outbound links to host
    /// agents always require X25519MLKEM768, whatever this says.
    #[serde(default, deserialize_with = "de_pqc_mode")]
    pub pqc: quantavirt_tls::PqcMode,
}

/// Parse `"required"` / `"preferred"`.
fn de_pqc_mode<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<quantavirt_tls::PqcMode, D::Error> {
    let s = String::deserialize(d)?;
    s.parse().map_err(serde::de::Error::custom)
}

#[derive(Debug, Deserialize, Clone)]
pub struct DatabaseConfig {
    #[serde(default = "default_db_host")]
    pub host: String,
    #[serde(default = "default_db_port")]
    pub port: u16,
    #[serde(default = "default_db_name")]
    pub dbname: String,
    #[serde(default = "default_db_user")]
    pub user: String,
    pub password: Option<String>,
    #[serde(default = "default_db_pool_size")]
    pub pool_size: usize,
}

#[derive(Debug, Deserialize, Clone)]
pub struct AuthConfig {
    pub jwt_secret: Option<String>,
    #[serde(default = "default_token_expiry")]
    pub token_expiry_hours: u64,
}

// Not derived: a derived Default would give token_expiry_hours = 0, and that
// is what a config without an [auth] section got (tokens expired at once).
impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            jwt_secret: None,
            token_expiry_hours: default_token_expiry(),
        }
    }
}

#[derive(Debug, Deserialize, Clone)]
pub struct LoggingConfig {
    /// "json" for structured output (production), "pretty" for human-readable (dev)
    #[serde(default = "default_log_format")]
    pub format: String,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        LoggingConfig {
            format: default_log_format(),
        }
    }
}

fn default_log_format() -> String {
    "pretty".to_string()
}

#[derive(Debug, Deserialize, Clone)]
pub struct RateLimitConfig {
    /// Enable rate limiting.
    #[serde(default = "default_rate_limit_enabled")]
    pub enabled: bool,
    /// Maximum sustained requests per minute per user.
    #[serde(default = "default_requests_per_minute")]
    pub requests_per_minute: u32,
    /// Burst allowance above the sustained rate.
    #[serde(default = "default_burst")]
    pub burst: u32,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        RateLimitConfig {
            enabled: default_rate_limit_enabled(),
            requests_per_minute: default_requests_per_minute(),
            burst: default_burst(),
        }
    }
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct VaultConfig {
    /// Master passphrase for the secrets vault.
    /// The AES-256 encryption key is derived from this via Argon2id.
    /// If not set, checks QUANTACENTER_VAULT_KEY environment variable.
    /// If neither is set, the vault starts sealed (no encrypt/decrypt).
    pub master_passphrase: Option<String>,
}

fn default_rate_limit_enabled() -> bool {
    true
}

fn default_requests_per_minute() -> u32 {
    300
}

fn default_burst() -> u32 {
    50
}

#[derive(Debug, Deserialize, Clone)]
pub struct PollerConfig {
    #[serde(default = "default_poll_interval")]
    pub interval_secs: u64,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
    #[serde(default = "default_offline_threshold")]
    pub offline_after_missed: u32,
}

fn default_server() -> ServerConfig {
    ServerConfig {
        host: default_host(),
        port: default_port(),
    }
}

fn default_host() -> String {
    "0.0.0.0".to_string()
}

fn default_port() -> u16 {
    8443
}

fn default_tls() -> TlsConfig {
    TlsConfig {
        enabled: true,
        cert_path: None,
        key_path: None,
        auto_generate: true,
        cert_dir: default_cert_dir(),
        pqc: quantavirt_tls::PqcMode::Required,
    }
}

fn default_tls_enabled() -> bool {
    true
}

fn default_auto_cert() -> bool {
    true
}

fn default_cert_dir() -> PathBuf {
    PathBuf::from("./certs")
}

fn default_database() -> DatabaseConfig {
    DatabaseConfig {
        host: default_db_host(),
        port: default_db_port(),
        dbname: default_db_name(),
        user: default_db_user(),
        password: None,
        pool_size: default_db_pool_size(),
    }
}

fn default_db_host() -> String {
    "localhost".to_string()
}

fn default_db_port() -> u16 {
    5432
}

fn default_db_name() -> String {
    "quantacenter".to_string()
}

fn default_db_user() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "quantacenter".to_string())
}

fn default_db_pool_size() -> usize {
    16
}

fn default_token_expiry() -> u64 {
    24
}

fn default_poller() -> PollerConfig {
    PollerConfig {
        interval_secs: default_poll_interval(),
        timeout_secs: default_timeout(),
        offline_after_missed: default_offline_threshold(),
    }
}

fn default_poll_interval() -> u64 {
    30
}

fn default_timeout() -> u64 {
    10
}

fn default_offline_threshold() -> u32 {
    3
}

impl Config {
    pub fn load(path: &std::path::Path) -> anyhow::Result<Self> {
        let content = std::fs::read_to_string(path)?;
        let config: Config = toml::from_str(&content)?;
        Ok(config)
    }

    pub fn default_config() -> Self {
        Config {
            server: default_server(),
            tls: default_tls(),
            database: default_database(),
            auth: AuthConfig::default(),
            poller: default_poller(),
            agent: AgentConfig::default(),
            logging: LoggingConfig::default(),
            rate_limit: RateLimitConfig::default(),
            vault: VaultConfig::default(),
            backup: BackupSchedulerConfig::default(),
            ha: HaSettings::default(),
            migration: MigrationSettings::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use quantavirt_tls::PqcMode;

    #[test]
    fn tls_pqc_defaults_to_required() {
        assert_eq!(Config::default_config().tls.pqc, PqcMode::Required);
        let cfg: Config = toml::from_str("[tls]\nenabled = true\n").unwrap();
        assert_eq!(cfg.tls.pqc, PqcMode::Required);
    }

    #[test]
    fn token_expiry_defaults_to_24_hours() {
        assert_eq!(Config::default_config().auth.token_expiry_hours, 24);
        // No [auth] section at all.
        let cfg: Config = toml::from_str("[tls]\nenabled = true\n").unwrap();
        assert_eq!(cfg.auth.token_expiry_hours, 24);
        // An [auth] section without the key.
        let cfg: Config = toml::from_str("[auth]\njwt_secret = \"x\"\n").unwrap();
        assert_eq!(cfg.auth.token_expiry_hours, 24);
        let cfg: Config = toml::from_str("[auth]\ntoken_expiry_hours = 8\n").unwrap();
        assert_eq!(cfg.auth.token_expiry_hours, 8);
    }

    #[test]
    fn tls_pqc_parses_and_rejects_unknown_values() {
        let cfg: Config = toml::from_str("[tls]\npqc = \"preferred\"\n").unwrap();
        assert_eq!(cfg.tls.pqc, PqcMode::Preferred);
        let cfg: Config = toml::from_str("[tls]\npqc = \"required\"\n").unwrap();
        assert_eq!(cfg.tls.pqc, PqcMode::Required);
        let err = toml::from_str::<Config>("[tls]\npqc = \"off\"\n").unwrap_err();
        assert!(err.to_string().contains("expected \"required\""), "{err}");
    }

    #[test]
    fn ha_and_migration_sections() {
        let cfg = Config::default_config();
        assert!(cfg.ha.enabled);
        assert!(cfg.ha.faulted_after_secs > cfg.ha.suspect_after_secs);
        assert!(cfg.ha.lease_ttl_secs * 1000 >= 2 * cfg.ha.lease_renew_ms);
        assert_eq!(cfg.migration.max_concurrent, 4);
        let cfg: Config = toml::from_str(
            "[ha]\nlease_ttl_secs = 8\nfence_command = \"/usr/local/bin/fence\"\n\
             [migration]\nmax_per_host = 1\nmax_bandwidth_mbps = 500\n",
        )
        .unwrap();
        assert_eq!(cfg.ha.lease_ttl_secs, 8);
        assert_eq!(
            cfg.ha.fence_command.as_deref(),
            Some("/usr/local/bin/fence")
        );
        assert_eq!(cfg.migration.max_per_host, 1);
        assert_eq!(cfg.migration.max_bandwidth_mbps, Some(500));
    }
}
