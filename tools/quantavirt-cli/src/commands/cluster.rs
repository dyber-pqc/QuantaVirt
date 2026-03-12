//! Cluster management commands for QuantaCenter multi-host orchestration.
//!
//! Provides subcommands for querying cluster status, listing registered hosts,
//! and checking cluster-wide health via the QuantaCenter REST API.

use anyhow::{Context, Result};
use clap::Subcommand;
use colored::Colorize;
use serde::{Deserialize, Serialize};
use tabled::{Table, Tabled};

use super::{print_demo_warning, CliContext, OutputFormat};

// ---------------------------------------------------------------------------
// Data models
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize)]
pub struct ClusterStatus {
    pub hosts_total: i64,
    pub hosts_online: i64,
    pub vms_total: i64,
    pub vms_running: i64,
    pub vcpus_total: i64,
    pub vcpus_used: i64,
    pub memory_total_mb: i64,
    pub memory_used_mb: i64,
    pub pqc_tls: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Host {
    pub id: String,
    pub name: String,
    pub address: String,
    pub state: String,
    pub vcpus_total: i64,
    pub vcpus_used: i64,
    pub memory_mb: i64,
    pub memory_used: i64,
    pub pqc_capable: bool,
    pub version: Option<String>,
    pub last_seen: Option<String>,
}

#[derive(Tabled)]
pub struct HostRow {
    #[tabled(rename = "ID")]
    pub id: String,
    #[tabled(rename = "NAME")]
    pub name: String,
    #[tabled(rename = "STATE")]
    pub state: String,
    #[tabled(rename = "ADDRESS")]
    pub address: String,
    #[tabled(rename = "vCPUs")]
    pub vcpus: String,
    #[tabled(rename = "MEMORY")]
    pub memory: String,
    #[tabled(rename = "PQC")]
    pub pqc: String,
    #[tabled(rename = "VERSION")]
    pub version: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ClusterHealth {
    pub status: String,
    pub hosts_online: i64,
    pub hosts_total: i64,
    pub message: String,
}

// ---------------------------------------------------------------------------
// CLI subcommands
// ---------------------------------------------------------------------------

#[derive(Subcommand)]
pub enum ClusterCommands {
    /// Display cluster-wide status summary
    Status,

    /// List all registered hosts in the cluster
    Hosts,

    /// Check cluster health
    Health,
}

// ---------------------------------------------------------------------------
// Handler
// ---------------------------------------------------------------------------

pub async fn handle(cmd: ClusterCommands, ctx: &CliContext) -> Result<()> {
    match cmd {
        ClusterCommands::Status => handle_status(ctx).await,
        ClusterCommands::Hosts => handle_hosts(ctx).await,
        ClusterCommands::Health => handle_health(ctx).await,
    }
}

// ---------------------------------------------------------------------------
// Subcommand implementations
// ---------------------------------------------------------------------------

/// Build a reqwest client that accepts self-signed certs (QuantaCenter uses PQC-TLS).
fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .unwrap_or_default()
}

/// Resolve the QuantaCenter base URL from the CLI context.
/// If the user set --api-url to the default unix socket, override to localhost:8443.
fn center_url(ctx: &CliContext) -> String {
    if ctx.api_url.starts_with("unix://") {
        "https://localhost:8443".to_string()
    } else {
        ctx.api_url.clone()
    }
}

async fn handle_status(ctx: &CliContext) -> Result<()> {
    let base = center_url(ctx);
    let url = format!("{}/api/v1/cluster/status", base);

    let status: ClusterStatus = match http_client().get(&url).send().await {
        Ok(resp) => resp
            .json()
            .await
            .context("Failed to parse cluster status")?,
        Err(_) => {
            print_demo_warning();
            demo_cluster_status()
        }
    };

    match ctx.format {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&status)?);
        }
        OutputFormat::Table => {
            println!("{}", "QuantaCenter Cluster Status".bold().underline());
            println!();
            println!("  {}", "Hosts".bold());
            println!(
                "    Online:        {}/{}",
                status.hosts_online, status.hosts_total
            );
            println!();
            println!("  {}", "Virtual Machines".bold());
            println!(
                "    Running:       {}/{}",
                status.vms_running, status.vms_total
            );
            println!();
            println!("  {}", "Resources".bold());
            println!(
                "    vCPUs:         {}/{} used",
                status.vcpus_used, status.vcpus_total
            );
            println!(
                "    Memory:        {}/{} MB used",
                status.memory_used_mb, status.memory_total_mb
            );
            println!();
            println!(
                "  PQC-TLS 1.3:    {}",
                if status.pqc_tls {
                    "Active (ML-KEM-768)".green()
                } else {
                    "Inactive".yellow()
                }
            );
        }
    }
    Ok(())
}

async fn handle_hosts(ctx: &CliContext) -> Result<()> {
    let base = center_url(ctx);
    let url = format!("{}/api/v1/hosts", base);

    let hosts: Vec<Host> = match http_client().get(&url).send().await {
        Ok(resp) => resp.json().await.context("Failed to parse host list")?,
        Err(_) => {
            print_demo_warning();
            demo_hosts()
        }
    };

    match ctx.format {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&hosts)?);
        }
        OutputFormat::Table => {
            if hosts.is_empty() {
                println!("No hosts registered.");
                return Ok(());
            }

            let rows: Vec<HostRow> = hosts
                .iter()
                .map(|h| {
                    let id_short = if h.id.len() > 8 {
                        h.id[..8].to_string()
                    } else {
                        h.id.clone()
                    };
                    let state_colored = match h.state.as_str() {
                        "online" => "online".green().to_string(),
                        "offline" => "offline".red().to_string(),
                        "maintenance" => "maintenance".yellow().to_string(),
                        other => other.to_string(),
                    };
                    HostRow {
                        id: id_short,
                        name: h.name.clone(),
                        state: state_colored,
                        address: h.address.clone(),
                        vcpus: format!("{}/{}", h.vcpus_used, h.vcpus_total),
                        memory: format!("{}/{} MB", h.memory_used, h.memory_mb),
                        pqc: if h.pqc_capable {
                            "yes".to_string()
                        } else {
                            "no".to_string()
                        },
                        version: h.version.clone().unwrap_or_else(|| "-".to_string()),
                    }
                })
                .collect();

            let table = Table::new(&rows).to_string();
            println!("{}", table);
        }
    }
    Ok(())
}

async fn handle_health(ctx: &CliContext) -> Result<()> {
    let base = center_url(ctx);
    let url = format!("{}/api/v1/cluster/health", base);

    let health: ClusterHealth = match http_client().get(&url).send().await {
        Ok(resp) => resp
            .json()
            .await
            .context("Failed to parse cluster health")?,
        Err(_) => {
            print_demo_warning();
            demo_cluster_health()
        }
    };

    match ctx.format {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&health)?);
        }
        OutputFormat::Table => {
            let status_colored = match health.status.as_str() {
                "healthy" => "HEALTHY".green().bold().to_string(),
                "degraded" => "DEGRADED".yellow().bold().to_string(),
                "unhealthy" => "UNHEALTHY".red().bold().to_string(),
                other => other.to_string(),
            };
            println!(
                "{} {}",
                "Cluster Health:".bold().underline(),
                status_colored
            );
            println!();
            println!(
                "  Hosts online:    {}/{}",
                health.hosts_online, health.hosts_total
            );
            println!("  {}",  health.message);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Demo / mock data
// ---------------------------------------------------------------------------

fn demo_cluster_status() -> ClusterStatus {
    ClusterStatus {
        hosts_total: 3,
        hosts_online: 2,
        vms_total: 8,
        vms_running: 5,
        vcpus_total: 96,
        vcpus_used: 32,
        memory_total_mb: 393216,
        memory_used_mb: 131072,
        pqc_tls: true,
    }
}

fn demo_hosts() -> Vec<Host> {
    vec![
        Host {
            id: "a1b2c3d4-0001-0001-0001-000000000001".into(),
            name: "node-01".into(),
            address: "https://10.0.1.10:8080".into(),
            state: "online".into(),
            vcpus_total: 32,
            vcpus_used: 16,
            memory_mb: 131072,
            memory_used: 65536,
            pqc_capable: true,
            version: Some("0.1.0".into()),
            last_seen: Some("2026-03-11T10:00:00Z".into()),
        },
        Host {
            id: "a1b2c3d4-0002-0002-0002-000000000002".into(),
            name: "node-02".into(),
            address: "https://10.0.1.11:8080".into(),
            state: "online".into(),
            vcpus_total: 32,
            vcpus_used: 8,
            memory_mb: 131072,
            memory_used: 32768,
            pqc_capable: true,
            version: Some("0.1.0".into()),
            last_seen: Some("2026-03-11T10:00:00Z".into()),
        },
        Host {
            id: "a1b2c3d4-0003-0003-0003-000000000003".into(),
            name: "node-03".into(),
            address: "https://10.0.1.12:8080".into(),
            state: "maintenance".into(),
            vcpus_total: 32,
            vcpus_used: 0,
            memory_mb: 131072,
            memory_used: 0,
            pqc_capable: false,
            version: Some("0.1.0".into()),
            last_seen: Some("2026-03-11T09:30:00Z".into()),
        },
    ]
}

fn demo_cluster_health() -> ClusterHealth {
    ClusterHealth {
        status: "healthy".into(),
        hosts_online: 2,
        hosts_total: 3,
        message: "All online hosts operating normally".into(),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cluster_status_deserializes() {
        let json = r#"{
            "hosts_total": 3,
            "hosts_online": 2,
            "vms_total": 5,
            "vms_running": 3,
            "vcpus_total": 64,
            "vcpus_used": 24,
            "memory_total_mb": 262144,
            "memory_used_mb": 98304,
            "pqc_tls": true
        }"#;
        let status: ClusterStatus = serde_json::from_str(json).unwrap();
        assert_eq!(status.hosts_online, 2);
        assert_eq!(status.vms_running, 3);
        assert!(status.pqc_tls);
    }

    #[test]
    fn host_deserializes() {
        let json = r#"{
            "id": "test-id",
            "name": "node-01",
            "address": "https://10.0.1.10:8080",
            "state": "online",
            "vcpus_total": 32,
            "vcpus_used": 16,
            "memory_mb": 131072,
            "memory_used": 65536,
            "pqc_capable": true,
            "version": "0.1.0",
            "last_seen": "2026-03-11T10:00:00Z"
        }"#;
        let host: Host = serde_json::from_str(json).unwrap();
        assert_eq!(host.name, "node-01");
        assert_eq!(host.state, "online");
        assert!(host.pqc_capable);
    }

    #[test]
    fn host_row_table_renders() {
        let rows = vec![HostRow {
            id: "a1b2c3d4".into(),
            name: "node-01".into(),
            state: "online".into(),
            address: "https://10.0.1.10:8080".into(),
            vcpus: "16/32".into(),
            memory: "65536/131072 MB".into(),
            pqc: "yes".into(),
            version: "0.1.0".into(),
        }];
        let table = Table::new(&rows).to_string();
        assert!(table.contains("node-01"));
        assert!(table.contains("16/32"));
    }

    #[test]
    fn cluster_health_deserializes() {
        let json = r#"{
            "status": "healthy",
            "hosts_online": 2,
            "hosts_total": 3,
            "message": "All ok"
        }"#;
        let health: ClusterHealth = serde_json::from_str(json).unwrap();
        assert_eq!(health.status, "healthy");
        assert_eq!(health.hosts_online, 2);
    }

    #[test]
    fn demo_data_valid() {
        let status = demo_cluster_status();
        assert!(status.hosts_online <= status.hosts_total);
        assert!(status.vms_running <= status.vms_total);

        let hosts = demo_hosts();
        assert_eq!(hosts.len(), 3);

        let health = demo_cluster_health();
        assert_eq!(health.status, "healthy");
    }
}
