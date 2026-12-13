//! Cluster management commands for QuantaCenter multi-host orchestration.
//!
//! Provides subcommands for querying cluster status, listing registered hosts,
//! and checking cluster-wide health via the QuantaCenter REST API.

use anyhow::{Context, Result};
use clap::Subcommand;
use colored::Colorize;
use serde::{Deserialize, Serialize};
use tabled::{Table, Tabled};

use super::{print_demo_warning_for, CliContext, OutputFormat};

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

    /// Put a host in maintenance and move its VMs away: running VMs by live
    /// migration over the PQ tunnel, stopped VMs by reassignment
    Evacuate {
        /// Host id
        host: String,
        /// Bandwidth cap per migration, in Mbit/s
        #[arg(long)]
        max_bandwidth_mbps: Option<u64>,
        /// Largest pause allowed at switch-over, in ms
        #[arg(long)]
        downtime_limit_ms: Option<u64>,
        /// Wait until every migration has finished
        #[arg(long)]
        wait: bool,
    },

    /// Enter or leave maintenance mode (without moving VMs)
    Maintenance {
        /// Host id
        host: String,
        /// `on` or `off`
        #[arg(value_parser = ["on", "off"])]
        mode: String,
    },
}

// ---------------------------------------------------------------------------
// Handler
// ---------------------------------------------------------------------------

pub async fn handle(cmd: ClusterCommands, ctx: &CliContext) -> Result<()> {
    match cmd {
        ClusterCommands::Status => handle_status(ctx).await,
        ClusterCommands::Hosts => handle_hosts(ctx).await,
        ClusterCommands::Health => handle_health(ctx).await,
        ClusterCommands::Evacuate {
            host,
            max_bandwidth_mbps,
            downtime_limit_ms,
            wait,
        } => handle_evacuate(ctx, &host, max_bandwidth_mbps, downtime_limit_ms, wait).await,
        ClusterCommands::Maintenance { host, mode } => {
            let base = center_url(ctx);
            let h = super::center_call(
                reqwest::Method::PUT,
                &format!("{base}/api/v1/hosts/{host}/maintenance"),
                Some(serde_json::json!({ "enable": mode == "on" })),
            )
            .await?;
            match ctx.format {
                OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&h)?),
                OutputFormat::Table => println!(
                    "Host {} is {}",
                    host,
                    h.get("state").and_then(|s| s.as_str()).unwrap_or("?")
                ),
            }
            Ok(())
        }
    }
}

async fn handle_evacuate(
    ctx: &CliContext,
    host: &str,
    max_bandwidth_mbps: Option<u64>,
    downtime_limit_ms: Option<u64>,
    wait: bool,
) -> Result<()> {
    use serde_json::{json, Value};
    let base = center_url(ctx);
    let mut body = json!({});
    if let Some(bw) = max_bandwidth_mbps {
        body["max_bandwidth_mbps"] = json!(bw);
    }
    if let Some(dl) = downtime_limit_ms {
        body["downtime_limit_ms"] = json!(dl);
    }
    let r = super::center_call(
        reqwest::Method::POST,
        &format!("{base}/api/v1/hosts/{host}/evacuate"),
        Some(body),
    )
    .await?;
    let ids: Vec<String> = r
        .get("migrations")
        .and_then(Value::as_array)
        .map(|m| {
            m.iter()
                .filter_map(|x| x.get("id").and_then(Value::as_str).map(String::from))
                .collect()
        })
        .unwrap_or_default();
    match ctx.format {
        OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&r)?),
        OutputFormat::Table => {
            println!(
                "Host {host} is in maintenance; {} migrations queued",
                ids.len()
            );
            for m in r
                .get("migrations")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                println!("  {}", super::migrate::summary_line(m));
            }
            for (key, label) in [("reassigned", "reassigned to"), ("unplaced", "left:")] {
                for u in r.get(key).and_then(Value::as_array).into_iter().flatten() {
                    println!(
                        "  VM {} {label} {}",
                        u.get("vm_id").and_then(Value::as_str).unwrap_or("?"),
                        u.get("reason").and_then(Value::as_str).unwrap_or("")
                    );
                }
            }
        }
    }
    if !wait {
        return Ok(());
    }
    let mut failed = Vec::new();
    for id in &ids {
        loop {
            let m = super::center_call(
                reqwest::Method::GET,
                &format!("{base}/api/v1/migrations/{id}"),
                None,
            )
            .await?;
            let st = m.get("state").and_then(Value::as_str).unwrap_or("");
            if matches!(st, "completed" | "failed" | "cancelled") {
                println!("  {}", super::migrate::summary_line(&m));
                if st != "completed" {
                    failed.push(id.clone());
                }
                break;
            }
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
    }
    if !failed.is_empty() {
        anyhow::bail!(
            "{} of {} migrations did not complete",
            failed.len(),
            ids.len()
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Subcommand implementations
// ---------------------------------------------------------------------------

/// HTTP client for QuantaCenter, using the global TLS flags.
fn http_client() -> reqwest::Client {
    crate::tls::client(std::time::Duration::from_secs(10))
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
        Err(e) => {
            print_demo_warning_for(&e);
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
        Err(e) => {
            print_demo_warning_for(&e);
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
        Err(e) => {
            print_demo_warning_for(&e);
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
            println!("  {}", health.message);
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
