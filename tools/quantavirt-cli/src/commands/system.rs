//! System information and health monitoring commands for QuantaVirt CLI.
//!
//! Provides subcommands for querying hypervisor details, running health checks
//! across all subsystems, retrieving performance metrics, and displaying
//! version information.

use anyhow::{Context, Result};
use clap::Subcommand;
use colored::Colorize;
use serde::{Deserialize, Serialize};
use tabled::{Table, Tabled};

use super::{print_demo_warning, ApiClient, CliContext, OutputFormat};

// ---------------------------------------------------------------------------
// Data models
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize)]
pub struct SystemInfo {
    pub hypervisor: String,
    pub version: String,
    pub architecture: String,
    pub cpu_count: u32,
    pub cpu_model: String,
    pub total_memory_mb: u64,
    pub available_memory_mb: u64,
    pub quac100_present: bool,
    pub quac100_firmware: Option<String>,
    pub os: String,
    pub kernel: String,
    pub uptime_seconds: u64,
    pub vm_count: u32,
}

#[derive(Debug, Tabled, Serialize, Deserialize)]
pub struct SubsystemHealth {
    #[tabled(rename = "SUBSYSTEM")]
    pub name: String,
    #[tabled(rename = "STATUS")]
    pub status: String,
    #[tabled(rename = "LATENCY")]
    pub latency_ms: String,
    #[tabled(rename = "DETAILS")]
    pub details: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct HealthReport {
    pub overall: String,
    pub subsystems: Vec<SubsystemHealth>,
    pub timestamp: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SystemMetrics {
    pub timestamp: String,
    pub cpu_usage_pct: f64,
    pub memory_usage_pct: f64,
    pub memory_used_mb: u64,
    pub memory_total_mb: u64,
    pub disk_read_mbps: f64,
    pub disk_write_mbps: f64,
    pub net_rx_mbps: f64,
    pub net_tx_mbps: f64,
    pub vm_count: u32,
    pub vcpu_total: u32,
    pub vcpu_used: u32,
    pub quac100_utilization_pct: Option<f64>,
    pub quac100_ops_sec: Option<f64>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct VersionInfo {
    pub name: String,
    pub version: String,
    pub git_commit: String,
    pub build_date: String,
    pub rust_version: String,
    pub target: String,
}

// ---------------------------------------------------------------------------
// CLI subcommands
// ---------------------------------------------------------------------------

#[derive(Subcommand)]
pub enum SystemCommands {
    /// Display hypervisor and host system information
    Info,

    /// Run health checks across all subsystems
    Health,

    /// Display current performance metrics
    Metrics,

    /// Display version information
    Version,
}

// ---------------------------------------------------------------------------
// Handler
// ---------------------------------------------------------------------------

pub async fn handle(cmd: SystemCommands, ctx: &CliContext) -> Result<()> {
    let client = ApiClient::new(&ctx.api_url);
    let reachable = client.is_reachable().await;

    match cmd {
        SystemCommands::Info => handle_info(ctx, &client, reachable).await,
        SystemCommands::Health => handle_health(ctx, &client, reachable).await,
        SystemCommands::Metrics => handle_metrics(ctx, &client, reachable).await,
        SystemCommands::Version => handle_version(ctx, &client, reachable).await,
    }
}

// ---------------------------------------------------------------------------
// Subcommand implementations
// ---------------------------------------------------------------------------

async fn handle_info(ctx: &CliContext, client: &ApiClient, reachable: bool) -> Result<()> {
    let info: SystemInfo = if reachable {
        let resp = client
            .get::<SystemInfo>("/api/v1/system/info")
            .await
            .context("Failed to get system info")?;
        resp.data
            .ok_or_else(|| anyhow::anyhow!("No system info returned"))?
    } else {
        print_demo_warning();
        demo_system_info()
    };

    match ctx.format {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&info)?);
        }
        OutputFormat::Table => {
            println!("{}", "QuantaVirt System Information".bold().underline());
            println!("  Hypervisor:      {}", info.hypervisor.bold());
            println!("  Version:         {}", info.version);
            println!("  Architecture:    {}", info.architecture);
            println!("  OS:              {}", info.os);
            println!("  Kernel:          {}", info.kernel);
            println!(
                "  Uptime:          {}",
                format_duration(info.uptime_seconds)
            );
            println!();
            println!("  {}", "CPU".bold());
            println!("    Model:         {}", info.cpu_model);
            println!("    Cores:         {}", info.cpu_count);
            println!();
            println!("  {}", "Memory".bold());
            println!("    Total:         {} MB", info.total_memory_mb);
            println!("    Available:     {} MB", info.available_memory_mb);
            println!();
            println!("  {}", "QUAC100 Accelerator".bold());
            println!(
                "    Present:       {}",
                if info.quac100_present {
                    "Yes".green()
                } else {
                    "No".red()
                }
            );
            if let Some(ref fw) = info.quac100_firmware {
                println!("    Firmware:      {}", fw);
            }
            println!();
            println!("  Active VMs:      {}", info.vm_count);
        }
    }
    Ok(())
}

async fn handle_health(ctx: &CliContext, client: &ApiClient, reachable: bool) -> Result<()> {
    let report: HealthReport = if reachable {
        let resp = client
            .get::<HealthReport>("/api/v1/system/health")
            .await
            .context("Failed to get health report")?;
        resp.data
            .ok_or_else(|| anyhow::anyhow!("No health data returned"))?
    } else {
        print_demo_warning();
        demo_health_report()
    };

    match ctx.format {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        OutputFormat::Table => {
            let overall_colored = match report.overall.as_str() {
                "healthy" => "HEALTHY".green().bold().to_string(),
                "degraded" => "DEGRADED".yellow().bold().to_string(),
                "unhealthy" => "UNHEALTHY".red().bold().to_string(),
                other => other.to_string(),
            };
            println!(
                "{} Overall: {}  ({})",
                "Health Check".bold().underline(),
                overall_colored,
                report.timestamp
            );
            println!();

            // Colorize the status column for display
            let display_rows: Vec<SubsystemHealth> = report
                .subsystems
                .iter()
                .map(|s| SubsystemHealth {
                    name: s.name.clone(),
                    status: match s.status.as_str() {
                        "ok" => "OK".green().to_string(),
                        "degraded" => "DEGRADED".yellow().to_string(),
                        "error" => "ERROR".red().to_string(),
                        other => other.to_string(),
                    },
                    latency_ms: s.latency_ms.clone(),
                    details: s.details.clone(),
                })
                .collect();

            let table = Table::new(&display_rows).to_string();
            println!("{}", table);
        }
    }
    Ok(())
}

async fn handle_metrics(ctx: &CliContext, client: &ApiClient, reachable: bool) -> Result<()> {
    let metrics: SystemMetrics = if reachable {
        let resp = client
            .get::<SystemMetrics>("/api/v1/system/metrics")
            .await
            .context("Failed to get metrics")?;
        resp.data
            .ok_or_else(|| anyhow::anyhow!("No metrics data returned"))?
    } else {
        print_demo_warning();
        demo_metrics()
    };

    match ctx.format {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&metrics)?);
        }
        OutputFormat::Table => {
            println!(
                "{}  ({})",
                "Performance Metrics".bold().underline(),
                metrics.timestamp
            );
            println!();
            println!("  {}", "CPU".bold());
            println!("    Usage:             {:.1}%", metrics.cpu_usage_pct);
            println!(
                "    vCPUs (used/total): {}/{}",
                metrics.vcpu_used, metrics.vcpu_total
            );
            println!();
            println!("  {}", "Memory".bold());
            println!("    Usage:             {:.1}%", metrics.memory_usage_pct);
            println!(
                "    Used/Total:        {} / {} MB",
                metrics.memory_used_mb, metrics.memory_total_mb
            );
            println!();
            println!("  {}", "Disk I/O".bold());
            println!("    Read:              {:.1} MB/s", metrics.disk_read_mbps);
            println!("    Write:             {:.1} MB/s", metrics.disk_write_mbps);
            println!();
            println!("  {}", "Network I/O".bold());
            println!("    RX:                {:.1} MB/s", metrics.net_rx_mbps);
            println!("    TX:                {:.1} MB/s", metrics.net_tx_mbps);
            println!();
            println!("  Active VMs:          {}", metrics.vm_count);

            if let Some(quac_util) = metrics.quac100_utilization_pct {
                println!();
                println!("  {}", "QUAC100 Accelerator".bold());
                println!("    Utilization:       {:.1}%", quac_util);
                if let Some(ops) = metrics.quac100_ops_sec {
                    println!("    Operations/sec:    {:.0}", ops);
                }
            }
        }
    }
    Ok(())
}

async fn handle_version(ctx: &CliContext, client: &ApiClient, reachable: bool) -> Result<()> {
    let info: VersionInfo = if reachable {
        let resp = client
            .get::<VersionInfo>("/api/v1/system/version")
            .await
            .context("Failed to get version info")?;
        resp.data
            .ok_or_else(|| anyhow::anyhow!("No version data returned"))?
    } else {
        print_demo_warning();
        demo_version_info()
    };

    match ctx.format {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&info)?);
        }
        OutputFormat::Table => {
            println!("{} {}", info.name.bold(), info.version);
            println!("  Commit:       {}", info.git_commit);
            println!("  Built:        {}", info.build_date);
            println!("  Rust:         {}", info.rust_version);
            println!("  Target:       {}", info.target);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn format_duration(seconds: u64) -> String {
    let days = seconds / 86400;
    let hours = (seconds % 86400) / 3600;
    let mins = (seconds % 3600) / 60;
    let secs = seconds % 60;

    if days > 0 {
        format!("{}d {}h {}m {}s", days, hours, mins, secs)
    } else if hours > 0 {
        format!("{}h {}m {}s", hours, mins, secs)
    } else if mins > 0 {
        format!("{}m {}s", mins, secs)
    } else {
        format!("{}s", secs)
    }
}

// ---------------------------------------------------------------------------
// Demo / mock data
// ---------------------------------------------------------------------------

fn demo_system_info() -> SystemInfo {
    SystemInfo {
        hypervisor: "QuantaVirt".into(),
        version: "0.1.0".into(),
        architecture: "x86_64".into(),
        cpu_count: 32,
        cpu_model: "AMD EPYC 9654 96-Core Processor".into(),
        total_memory_mb: 131072,
        available_memory_mb: 108544,
        quac100_present: true,
        quac100_firmware: Some("2.4.1-pqc".into()),
        os: "Linux".into(),
        kernel: "6.8.0-quantavirt".into(),
        uptime_seconds: 864000,
        vm_count: 3,
    }
}

fn demo_health_report() -> HealthReport {
    HealthReport {
        overall: "healthy".into(),
        subsystems: vec![
            SubsystemHealth {
                name: "hypervisor".into(),
                status: "ok".into(),
                latency_ms: "0.2 ms".into(),
                details: "All VM operations nominal".into(),
            },
            SubsystemHealth {
                name: "storage".into(),
                status: "ok".into(),
                latency_ms: "1.1 ms".into(),
                details: "3 disks, 0 errors".into(),
            },
            SubsystemHealth {
                name: "network".into(),
                status: "ok".into(),
                latency_ms: "0.4 ms".into(),
                details: "2 switches active, 3 NICs".into(),
            },
            SubsystemHealth {
                name: "quac100".into(),
                status: "ok".into(),
                latency_ms: "0.1 ms".into(),
                details: "Firmware 2.4.1-pqc, temp 42.5C".into(),
            },
            SubsystemHealth {
                name: "api".into(),
                status: "ok".into(),
                latency_ms: "0.3 ms".into(),
                details: "Listening on /var/run/quantavirt.sock".into(),
            },
        ],
        timestamp: "2025-12-25T12:00:00Z".into(),
    }
}

fn demo_metrics() -> SystemMetrics {
    SystemMetrics {
        timestamp: "2025-12-25T12:00:00Z".into(),
        cpu_usage_pct: 18.4,
        memory_usage_pct: 17.2,
        memory_used_mb: 22528,
        memory_total_mb: 131072,
        disk_read_mbps: 245.8,
        disk_write_mbps: 112.3,
        net_rx_mbps: 84.2,
        net_tx_mbps: 52.1,
        vm_count: 3,
        vcpu_total: 32,
        vcpu_used: 14,
        quac100_utilization_pct: Some(12.3),
        quac100_ops_sec: Some(4520.0),
    }
}

fn demo_version_info() -> VersionInfo {
    VersionInfo {
        name: "quantavirt".into(),
        version: "0.1.0".into(),
        git_commit: "abc1234".into(),
        build_date: "2025-12-20".into(),
        rust_version: "1.83.0".into(),
        target: "x86_64-unknown-linux-gnu".into(),
    }
}
